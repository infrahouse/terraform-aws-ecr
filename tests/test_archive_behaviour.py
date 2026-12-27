"""
What ECR's archive storage class does to an image, and what Inspector says of it: AWS's behaviour, not the module's.

Two images are built from an old Debian base, so Inspector reports HIGH and CRITICAL findings in them, and pushed as
BuildKit pushes them: an index with the platform image and its attestation. "archived", the older one, is archived and
restored. "kept" isn't touched, and shows what would have happened anyway.

1. ECR refuses to archive a manifest while an ACTIVE index references it.
2. Archiving the index archives the index alone. Its platform image and attestation stay ACTIVE, and are archived on
   their own after it. The tag stays on the index.
3. An archived image can't be pulled, by its tag, its index's digest or its platform image's digest.
4. Inspector closes the archived platform image's findings, and its coverage says why.
5. A restore goes the other way: ECR refuses to restore the index before the manifests it references are ACTIVE.
6. A restored image has its tag and its push time, and can be pulled. Inspector scans it, and reports its findings
   again. The lifecycle's count rule ranks it by its push time, as selection.rollback_candidates_kept() does.

Every wait has a bound, and raises when it reaches it.
"""

import json
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from os import path as osp
from typing import Any, Collection, Dict, List, Mapping, Sequence, Set, Tuple

import pytest
from pytest_infrahouse import terraform_apply

import selection
from tests.conftest import LOG, TERRAFORM_ROOT_DIR, prepare_terraform_root
from tests.ecr_images import (
    OCI_INDEX,
    OCI_MANIFEST,
    buildx_push,
    docker_available,
    docker_login,
    wait_for_findings,
)
from tests.test_vulnerable_image_cleanup_e2e import VULNERABLE_BASE, index_contents

# The Makefile's Region. CI runs `make test`, which names none, and would run the test in pytest-infrahouse's default.
REGION = "us-west-2"
ARCHIVED_TAG = "deployed-at-1"
KEPT_TAG = "deployed-at-2"
SEVERITIES = ("HIGH", "CRITICAL")
# DescribeImages has shown an archived image as ARCHIVED at once.
ARCHIVE_TIMEOUT = 120
# For one step: the manifests, then the index. AWS says up to 20 minutes. In the test account it took 9 to 16.
RESTORE_TIMEOUT = 2400
# Inspector has closed an archived image's findings, and reported a new image's, within a few minutes.
INSPECTOR_TIMEOUT = 1800
PREVIEW_TIMEOUT = 300


def describe(ecr: Any, repository: str) -> Dict[str, Dict[str, Any]]:
    """
    :return: DescribeImages' details of every image in the repository, whatever its status, by digest.
    """
    return {
        detail["imageDigest"]: detail
        for page in ecr.get_paginator("describe_images").paginate(
            repositoryName=repository, filter={"tagStatus": "ANY", "imageStatus": "ANY"}
        )
        for detail in page["imageDetails"]
    }


def statuses(ecr: Any, repository: str, digests: Collection[str]) -> Dict[str, Any]:
    """
    :return: Each digest's imageStatus, or what is missing instead of it.
    """
    details = describe(ecr, repository)
    return {
        digest: (
            details[digest].get("imageStatus", "no imageStatus")
            if digest in details
            else "not in DescribeImages"
        )
        for digest in digests
    }


def wait_for_status(
    ecr: Any,
    repository: str,
    digests: Collection[str],
    wanted: str,
    before: Collection[str],
    timeout: int,
) -> None:
    """
    Wait until ECR shows every digest with a status.

    :param wanted: The status to wait for.
    :param before: The statuses an image may show until then. Any other, or none, fails the wait at once.
    :raise ValueError: if an image shows a status that is neither.
    :raise TimeoutError: if an image doesn't show the status in time.
    """
    start = time.time()
    last: Dict[str, Any] = {}
    while True:
        seen = statuses(ecr, repository, digests)
        if seen != last:
            LOG.info("After %d s: %s", time.time() - start, seen)
            last = seen
        if set(seen.values()) == {wanted}:
            return
        unexpected = set(seen.values()) - {wanted, *before}
        if unexpected:
            raise ValueError(
                f"Waiting for {wanted}, ECR showed {sorted(unexpected)}: {seen}"
            )
        if time.time() - start > timeout:
            raise TimeoutError(f"Not all {wanted} within {timeout} s: {seen}")
        time.sleep(10)


def set_storage_class(
    ecr: Any, repository: str, digest: str, storage_class: str
) -> str:
    """
    :return: The status UpdateImageStorageClass answers with.
    """
    status = ecr.update_image_storage_class(
        repositoryName=repository,
        imageId={"imageDigest": digest},
        targetStorageClass=storage_class,
    )["imageStatus"]
    LOG.info("%s to %s: %s", digest, storage_class, status)
    return status


def refusal(ecr: Any, repository: str, digest: str, storage_class: str) -> str:
    """
    :return: ECR's reason for refusing to change an image's storage class. It fails the test if ECR doesn't refuse.
    """
    with pytest.raises(
        ecr.exceptions.ImageStorageClassUpdateNotSupportedException
    ) as error:
        set_storage_class(ecr, repository, digest, storage_class)
    LOG.info("%s to %s: %s", digest, storage_class, error.value)
    return str(error.value)


def registry_answer(ecr: Any, repository_url: str, reference: str) -> Tuple[int, str]:
    """
    Ask the registry for a manifest, as a container runtime does first.

    :param reference: A tag or a digest.
    :return: The HTTP status, and the registry's error code, or "" if it returned the manifest.
    """
    host, name = repository_url.split("/", 1)
    token = ecr.get_authorization_token()["authorizationData"][0]["authorizationToken"]
    request = urllib.request.Request(
        f"https://{host}/v2/{name}/manifests/{reference}",
        headers={
            "Authorization": f"Basic {token}",
            "Accept": f"{OCI_INDEX}, {OCI_MANIFEST}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, ""
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())["errors"][0]["code"]


def batch_get_failures(ecr: Any, repository: str, image_id: Dict[str, str]) -> Any:
    """
    :return: The failure codes BatchGetImage gives for an image: none if it returns it.
    """
    response = ecr.batch_get_image(repositoryName=repository, imageIds=[image_id])
    return [failure["failureCode"] for failure in response["failures"]]


def docker_pull(image: str) -> Tuple[int, str]:
    """
    Pull an image, and remove it.

    :return: Docker's exit code, and what it wrote to stderr.
    """
    result = subprocess.run(
        ["docker", "pull", "--platform", "linux/amd64", image],
        capture_output=True,
        text=True,
    )
    LOG.info("docker pull %s: %s%s", image, result.stdout, result.stderr)
    subprocess.run(["docker", "image", "rm", image], capture_output=True)
    return result.returncode, result.stderr


def push_vulnerable(repository_url: str, tags: Sequence[str], tmp_path: Any) -> None:
    """
    Build and push one image per tag, the first tag's first. They differ in one small file.
    """
    builder = f"ecr-archive-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "docker",
            "buildx",
            "create",
            "--name",
            builder,
            "--driver",
            "docker-container",
        ],
        check=True,
    )
    try:
        for tag in tags:
            context = tmp_path / tag
            context.mkdir()
            (context / "image.txt").write_text(f"{tag}\n")
            (context / "Dockerfile").write_text(
                f"FROM {VULNERABLE_BASE}\nCOPY image.txt /image.txt\n"
            )
            buildx_push(builder, str(context), f"{repository_url}:{tag}")
    finally:
        subprocess.run(["docker", "buildx", "rm", builder], check=False)


def read_index(ecr: Any, repository: str, tag: str) -> Dict[str, str]:
    """
    :return: The digests of a tag's index, its platform image and its attestation.
    """
    image = ecr.batch_get_image(repositoryName=repository, imageIds=[{"imageTag": tag}])
    digest = image["images"][0]["imageId"]["imageDigest"]
    manifest = json.loads(image["images"][0]["imageManifest"])
    made, _ = index_contents({digest: manifest}, digest)
    assert sorted(made) == ["attestation", "index", "platform"], manifest
    return made


def read_findings(inspector: Any, digest: str) -> Dict[str, Dict[str, Any]]:
    """
    :return: Inspector's HIGH and CRITICAL findings on an image, whatever their status, by ARN.
    """
    return {
        finding["findingArn"]: finding
        for page in inspector.get_paginator("list_findings").paginate(
            filterCriteria={
                "ecrImageHash": [{"comparison": "EQUALS", "value": digest}],
                "severity": [
                    {"comparison": "EQUALS", "value": severity}
                    for severity in SEVERITIES
                ],
            }
        )
        for finding in page["findings"]
    }


def active_vulnerabilities(findings: Mapping[str, Mapping[str, Any]]) -> Set[str]:
    """
    :return: The vulnerabilities, each with its package, that the ACTIVE findings name.
    """
    return {
        finding["title"]
        for finding in findings.values()
        if finding["status"] == "ACTIVE"
    }


def wait_for_same_findings(
    inspector: Any, digests: Sequence[str], timeout: int
) -> Set[str]:
    """
    Wait until Inspector has reported the same vulnerabilities on every digest, on three reads in a row: it reports an
    image's findings over a few minutes.

    :return: The vulnerabilities.
    :raise TimeoutError: if it doesn't in time.
    """
    deadline = time.time() + timeout
    previous: List[Set[str]] = []
    agreed = 0
    while agreed < 3:
        if time.time() > deadline:
            raise TimeoutError(
                f"Inspector's findings on {digests} didn't agree within {timeout} s: {previous}"
            )
        time.sleep(20)
        found = [
            active_vulnerabilities(read_findings(inspector, digest))
            for digest in digests
        ]
        LOG.info("HIGH and CRITICAL vulnerabilities: %s", [len(ids) for ids in found])
        same = bool(found[0]) and all(ids == found[0] for ids in found)
        agreed = agreed + 1 if same and found == previous else int(same)
        previous = found
    return previous[0]


def wait_for_closed_findings(
    inspector: Any, digest: str, arns: Collection[str], timeout: int
) -> None:
    """
    Wait until Inspector shows each finding as CLOSED, and has no ACTIVE one on the image.

    :param arns: The findings the image had.
    :raise TimeoutError: if it doesn't in time.
    """
    start = time.time()
    while True:
        findings = read_findings(inspector, digest)
        left = {
            arn: findings[arn]["status"] if arn in findings else "missing"
            for arn in {*arns, *findings}
            if arn not in findings or findings[arn]["status"] != "CLOSED"
        }
        LOG.info("After %d s: %d not CLOSED", time.time() - start, len(left))
        if not left:
            return
        if time.time() - start > timeout:
            raise TimeoutError(f"Not CLOSED within {timeout} s: {left}")
        time.sleep(20)


def wait_for_coverage(
    inspector: Any, image_arn: str, wanted: Tuple[str, str], timeout: int
) -> Dict[str, Any]:
    """
    Wait until Inspector's coverage of an image shows a status and its reason.

    :return: The coverage record.
    :raise TimeoutError: if it doesn't in time.
    """
    deadline = time.time() + timeout
    while True:
        records = inspector.list_coverage(
            filterCriteria={
                "resourceId": [{"comparison": "EQUALS", "value": image_arn}]
            }
        )["coveredResources"]
        seen = [
            (record["scanStatus"]["statusCode"], record["scanStatus"]["reason"])
            for record in records
        ]
        LOG.info("Inspector's coverage: %s", seen)
        if seen == [wanted]:
            return records[0]
        if time.time() > deadline:
            raise TimeoutError(f"Not {wanted} within {timeout} s: {seen}")
        time.sleep(20)


def expiring(ecr: Any, repository: str, count: int) -> Set[str]:
    """
    Preview the module's lifecycle policy with another rollback candidate count.

    :param count: How many rollback candidates the rule keeps.
    :return: The digests it would delete.
    :raise ValueError: if the preview fails.
    :raise TimeoutError: if it doesn't complete in time.
    """
    policy = json.loads(
        ecr.get_lifecycle_policy(repositoryName=repository)["lifecyclePolicyText"]
    )
    (rule,) = policy["rules"]
    assert rule["selection"]["countType"] == "imageCountMoreThan", rule
    rule["selection"]["countNumber"] = count
    ecr.start_lifecycle_policy_preview(
        repositoryName=repository, lifecyclePolicyText=json.dumps(policy)
    )
    deadline = time.time() + PREVIEW_TIMEOUT
    while True:
        preview = ecr.get_lifecycle_policy_preview(repositoryName=repository)
        if preview["status"] == "COMPLETE":
            break
        if preview["status"] != "IN_PROGRESS":
            raise ValueError(f"The preview ended as {preview['status']}")
        if time.time() > deadline:
            raise TimeoutError(f"No preview within {PREVIEW_TIMEOUT} s")
        time.sleep(5)
    LOG.info("The lifecycle would delete %s", preview["previewResults"])
    return {result["imageDigest"] for result in preview["previewResults"]}


def rollback_candidates(
    ecr: Any, repository: str, repository_arn: str, count: int
) -> Set[str]:
    """
    :return: The rollback candidates the cleanup's rules say the lifecycle keeps.
    """
    settings = selection.Settings(
        repository_name=repository,
        registry_id=repository_arn.split(":")[4],
        region=REGION,
        repository_arn=repository_arn,
        dry_run=True,
        min_severity="HIGH",
        min_age=timedelta(days=7),
        soak=timedelta(days=2),
        max_deletions=10,
        retain_tags=frozenset(),
        protect_rollback_candidates=True,
        rollback_candidate_tag_prefix="deployed-at-",
        rollback_candidate_retain_count=count,
        rollback_candidate_retain_days=None,
    )
    images = [
        selection.Image.from_detail(detail)
        for detail in describe(ecr, repository).values()
    ]
    return selection.rollback_candidates_kept(
        images, settings, datetime.now(timezone.utc)
    )


@pytest.mark.skipif(
    not docker_available(),
    reason="The archive test builds images with docker buildx.",
)
@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_archive_and_restore(
    test_role_arn, keep_after, aws_provider_version, boto3_session, tmp_path
):
    terraform_dir = osp.join(TERRAFORM_ROOT_DIR, "archive_behaviour")
    prepare_terraform_root(terraform_dir, REGION, test_role_arn, aws_provider_version)
    with open(osp.join(terraform_dir, "terraform.tfvars"), "a") as fp:
        fp.write(f'suffix   = "{uuid.uuid4().hex[:8]}"\n')
    ecr = boto3_session.client("ecr", region_name=REGION)
    inspector = boto3_session.client("inspector2", region_name=REGION)
    with terraform_apply(
        terraform_dir, destroy_after=not keep_after, json_output=True
    ) as tf_output:
        LOG.info(json.dumps(tf_output, indent=4))
        repository_arn = tf_output["repository_arn"]["value"]
        repository_url = tf_output["repository_url"]["value"]
        repository = repository_url.split("/", 1)[1]
        docker_login(ecr)
        push_vulnerable(repository_url, [ARCHIVED_TAG, KEPT_TAG], tmp_path)
        archived = read_index(ecr, repository, ARCHIVED_TAG)
        kept = read_index(ecr, repository, KEPT_TAG)
        children = [archived["platform"], archived["attestation"]]
        LOG.info("archived %s, kept %s", archived, kept)
        platforms = [archived["platform"], kept["platform"]]
        wait_for_findings(inspector, repository, platforms, INSPECTOR_TIMEOUT)
        vulnerabilities = wait_for_same_findings(
            inspector, platforms, INSPECTOR_TIMEOUT
        )
        findings = read_findings(inspector, archived["platform"])
        pushed = describe(ecr, repository)
        # With one candidate to keep, the rule deletes the older image. This is what archiving it changes.
        assert archived["index"] in expiring(ecr, repository, count=1)

        # 1. An ACTIVE index holds what it references.
        for digest in children:
            assert archived["index"] in refusal(ecr, repository, digest, "ARCHIVE")

        # 2. The index alone, then its manifests.
        assert (
            set_storage_class(ecr, repository, archived["index"], "ARCHIVE")
            == "ARCHIVED"
        )
        wait_for_status(
            ecr,
            repository,
            [archived["index"]],
            "ARCHIVED",
            before=["ACTIVE"],
            timeout=ARCHIVE_TIMEOUT,
        )
        # Time for ECR to archive them itself, if it did.
        time.sleep(60)
        assert statuses(ecr, repository, children) == dict.fromkeys(children, "ACTIVE")
        assert registry_answer(ecr, repository_url, archived["platform"]) == (200, "")
        for digest in children:
            assert set_storage_class(ecr, repository, digest, "ARCHIVE") == "ARCHIVED"
        wait_for_status(
            ecr,
            repository,
            archived.values(),
            "ARCHIVED",
            before=["ACTIVE"],
            timeout=ARCHIVE_TIMEOUT,
        )
        details = describe(ecr, repository)
        assert details[archived["index"]]["imageTags"] == [ARCHIVED_TAG]
        assert statuses(ecr, repository, kept.values()) == dict.fromkeys(
            kept.values(), "ACTIVE"
        )

        # 3. No pull. The other image's shows that Docker can pull from the repository.
        for reference, image_id in (
            (ARCHIVED_TAG, {"imageTag": ARCHIVED_TAG}),
            (archived["index"], {"imageDigest": archived["index"]}),
            (archived["platform"], {"imageDigest": archived["platform"]}),
        ):
            answer = registry_answer(ecr, repository_url, reference)
            assert answer == (404, "MANIFEST_INACCESSIBLE"), reference
            failures = batch_get_failures(ecr, repository, image_id)
            assert failures == ["ImageInaccessible"], reference
        # Docker's words depend on the host: ECR's own, or just "not found". A failed login has others.
        code, reason = docker_pull(f"{repository_url}:{ARCHIVED_TAG}")
        assert code != 0, reason
        assert "inaccessible state" in reason or "not found" in reason, reason
        assert docker_pull(f"{repository_url}:{KEPT_TAG}")[0] == 0

        # 4. Inspector. The other image's findings show that it didn't close them for another reason.
        wait_for_closed_findings(
            inspector, archived["platform"], findings, INSPECTOR_TIMEOUT
        )
        wait_for_coverage(
            inspector,
            f"{repository_arn}/{archived['platform']}",
            ("INACTIVE", "IMAGE_ARCHIVED"),
            INSPECTOR_TIMEOUT,
        )
        assert vulnerabilities <= active_vulnerabilities(
            read_findings(inspector, kept["platform"])
        )
        # An archived image is outside the lifecycle's rule, and doesn't count in it.
        assert expiring(ecr, repository, count=1) == set()

        # 5. The restore: the manifests, then the index.
        reason = refusal(ecr, repository, archived["index"], "STANDARD")
        assert any(digest in reason for digest in children), reason
        for step in (children, [archived["index"]]):
            for digest in step:
                assert (
                    set_storage_class(ecr, repository, digest, "STANDARD")
                    == "ACTIVATING"
                )
            wait_for_status(
                ecr,
                repository,
                step,
                "ACTIVE",
                before=["ARCHIVED", "ACTIVATING"],
                timeout=RESTORE_TIMEOUT,
            )

        # 6. The restored image.
        details = describe(ecr, repository)
        for digest in archived.values():
            LOG.info("Restored: %s", details[digest])
            assert details[digest]["imagePushedAt"] == pushed[digest]["imagePushedAt"]
            assert (
                details[digest]["lastActivatedAt"] > details[digest]["lastArchivedAt"]
            )
        assert details[archived["index"]]["imageTags"] == [ARCHIVED_TAG]
        assert docker_pull(f"{repository_url}:{ARCHIVED_TAG}")[0] == 0
        wait_for_coverage(
            inspector,
            f"{repository_arn}/{archived['platform']}",
            ("ACTIVE", "SUCCESSFUL"),
            INSPECTOR_TIMEOUT,
        )
        # The same as on the other image, not as before: Inspector may learn of a vulnerability while the test runs.
        wait_for_same_findings(inspector, platforms, INSPECTOR_TIMEOUT)
        # Restored last, pushed first: the rule still deletes it, and the cleanup's rules say the same.
        assert archived["index"] in expiring(ecr, repository, count=1)
        assert rollback_candidates(ecr, repository, repository_arn, count=1) == {
            kept["index"]
        }
    if not keep_after:
        with pytest.raises(ecr.exceptions.RepositoryNotFoundException):
            ecr.describe_repositories(repositoryNames=[repository])
