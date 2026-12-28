"""
The cleanup's second rule end to end: the deployed function, under its own role, archives a real rollback candidate.

Two images are built and pushed as BuildKit pushes them: an index with the platform image and its attestation. The
candidate, "deployed-at-1", is built from an old Debian base, so Inspector reports HIGH and CRITICAL findings with fixes
in it. "pinned", which is retained and stands in for the deployed fix, is built from a newer one, without them.

1. The lifecycle policy that ECR holds ends with the rule for the archive.
2. The function as the module deploys it keeps both images, though the retained one supersedes the candidate: they are
   new.
3. The function a week later archives the candidate's index, platform image and attestation. The retained image isn't
   touched.
4. Inspector closes the candidate's findings.
5. The next run completes beside the archived image, keeps it, and touches nothing.

Before step 2 the test reads both images' findings by itself, and waits until the candidate has one the retained image
doesn't. For step 3 it sets the function's least age to 0: the module won't take less than a day. Every wait has a
bound, and raises when it reaches it.
"""

import base64
import json
import uuid
from os import path as osp
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import boto3
import pytest
from botocore.config import Config
from pytest_infrahouse import terraform_apply

from tests.archive_behaviour import (
    ACTIVE,
    ARCHIVED,
    ArchiveRepository,
    ArchiveScenario,
    Docker,
    InspectorReader,
)
from tests.conftest import LOG, TERRAFORM_ROOT_DIR, prepare_terraform_root
from tests.ecr_images import (
    Deadline,
    buildx_push,
    docker_available,
    docker_login,
)
from tests.test_vulnerable_image_cleanup_e2e import VULNERABLE_BASE

# The Makefile's Region. CI runs `make test`, which names none, and would run the test in pytest-infrahouse's default.
REGION = "us-west-2"
# Debian 13, slim, as of 2026-12-27: Inspector scans it, and doesn't find in it what it finds in VULNERABLE_BASE.
FIXED_BASE = (
    "public.ecr.aws/docker/library/debian"
    "@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
)
CANDIDATE = "deployed-at-1"
RETAINED = "pinned"
# The function reads the candidates' pull records for two minutes before it archives. Its own timeout, with the rule on.
FUNCTION_TIMEOUT = 900
INVOKE_TIMEOUT = FUNCTION_TIMEOUT + 30


class ImagePair:
    """
    The rollback candidate and the retained image.

    :param repository: The test's repository.
    :param inspector: The Inspector client.
    """

    def __init__(self, repository: ArchiveRepository, inspector: Any) -> None:
        self._repository = repository
        self._inspector = inspector

    # --- Public methods ---

    def push(self, directory: Path) -> None:
        """
        Build and push the candidate, then the retained image.

        :param directory: An empty directory for the build contexts.
        """
        docker_login(self._repository.ecr)
        with Docker().builder() as builder:
            for tag, base in ((CANDIDATE, VULNERABLE_BASE), (RETAINED, FIXED_BASE)):
                context = directory / tag
                context.mkdir()
                (context / "image.txt").write_text(f"{tag}\n")
                (context / "Dockerfile").write_text(
                    f"FROM {base}\nCOPY image.txt /image.txt\n"
                )
                buildx_push(builder, str(context), f"{self._repository.url}:{tag}")

    def wait_for_fixed(self, candidate: str, retained: str, timeout: float) -> Set[str]:
        """
        Wait until Inspector shows, on three reads in a row, the same vulnerabilities that would have the cleanup delete
        the candidate and that it doesn't find in the retained image, and at least one. The bases' digests say which
        packages the images hold, not what Inspector finds in them today. Read here without the cleanup's own code.

        :param candidate: The candidate's platform image.
        :param retained: The retained image's platform image.
        :param timeout: How long to wait, in seconds.
        :return: The vulnerabilities' ids.
        :raise TimeoutError: if it doesn't in time.
        """
        deadline = Deadline(timeout)
        previous: Set[str] = set()
        agreed = 0
        while True:
            in_candidate = {
                finding["packageVulnerabilityDetails"]["vulnerabilityId"]
                for finding in self._findings(candidate)
                if finding["status"] == ACTIVE
                and finding["severity"] in InspectorReader.SEVERITIES
                and finding["fixAvailable"] == "YES"
            }
            in_retained = {
                finding["packageVulnerabilityDetails"]["vulnerabilityId"]
                for finding in self._findings(retained)
                if finding["status"] != "CLOSED"
            }
            fixed = in_candidate - in_retained
            LOG.info(
                "%d vulnerabilities to act on in the candidate, %d of any kind in the retained image, %d only in the "
                "candidate: %s",
                len(in_candidate),
                len(in_retained),
                len(fixed),
                sorted(fixed),
            )
            agreed = agreed + 1 if fixed and fixed == previous else int(bool(fixed))
            previous = fixed
            deadline.check(f"{agreed} reads in a row that agree: {sorted(fixed)}")
            if agreed == 3:
                return fixed
            deadline.sleep(20)

    # --- Private methods ---

    def _findings(self, digest: str) -> List[Dict[str, Any]]:
        """
        :param digest: A platform image.
        :return: Every finding on it in the test's repository, whatever its status and severity.
        """
        findings = [
            finding
            for page in self._inspector.get_paginator("list_findings").paginate(
                filterCriteria={
                    "ecrImageRepositoryName": [
                        {"comparison": "EQUALS", "value": self._repository.name}
                    ],
                    "ecrImageHash": [{"comparison": "EQUALS", "value": digest}],
                }
            )
            for finding in page["findings"]
        ]
        # The cleanup tells by this id which image a finding is on when the resource has no details, which are optional.
        for finding in findings:
            assert [
                (resource["type"], resource["id"]) for resource in finding["resources"]
            ] == [("AWS_ECR_CONTAINER_IMAGE", f"{self._repository.arn}/{digest}")]
        return findings


class CleanupFunction:
    """
    The deployed function.

    :param session: The session of the test role.
    :param name: The function's name.
    """

    def __init__(self, session: boto3.Session, name: str) -> None:
        self._name = name
        self._client = session.client(
            "lambda",
            region_name=REGION,
            # One run for each call: a retry would run the cleanup a second time.
            config=Config(read_timeout=INVOKE_TIMEOUT, retries={"max_attempts": 0}),
        )
        self._client.get_waiter("function_active_v2").wait(FunctionName=name)

    @property
    def timeout(self) -> int:
        """
        :return: How long Lambda lets it run, in seconds.
        """
        return self._client.get_function_configuration(FunctionName=self._name)[
            "Timeout"
        ]

    def invoke(self) -> Dict[str, Any]:
        """
        Run it, and wait for it.

        :return: The run's summary.
        """
        response = self._client.invoke(
            FunctionName=self._name, InvocationType="RequestResponse", LogType="Tail"
        )
        LOG.info(base64.b64decode(response["LogResult"]).decode())
        payload = json.loads(response["Payload"].read())
        assert "FunctionError" not in response, payload
        LOG.info(json.dumps(payload, indent=4))
        return payload

    def set_environment(self, **changes: str) -> None:
        """
        Change some of its environment variables, and wait until it has them.

        :param changes: Their new values.
        """
        configuration = self._client.get_function_configuration(FunctionName=self._name)
        environment = configuration["Environment"]["Variables"]
        assert set(changes) <= set(environment), environment
        self._client.update_function_configuration(
            FunctionName=self._name,
            Environment={"Variables": {**environment, **changes}},
        )
        self._client.get_waiter("function_updated_v2").wait(FunctionName=self._name)


@pytest.mark.skipif(
    not docker_available(),
    reason="The end-to-end test builds images with docker buildx.",
)
@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_a_superseded_candidate_is_archived(
    test_role_arn: Optional[str],
    keep_after: bool,
    aws_provider_version: str,
    boto3_session: boto3.Session,
    tmp_path: Path,
) -> None:
    """
    Make a repository with the rule on, push the two images, run the function, destroy it all, and check that the
    repository is gone.

    :param test_role_arn: The role Terraform assumes, if any.
    :param keep_after: Whether to keep what the test made.
    :param aws_provider_version: The AWS provider's version constraint.
    :param boto3_session: A session of the test role.
    :param tmp_path: A directory for the build contexts.
    """
    terraform_dir = osp.join(TERRAFORM_ROOT_DIR, "vulnerable_image_cleanup_archive_e2e")
    prepare_terraform_root(terraform_dir, REGION, test_role_arn, aws_provider_version)
    with open(osp.join(terraform_dir, "terraform.tfvars"), "a") as fp:
        fp.write(f'suffix   = "{uuid.uuid4().hex[:8]}"\n')
    with terraform_apply(
        terraform_dir, destroy_after=not keep_after, json_output=True
    ) as tf_output:
        LOG.info(json.dumps(tf_output, indent=4))
        repository = ArchiveRepository(
            boto3_session,
            tf_output["repository_arn"]["value"],
            tf_output["repository_url"]["value"],
        )
        # 1. ECR took the rule, after the module's own.
        policy = json.loads(
            repository.ecr.get_lifecycle_policy(repositoryName=repository.name)[
                "lifecyclePolicyText"
            ]
        )
        LOG.info("The lifecycle policy: %s", json.dumps(policy, indent=4))
        assert [rule["rulePriority"] for rule in policy["rules"]] == [1, 2, 8]
        assert policy["rules"][-1]["selection"] == {
            "tagStatus": "any",
            "storageClass": "archive",
            "countType": "sinceImageTransitioned",
            "countUnit": "days",
            "countNumber": 90,
        }

        client = boto3_session.client("inspector2", region_name=REGION)
        pair = ImagePair(repository, client)
        pair.push(tmp_path)
        candidate = repository.read_index(CANDIDATE)
        retained = repository.read_index(RETAINED)
        LOG.info("candidate %s, retained %s", candidate, retained)
        inspector = InspectorReader(client, repository.name, repository.arn)
        timeout = ArchiveScenario.INSPECTOR_TIMEOUT
        for image in (candidate, retained):
            inspector.wait_for_coverage(
                image["platform"], ACTIVE, "SUCCESSFUL", timeout
            )
        fixed = pair.wait_for_fixed(
            candidate["platform"], retained["platform"], timeout
        )
        assert fixed

        # 2. As deployed: both images are new.
        function = CleanupFunction(boto3_session, tf_output["function_name"]["value"])
        assert function.timeout == FUNCTION_TIMEOUT
        summary = function.invoke()
        assert summary["dry_run"] is False
        assert summary["protected"]["recent"] == summary["vulnerable"] >= 1
        assert summary["not_superseded_because"] == []
        assert summary["superseded"] == 1
        assert summary["candidates"] == 0

        # 3. A week later.
        findings = {
            arn
            for arn, finding in inspector.findings(candidate["platform"]).items()
            if finding["status"] == ACTIVE
        }
        function.set_environment(MIN_AGE_DAYS="0")
        summary = function.invoke()
        assert summary["not_superseded_because"] == []
        assert summary["superseded"] == summary["archived"] == 1
        assert summary["deleted"] == summary["left_by_cap"] == 0
        after = dict.fromkeys(candidate.values(), ARCHIVED)
        after.update(dict.fromkeys(retained.values(), ACTIVE))
        assert {
            digest: detail["imageStatus"]
            for digest, detail in repository.describe().items()
        } == after

        # 4. Inspector closes what it reported.
        inspector.wait_for_closed(candidate["platform"], findings, timeout)
        inspector.wait_for_coverage(
            candidate["platform"], "INACTIVE", "IMAGE_ARCHIVED", timeout
        )

        # 5. The next run: ECR no longer returns the index's manifest, so each of the three counts as an image.
        summary = function.invoke()
        assert summary["images_seen"] == 4
        assert summary["protected"]["not_active"] == 0, "findings are still open"
        assert summary["candidates"] == 0
        assert repository.statuses(after) == after

        # 6. A caller who goes back to a version without the rule deletes the archived index first. ECR takes that, and
        # then the archived platform image too.
        for digest in (candidate["index"], candidate["platform"]):
            response = repository.ecr.batch_delete_image(
                repositoryName=repository.name, imageIds=[{"imageDigest": digest}]
            )
            assert response["failures"] == []
        assert not {candidate["index"], candidate["platform"]} & set(
            repository.describe()
        )
    if not keep_after:
        repository.check_deleted()
