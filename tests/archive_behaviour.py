"""
What tests/test_archive_behaviour.py runs: the scenario, and what it reads ECR, Inspector and Docker with.
"""

import json
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import boto3
import pytest

import selection
from tests.conftest import LOG
from tests.ecr_images import (
    DOCKER_TIMEOUT,
    OCI_INDEX,
    OCI_MANIFEST,
    Deadline,
    buildx_push,
    docker_login,
)
from tests.test_vulnerable_image_cleanup_e2e import VULNERABLE_BASE, index_contents

ACTIVE = "ACTIVE"
ACTIVATING = "ACTIVATING"
ARCHIVED = "ARCHIVED"


class DockerError(RuntimeError):
    """
    A docker command that failed, or that took too long.
    """


class Docker:
    """
    The docker command. Each run has a bound, and what a method makes on this host it also removes.

    :param timeout: The bound of each command, in seconds.
    """

    def __init__(self, timeout: float = DOCKER_TIMEOUT) -> None:
        self._timeout = timeout

    @contextmanager
    def builder(self) -> Iterator[str]:
        """
        Make a buildx builder, and remove it when the block ends.

        :return: The builder's name.
        :raise DockerError: if it can't be made, or can't be removed after a block that succeeded.
        """
        name = f"ecr-archive-{uuid.uuid4().hex[:8]}"
        with self._removing(lambda: self._run("buildx", "rm", name)):
            self._run(
                "buildx", "create", "--name", name, "--driver", "docker-container"
            )
            yield name

    def pull(self, image: str) -> None:
        """
        Pull an image for linux/amd64, and remove it.

        :param image: The image's reference.
        :raise DockerError: if Docker doesn't pull it, or can't remove it.
        """
        with self._removing(lambda: self._remove_image(image)):
            self._pull(image)

    def check_refused(self, image: str, reason: str) -> None:
        """
        Check that Docker can't pull an image. Only the pull itself may fail: if it succeeds, or if the cleanup after it
        fails, the test does.

        :param image: The image's reference.
        :param reason: A regular expression that Docker's reason must match.
        :raise DockerError: if what the pull left can't be removed.
        """
        with self._removing(lambda: self._remove_image(image)):
            with pytest.raises(DockerError, match=reason):
                self._pull(image)

    def _pull(self, image: str) -> None:
        """
        :param image: The reference of the image to pull for linux/amd64.
        :raise DockerError: if Docker doesn't pull it.
        """
        self._run("pull", "--platform", "linux/amd64", image)

    def _remove_image(self, image: str) -> None:
        """
        Remove an image from this host, if it is there: a refused pull leaves none.

        :param image: The image's reference.
        :raise DockerError: if it is there and can't be removed.
        """
        if self._run("image", "ls", "--quiet", image).strip():
            self._run("image", "rm", image)

    @staticmethod
    @contextmanager
    def _removing(remove: Callable[[], Any]) -> Iterator[None]:
        """
        Remove what the block made when it ends, also when it fails. A failed removal raises, unless the block failed:
        then it is logged, and the block's own exception goes on.

        :param remove: What removes it.
        :raise DockerError: if the block succeeded and the removal didn't.
        """
        try:
            yield
        except BaseException:
            try:
                remove()
            except DockerError as error:
                LOG.error("The cleanup after a failure failed too: %r", error)
            raise
        remove()

    def _run(self, *args: str) -> str:
        """
        :param args: The command's arguments.
        :return: What it wrote to stdout.
        :raise DockerError: if it fails, with what it wrote to stderr, or if it takes too long.
        """
        command = " ".join(("docker", *args))
        try:
            result = subprocess.run(
                ["docker", *args],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise DockerError(
                f"{command} took longer than {self._timeout} s"
            ) from error
        # Quoted, so that a line of Docker's can't pass for one of the test's, or for a command to the CI runner.
        LOG.info(
            "%s: exit %d %r", command, result.returncode, result.stderr or result.stdout
        )
        if result.returncode != 0:
            raise DockerError(f"{command}: exit {result.returncode}: {result.stderr}")
        return result.stdout


class ArchiveRepository:
    """
    The test's repository: its images' statuses, their storage class, their pulls and the lifecycle's rule.

    :param session: The session of the test role.
    :param arn: The repository's ARN.
    :param url: The repository's URL.
    """

    def __init__(self, session: boto3.Session, arn: str, url: str) -> None:
        self.arn = arn
        self.url = url
        self.name = url.split("/", 1)[1]
        self.region = arn.split(":")[3]
        self.ecr = session.client("ecr", region_name=self.region)

    def check_deleted(self) -> None:
        """
        Check that ECR no longer knows the repository.
        """
        with pytest.raises(self.ecr.exceptions.RepositoryNotFoundException):
            self.ecr.describe_repositories(repositoryNames=[self.name])

    def describe(self) -> Dict[str, Dict[str, Any]]:
        """
        :return: DescribeImages' details of every image, whatever its status, by digest.
        :raise ValueError: if the listing contradicts itself: one image twice, with different details.
        """
        details: Dict[str, Dict[str, Any]] = {}
        for page in self.ecr.get_paginator("describe_images").paginate(
            repositoryName=self.name,
            filter={"tagStatus": "ANY", "imageStatus": "ANY"},
        ):
            for detail in page["imageDetails"]:
                first = details.setdefault(detail["imageDigest"], detail)
                if first != detail:
                    raise ValueError(
                        f"One listing shows an image as {first} and as {detail}"
                    )
        return details

    def describe_unfiltered(self) -> Set[str]:
        """
        :return: The digests DescribeImages gives to a caller that names no status.
        """
        return {
            detail["imageDigest"]
            for page in self.ecr.get_paginator("describe_images").paginate(
                repositoryName=self.name
            )
            for detail in page["imageDetails"]
        }

    def expiring(self, count: int, timeout: float) -> Set[str]:
        """
        Preview the module's lifecycle policy, which must have one rule, a count, with another count.

        :param count: How many images the rule keeps.
        :param timeout: How long to wait for the preview, in seconds.
        :return: The digests it would delete.
        :raise ValueError: if the preview fails, or is more than one page of images to delete.
        :raise TimeoutError: if it doesn't complete in time, or if ECR goes on showing the preview of another policy.
        """
        policy = json.loads(
            self.ecr.get_lifecycle_policy(repositoryName=self.name)[
                "lifecyclePolicyText"
            ]
        )
        (rule,) = policy["rules"]
        assert rule["selection"]["countType"] == "imageCountMoreThan", rule
        rule["selection"]["countNumber"] = count
        self.ecr.start_lifecycle_policy_preview(
            repositoryName=self.name, lifecyclePolicyText=json.dumps(policy)
        )
        deadline = Deadline(timeout)
        while True:
            preview = self.ecr.get_lifecycle_policy_preview(repositoryName=self.name)
            # Previews follow each other: one of another policy isn't the answer, whatever its status.
            shown = json.loads(preview["lifecyclePolicyText"])
            if shown != policy:
                deadline.check(
                    f"still the preview of another policy, {preview['status']}: {shown}. Asked for: {policy}"
                )
                deadline.sleep(5)
                continue
            deadline.check(f"the preview {preview['status']}")
            if preview["status"] == "COMPLETE":
                break
            if preview["status"] != "IN_PROGRESS":
                raise ValueError(f"The preview ended as {preview['status']}")
            deadline.sleep(5)
        LOG.info("The lifecycle would delete %s", preview["previewResults"])
        return self._expired(preview)

    @staticmethod
    def _expired(preview: Mapping[str, Any]) -> Set[str]:
        """
        :param preview: A complete preview, as ECR answered.
        :return: The digests it would delete.
        :raise ValueError: if ECR has another page of it, or would do anything but delete one of its images.
        """
        # A test's repository holds far fewer images than a page does, so a second page is a surprise, not a routine.
        if preview.get("nextToken"):
            raise ValueError("The preview has another page, which wasn't read")
        expired = set()
        for result in preview["previewResults"]:
            digest, action = result["imageDigest"], result.get("action", {}).get("type")
            if action != "EXPIRE":
                raise ValueError(f"The preview's action for {digest} is {action}")
            expired.add(digest)
        return expired

    def pull_answers(self, reference: str) -> Tuple[int, str, List[str]]:
        """
        Ask for a manifest in the two ways ECR has: the registry, as a container runtime does first, and BatchGetImage.

        :param reference: A tag or a digest.
        :return: The registry's HTTP status, its error code ("" if it returned the manifest), and BatchGetImage's
            failure codes (none if it returned the image).
        :raise ValueError: if the registry fails without an error code.
        """
        token = self.ecr.get_authorization_token()["authorizationData"][0]
        host, name = self.url.split("/", 1)
        request = urllib.request.Request(
            f"https://{host}/v2/{name}/manifests/{reference}",
            headers={
                "Authorization": f"Basic {token['authorizationToken']}",
                "Accept": f"{OCI_INDEX}, {OCI_MANIFEST}",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                status, code = response.status, ""
        except urllib.error.HTTPError as error:
            status, code = error.code, self._registry_code(reference, error)
        key = "imageDigest" if reference.startswith("sha256:") else "imageTag"
        failures = [
            failure["failureCode"]
            for failure in self.ecr.batch_get_image(
                repositoryName=self.name, imageIds=[{key: reference}]
            )["failures"]
        ]
        LOG.info("Pull %s: %s %r, BatchGetImage %s", reference, status, code, failures)
        return status, code, failures

    @staticmethod
    def _registry_code(reference: str, error: urllib.error.HTTPError) -> str:
        """
        :param reference: The tag or digest that was asked for.
        :param error: The registry's answer.
        :return: Its error code.
        :raise ValueError: if it has none, as an answer from something in front of the registry.
        """
        body = error.read()
        try:
            return json.loads(body)["errors"][0]["code"]
        except (ValueError, LookupError, TypeError) as cause:
            raise ValueError(
                f"Pull {reference}: HTTP {error.code} without an error code: {body[:300]!r}"
            ) from cause

    def read_index(self, tag: str) -> Dict[str, str]:
        """
        :param tag: The tag of an index that BuildKit pushed.
        :return: The digests of the index, its platform image and its attestation.
        :raise ValueError: if ECR doesn't return the index.
        """
        answer = self.ecr.batch_get_image(
            repositoryName=self.name, imageIds=[{"imageTag": tag}]
        )
        if not answer.get("images"):
            raise ValueError(
                f"BatchGetImage returned no image for {tag}: {answer.get('failures')}"
            )
        image = answer["images"][0]
        digest = image["imageId"]["imageDigest"]
        manifest = json.loads(image["imageManifest"])
        made, _ = index_contents({digest: manifest}, digest)
        assert sorted(made) == ["attestation", "index", "platform"], manifest
        return made

    def refusal(self, digest: str, storage_class: str) -> str:
        """
        Ask for a storage class that ECR must refuse. The test fails if ECR doesn't.

        :param digest: The image's digest.
        :param storage_class: ARCHIVE or STANDARD.
        :return: ECR's reason.
        """
        with pytest.raises(
            self.ecr.exceptions.ImageStorageClassUpdateNotSupportedException
        ) as error:
            self.set_storage_class(digest, storage_class)
        LOG.info("%s to %s: %r", digest, storage_class, error.value)
        return str(error.value)

    def rollback_candidates(self, count: int) -> Set[str]:
        """
        :param count: How many rollback candidates the lifecycle keeps.
        :return: The rollback candidates it keeps, by the cleanup's rules.
        """
        settings = selection.Settings(
            repository_name=self.name,
            registry_id=self.arn.split(":")[4],
            region=self.region,
            repository_arn=self.arn,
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
            selection.Image.from_detail(detail) for detail in self.describe().values()
        ]
        return selection.rollback_candidates_kept(
            images, settings, datetime.now(timezone.utc)
        )

    def set_storage_class(self, digest: str, storage_class: str) -> str:
        """
        :param digest: The image's digest.
        :param storage_class: ARCHIVE or STANDARD.
        :return: The status UpdateImageStorageClass answers with, or that there is none.
        """
        status = self.ecr.update_image_storage_class(
            repositoryName=self.name,
            imageId={"imageDigest": digest},
            targetStorageClass=storage_class,
        ).get("imageStatus", "no imageStatus")
        LOG.info("%s to %s: %r", digest, storage_class, status)
        return status

    def statuses(self, digests: Collection[str]) -> Dict[str, str]:
        """
        :param digests: The images' digests.
        :return: Each one's imageStatus, or what is missing instead of it.
        """
        details = self.describe()
        return {
            digest: (
                details[digest].get("imageStatus", "no imageStatus")
                if digest in details
                else "not in DescribeImages"
            )
            for digest in digests
        }

    def wait_for_status(
        self,
        digests: Collection[str],
        wanted: str,
        before: Collection[str],
        timeout: float,
    ) -> None:
        """
        Wait until ECR shows every image with a status.

        :param digests: The images' digests.
        :param wanted: The status to wait for.
        :param before: The statuses an image may show until then. Any other, or none, fails the wait at once.
        :param timeout: How long to wait, in seconds.
        :raise ValueError: if an image shows a status that is neither.
        :raise TimeoutError: if an image doesn't show the status in time.
        """
        deadline = Deadline(timeout)
        last: Dict[str, str] = {}
        while True:
            seen = self.statuses(digests)
            if seen != last:
                LOG.info("After %d s: %s", deadline.elapsed, seen)
                last = seen
            unexpected = set(seen.values()) - {wanted, *before}
            if unexpected:
                raise ValueError(
                    f"Waiting for {wanted}, ECR showed {sorted(unexpected)}: {seen}"
                )
            deadline.check(f"waiting for {wanted}: {seen}")
            if set(seen.values()) == {wanted}:
                return
            deadline.sleep(10)

    def wait_for_refusal(
        self,
        reference: str,
        served: Tuple[int, str, List[str]],
        refused: Tuple[int, str, List[str]],
        timeout: float,
    ) -> None:
        """
        Wait until both ways to ask for a manifest refuse an archived one. The registry has still returned one after
        UpdateImageStorageClass, DescribeImages and BatchGetImage all said that it was archived.

        :param reference: A tag or a digest.
        :param served: What :meth:`pull_answers` gives for an ACTIVE image: each way may still answer so until then.
        :param refused: What it gives for an archived one.
        :param timeout: How long to wait, in seconds.
        :raise ValueError: if the registry or BatchGetImage answers in neither way.
        :raise TimeoutError: if they don't both refuse in time, with their last answer.
        """
        deadline = Deadline(timeout)
        while True:
            seen = self.pull_answers(reference)
            if seen[:2] not in (served[:2], refused[:2]) or seen[2] not in (
                served[2],
                refused[2],
            ):
                raise ValueError(
                    f"Pull {reference}: {seen}, neither {served} nor {refused}"
                )
            deadline.check(f"waiting for {reference} to be refused: {seen}")
            if seen == refused:
                return
            deadline.sleep(5)


class InspectorReader:
    """
    What Inspector says of the images of one repository.

    :param client: The Inspector client.
    :param repository: The repository's name. The same manifest may be in another one, with findings of its own.
    :param repository_arn: The repository's ARN.
    """

    SEVERITIES = ("HIGH", "CRITICAL")

    def __init__(self, client: Any, repository: str, repository_arn: str) -> None:
        self._client = client
        self._repository = repository
        self._repository_arn = repository_arn

    def findings(
        self, digest: str, status: Optional[str] = None
    ) -> Dict[str, Dict[str, Any]]:
        """
        :param digest: A platform image's digest.
        :param status: Ask Inspector only for the findings with this status. None asks for all.
        :return: The HIGH and CRITICAL findings on it in this repository, by ARN.
        """
        criteria = {
            "ecrImageRepositoryName": [
                {"comparison": "EQUALS", "value": self._repository}
            ],
            "ecrImageHash": [{"comparison": "EQUALS", "value": digest}],
            "severity": [
                {"comparison": "EQUALS", "value": severity}
                for severity in self.SEVERITIES
            ],
        }
        if status is not None:
            criteria["findingStatus"] = [{"comparison": "EQUALS", "value": status}]
        return {
            finding["findingArn"]: finding
            for page in self._client.get_paginator("list_findings").paginate(
                filterCriteria=criteria
            )
            for finding in page["findings"]
        }

    def wait_for_closed(
        self, digest: str, arns: Collection[str], timeout: float
    ) -> None:
        """
        Wait until Inspector has shown each finding as CLOSED, and shows none as ACTIVE on three reads in a row. A
        finding that is only missing isn't closed. One that was CLOSED on an earlier read and is missing now is.

        Each read asks twice: for the findings of every status, and for the ACTIVE ones only, as the cleanup does.
        Inspector has answered the second with a finding that the first had shown as CLOSED two seconds before.

        :param digest: The platform image's digest.
        :param arns: The findings that were ACTIVE on it.
        :param timeout: How long to wait, in seconds.
        :raise ValueError: if there are no findings to wait for.
        :raise TimeoutError: if one isn't CLOSED in time, or Inspector goes on showing one as ACTIVE.
        """
        if not arns:
            raise ValueError(f"{digest} had no ACTIVE findings that could close")
        deadline = Deadline(timeout)
        closed: Set[str] = set()
        agreed = 0
        while True:
            statuses = self._statuses(digest)
            still_active = self.findings(digest, "ACTIVE")
            closed |= {arn for arn, status in statuses.items() if status == "CLOSED"}
            left = {
                arn: statuses.get(arn, "missing") for arn in arns if arn not in closed
            }
            left.update(
                {arn: status for arn, status in statuses.items() if status != "CLOSED"}
            )
            left.update(dict.fromkeys(still_active, "ACTIVE"))
            agreed = 0 if left else agreed + 1
            LOG.info(
                "After %d s: %d of %d seen CLOSED, %d left, %d of them only when asked for the ACTIVE ones",
                deadline.elapsed,
                len(closed.intersection(arns)),
                len(arns),
                len(left),
                len([arn for arn in still_active if statuses.get(arn) != "ACTIVE"]),
            )
            deadline.check(f"{agreed} reads in a row with none left. Left: {left}")
            if agreed == 3:
                return
            deadline.sleep(20)

    def wait_for_coverage(
        self, digest: str, status: str, reason: str, timeout: float
    ) -> None:
        """
        Wait until Inspector's coverage of an image shows a status and its reason.

        :param digest: The platform image's digest.
        :param status: The scan status.
        :param reason: Its reason.
        :param timeout: How long to wait, in seconds.
        :raise TimeoutError: if it doesn't in time.
        """
        deadline = Deadline(timeout)
        while True:
            seen = [
                (record["scanStatus"]["statusCode"], record["scanStatus"]["reason"])
                for record in self._client.list_coverage(
                    filterCriteria={
                        "resourceId": [
                            {
                                "comparison": "EQUALS",
                                "value": f"{self._repository_arn}/{digest}",
                            }
                        ]
                    }
                )["coveredResources"]
            ]
            LOG.info("Inspector's coverage: %s", seen)
            deadline.check(f"coverage {seen}, waiting for {(status, reason)}")
            if seen == [(status, reason)]:
                return
            deadline.sleep(20)

    def wait_for_same_findings(
        self, digests: Sequence[str], timeout: float
    ) -> Dict[str, Set[str]]:
        """
        Wait until Inspector shows the same vulnerabilities as ACTIVE on every image, and at least one, on three reads
        in a row: it reports an image's findings over a few minutes.

        :param digests: The platform images' digests.
        :param timeout: How long to wait, in seconds.
        :return: The ACTIVE findings' ARNs of the last of the three reads, by image. No image has none.
        :raise TimeoutError: if it doesn't in time.
        """
        deadline = Deadline(timeout)
        previous: List[Set[str]] = []
        agreed = 0
        while True:
            active = {
                digest: {
                    arn: finding["title"]
                    for arn, finding in self.findings(digest).items()
                    if finding["status"] == "ACTIVE"
                }
                for digest in digests
            }
            titles = [set(found.values()) for found in active.values()]
            LOG.info(
                "HIGH and CRITICAL vulnerabilities: %s", [len(ids) for ids in titles]
            )
            same = bool(titles[0]) and all(ids == titles[0] for ids in titles)
            agreed = agreed + 1 if same and titles == previous else int(same)
            previous = titles
            deadline.check(f"{agreed} reads in a row that agree: {titles}")
            if agreed == 3:
                return {digest: set(found) for digest, found in active.items()}
            deadline.sleep(20)

    def wait_for_still_active(
        self, digest: str, arns: Collection[str], timeout: float
    ) -> None:
        """
        Check that Inspector closed none of an image's findings. A read may miss some, so wait for one that has all.

        :param digest: The platform image's digest.
        :param arns: The findings that were ACTIVE on it.
        :param timeout: How long to wait, in seconds.
        :raise ValueError: if one is CLOSED.
        :raise TimeoutError: if one isn't shown in time.
        """
        deadline = Deadline(timeout)
        while True:
            statuses = self._statuses(digest)
            other = {
                arn: statuses[arn]
                for arn in arns
                if arn in statuses and statuses[arn] != "ACTIVE"
            }
            if other:
                raise ValueError(f"No longer ACTIVE on {digest}: {other}")
            missing = set(arns) - set(statuses)
            deadline.check(f"missing on {digest}: {sorted(missing)}")
            if not missing:
                return
            deadline.sleep(20)

    def _statuses(self, digest: str) -> Dict[str, str]:
        """
        :param digest: The platform image's digest.
        :return: The status of each HIGH and CRITICAL finding on it, by ARN.
        """
        return {
            arn: finding["status"] for arn, finding in self.findings(digest).items()
        }


class ArchiveScenario:
    """
    Two images of one build: one is archived and restored, the other shows what would have happened anyway.

    :param session: The session of the test role.
    :param repository: The test's repository.
    :param docker: The docker command.
    :param directory: An empty directory for the build contexts.
    """

    ARCHIVED_TAG = "deployed-at-1"
    KEPT_TAG = "deployed-at-2"
    # DescribeImages has shown an archived image as ARCHIVED at once.
    ARCHIVE_TIMEOUT = 120
    # The registry has refused an archived image at once, and once still returned it a second after the archive.
    REFUSAL_TIMEOUT = 300
    # For one step: the manifests, then the index. AWS says up to 20 minutes. In the test account it took 9 to 16.
    RESTORE_TIMEOUT = 2400
    # Inspector has closed an archived image's findings, and reported a new image's, within a few minutes.
    INSPECTOR_TIMEOUT = 1800
    PREVIEW_TIMEOUT = 300
    # How long to give ECR to archive an index's manifests by itself, if it did that.
    CASCADE_WAIT = 60
    PULLED = (200, "", [])
    REFUSED = (404, "MANIFEST_INACCESSIBLE", ["ImageInaccessible"])

    def __init__(
        self,
        session: boto3.Session,
        repository: ArchiveRepository,
        docker: Docker,
        directory: Path,
    ) -> None:
        self._repository = repository
        self._inspector = InspectorReader(
            session.client("inspector2", region_name=repository.region),
            repository.name,
            repository.arn,
        )
        self._docker = docker
        self._directory = directory

    def run(self) -> None:
        """
        Push, archive and restore, and check what ECR and Inspector say at each step.
        """
        self._push()
        archived = self._repository.read_index(self.ARCHIVED_TAG)
        kept = self._repository.read_index(self.KEPT_TAG)
        LOG.info("archived %s, kept %s", archived, kept)
        findings = self._inspector.wait_for_same_findings(
            [archived["platform"], kept["platform"]], self.INSPECTOR_TIMEOUT
        )
        pushed = self._repository.describe()
        # With one candidate to keep, the rule deletes the older image. This is what archiving it changes.
        assert archived["index"] in self._expiring()

        self._archive(archived, kept)
        self._check_archived(archived, kept, findings)
        self._restore(archived)
        self._check_restored(archived, kept, pushed)

    def _push(self) -> None:
        """
        Build and push the two images, the one to archive first. They differ in one small file.
        """
        docker_login(self._repository.ecr)
        with self._docker.builder() as builder:
            for tag in (self.ARCHIVED_TAG, self.KEPT_TAG):
                context = self._directory / tag
                context.mkdir()
                (context / "image.txt").write_text(f"{tag}\n")
                (context / "Dockerfile").write_text(
                    f"FROM {VULNERABLE_BASE}\nCOPY image.txt /image.txt\n"
                )
                buildx_push(builder, str(context), f"{self._repository.url}:{tag}")

    def _archive(self, archived: Mapping[str, str], kept: Mapping[str, str]) -> None:
        """
        Archive the index, then its manifests: ECR takes no other order, and does nothing by itself.

        :param archived: The digests of the image to archive.
        :param kept: The other image's digests.
        """
        repository = self._repository
        children = [archived["platform"], archived["attestation"]]
        for digest in children:
            assert archived["index"] in repository.refusal(digest, "ARCHIVE")
        assert repository.set_storage_class(archived["index"], "ARCHIVE") == ARCHIVED
        repository.wait_for_status(
            [archived["index"]], ARCHIVED, [ACTIVE], self.ARCHIVE_TIMEOUT
        )
        time.sleep(self.CASCADE_WAIT)
        assert repository.statuses(children) == dict.fromkeys(children, ACTIVE)
        for reference, answer in (
            (self.ARCHIVED_TAG, self.REFUSED),
            (archived["index"], self.REFUSED),
            (archived["platform"], self.PULLED),
        ):
            assert repository.pull_answers(reference) == answer, reference

        for digest in children:
            assert repository.set_storage_class(digest, "ARCHIVE") == ARCHIVED
        repository.wait_for_status(
            archived.values(), ARCHIVED, [ACTIVE], self.ARCHIVE_TIMEOUT
        )
        assert repository.statuses(kept.values()) == dict.fromkeys(
            kept.values(), ACTIVE
        )

    def _check_archived(
        self,
        archived: Mapping[str, str],
        kept: Mapping[str, str],
        findings: Mapping[str, Set[str]],
    ) -> None:
        """
        Check that the archived image has its tag, can't be pulled, and has no open findings.

        :param archived: The archived image's digests.
        :param kept: The other image's digests.
        :param findings: The findings that were ACTIVE before the archive, by platform image.
        """
        repository, inspector = self._repository, self._inspector
        details = repository.describe()
        assert details[archived["index"]].get("imageTags") == [self.ARCHIVED_TAG]
        # A caller that names no status doesn't see it.
        assert repository.describe_unfiltered() == set(kept.values())

        for reference in (self.ARCHIVED_TAG, archived["index"], archived["platform"]):
            repository.wait_for_refusal(
                reference, self.PULLED, self.REFUSED, self.REFUSAL_TIMEOUT
            )
        # Docker's words depend on the host: ECR's own, or just "not found". A failed login has others.
        self._docker.check_refused(
            f"{repository.url}:{self.ARCHIVED_TAG}", "inaccessible state|not found"
        )
        # The registry still returns the other image, so it refuses the archived one for being archived.
        for reference in (self.KEPT_TAG, kept["index"], kept["platform"]):
            assert repository.pull_answers(reference) == self.PULLED, reference
        self._docker.pull(f"{repository.url}:{self.KEPT_TAG}")

        inspector.wait_for_closed(
            archived["platform"],
            findings[archived["platform"]],
            self.INSPECTOR_TIMEOUT,
        )
        inspector.wait_for_coverage(
            archived["platform"], "INACTIVE", "IMAGE_ARCHIVED", self.INSPECTOR_TIMEOUT
        )
        # Inspector didn't close them for another reason.
        inspector.wait_for_still_active(
            kept["platform"], findings[kept["platform"]], self.INSPECTOR_TIMEOUT
        )
        # The image is outside the lifecycle's rule, and doesn't count in it.
        assert self._expiring() == set()

    def _restore(self, archived: Mapping[str, str]) -> None:
        """
        Restore the manifests, then the index: ECR refuses the index until they are ACTIVE.

        :param archived: The archived image's digests.
        """
        repository = self._repository
        children = [archived["platform"], archived["attestation"]]
        self._check_index_refused(archived["index"], children, ARCHIVED)
        for digest in children:
            assert repository.set_storage_class(digest, "STANDARD") == ACTIVATING
        self._check_index_refused(archived["index"], children, ACTIVATING)
        repository.wait_for_status(
            children, ACTIVE, [ARCHIVED, ACTIVATING], self.RESTORE_TIMEOUT
        )
        # The index doesn't follow its manifests.
        assert repository.statuses([archived["index"]]) == {archived["index"]: ARCHIVED}

        status = repository.set_storage_class(archived["index"], "STANDARD")
        assert status == ACTIVATING
        repository.wait_for_status(
            [archived["index"]], ACTIVE, [ARCHIVED, ACTIVATING], self.RESTORE_TIMEOUT
        )

    def _check_index_refused(
        self, index: str, children: Collection[str], status: str
    ) -> None:
        """
        :param index: The archived index's digest.
        :param children: The digests of what it references.
        :param status: The status they have, which ECR's reason must give, with one of them.
        """
        reason = self._repository.refusal(index, "STANDARD")
        assert f"in {status} state" in reason, reason
        assert any(digest in reason for digest in children), reason

    def _check_restored(
        self,
        archived: Mapping[str, str],
        kept: Mapping[str, str],
        pushed: Mapping[str, Mapping[str, Any]],
    ) -> None:
        """
        Check that the restored image is what it was, that Inspector reports on it again, and its place in the
        lifecycle's count.

        :param archived: The restored image's digests.
        :param kept: The other image's digests.
        :param pushed: DescribeImages' details from before the archive, by digest.
        """
        repository, inspector = self._repository, self._inspector
        details = repository.describe()
        for digest in archived.values():
            detail = details[digest]
            LOG.info("Restored: %s", detail)
            assert detail["imagePushedAt"] == pushed[digest]["imagePushedAt"]
            assert detail["lastActivatedAt"] > detail["lastArchivedAt"]
        assert details[archived["index"]].get("imageTags") == [self.ARCHIVED_TAG]
        self._docker.pull(f"{repository.url}:{self.ARCHIVED_TAG}")

        inspector.wait_for_coverage(
            archived["platform"], "ACTIVE", "SUCCESSFUL", self.INSPECTOR_TIMEOUT
        )
        # The same as on the other image, not as before: Inspector may learn of a vulnerability while the test runs.
        inspector.wait_for_same_findings(
            [archived["platform"], kept["platform"]], self.INSPECTOR_TIMEOUT
        )
        # Restored last, pushed first: the rule still deletes it, and the cleanup's rules say the same.
        assert archived["index"] in self._expiring()
        assert repository.rollback_candidates(count=1) == {kept["index"]}

    def _expiring(self) -> Set[str]:
        """
        :return: The digests the module's lifecycle would delete if it kept one rollback candidate.
        """
        return self._repository.expiring(count=1, timeout=self.PREVIEW_TIMEOUT)
