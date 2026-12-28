"""
Deletes the images of one ECR repository that Inspector reports vulnerable and that nothing protects, and if asked,
archives the rollback candidates whose fix is deployed.

A run reads the repository, Inspector, the repository's policy, and what ECS and Lambda run in the repository's account
and Region; decides (see ``selection``); reads again the candidates' pull records and the running ECS tasks; then
deletes and archives up to the cap, or in a dry run, only logs what it would. Any error from AWS, throttling that
outlasts the retries, or a page it can't read fails the run before it deletes anything: the monitored Lambda alarms.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

import selection
from selection import (
    Evidence,
    Plan,
    Removal,
    Repository,
    Runtime,
    RuntimeBuilder,
    Settings,
)

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

# Throttling and transient errors are retried; once the retries run out, the error fails the run.
BOTO_CONFIG = Config(retries={"mode": "standard", "max_attempts": 10})
# BatchGetImage and BatchDeleteImage take at most 100 image ids; ECS's DescribeTasks 100 tasks, DescribeServices 10
# services, DescribeServiceDeployments and DescribeServiceRevisions 20 ARNs, all of one service.
BATCH_SIZE = 100
TASKS_BATCH_SIZE = 100
SERVICES_BATCH_SIZE = 10
REVISIONS_BATCH_SIZE = 20
# ListFindings takes at most 10 values of one filter.
FINDINGS_FILTER_SIZE = 10
ACCEPTED_MEDIA_TYPES = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.v1+prettyjws",
]
# Botocore drops the fields its model doesn't know. Without these, every image would look unused or never pulled, the
# archived ones would stay hidden, or what ECS and Lambda run would go unseen.
REQUIRED_MODEL_FIELDS = {
    ("inspector2", "EcrContainerImageMetadata"): ("inUseCount", "lastInUseAt"),
    ("ecr", "DescribeImagesFilter"): ("imageStatus",),
    ("ecr", "ImageDetail"): (
        "imageStatus",
        "lastRecordedPullTime",
        "lastArchivedAt",
        "lastActivatedAt",
    ),
    ("ecs", "Container"): ("image", "imageDigest"),
    ("ecs", "Service"): (
        "deployments",
        "taskSets",
        "taskDefinition",
        "deploymentController",
        "currentServiceDeployment",
        "currentServiceRevisions",
    ),
    ("ecs", "ServiceDeployment"): (
        "targetServiceRevision",
        "sourceServiceRevisions",
        "rollback",
    ),
    ("ecs", "ServiceRevision"): ("containerImages", "taskDefinition"),
    ("ecs", "ContainerImage"): ("image", "imageDigest"),
    ("ecs", "ContainerDefinition"): ("image", "versionConsistency"),
    ("lambda", "FunctionConfiguration"): ("PackageType", "Version"),
    ("lambda", "FunctionCodeLocation"): ("ImageUri", "ResolvedImageUri"),
}
# For about five minutes after an image's first pull shows, DescribeImages answers flap: in the test account, 22% to 60%
# of reads lost the pull time, in runs of up to 18 s. So the images judged never pulled are read again before the job
# deletes: 13 reads, 10 s apart, a span of 2 minutes. Replayed against the reads that measured the flapping, that
# schedule lost the pull in none of about 15,000 start times. It fits the function's timeout, 300 s at least.
RECHECK_READS = 13
RECHECK_INTERVAL = 10.0
# The status of an image the run was about to delete or archive, and ECR no longer lists.
NOT_LISTED = "NOT_LISTED"

# The digests in ECR's reason for a refusal: the indexes that reference the image.
_DIGESTS = re.compile(r"sha256:[0-9a-f]{64}")


class CleanupError(RuntimeError):
    """The run can't go on safely."""


class DeletionError(CleanupError):
    """
    A deletion that failed part way.

    :param message: What failed.
    :param deleted: The digests ECR deleted before it failed.
    """

    def __init__(self, message: str, deleted: Sequence[str]) -> None:
        super().__init__(message)
        self.deleted = list(deleted)


class ArchiveError(CleanupError):
    """
    An archive that failed part way.

    :param message: What failed.
    :param archived: The digests ECR archived before it failed.
    """

    def __init__(self, message: str, archived: Sequence[str]) -> None:
        super().__init__(message)
        self.archived = list(archived)


@dataclass(frozen=True)
class Clients:
    """
    The AWS clients a run uses, all in the repository's account and Region.

    :param ecr: ECR.
    :param inspector: Inspector2.
    :param ecs: ECS.
    :param lambda_: Lambda.
    """

    ecr: Any
    inspector: Any
    ecs: Any
    lambda_: Any

    @classmethod
    def in_region(cls, region: str) -> "Clients":
        """
        :param region: The repository's Region.
        :return: The clients, with the retries of ``BOTO_CONFIG``.
        """
        return cls(
            **{
                name: boto3.client(service, region_name=region, config=BOTO_CONFIG)
                for name, service in (
                    ("ecr", "ecr"),
                    ("inspector", "inspector2"),
                    ("ecs", "ecs"),
                    ("lambda_", "lambda"),
                )
            }
        )


class ImagesAgain:
    """
    What ECR says of the images again, right before the run acts on them.

    :param settings: The job's settings.
    :param ecr: An ECR client.
    """

    def __init__(self, settings: Settings, ecr: Any) -> None:
        self._settings = settings
        self._ecr = ecr

    def read(self, digests: Sequence[str]) -> List[Dict[str, Any]]:
        """
        Read images with DescribeImages, ``RECHECK_READS`` times, ``RECHECK_INTERVAL`` seconds apart.

        :param digests: The images.
        :return: What each read gave of each image, in order: a pull, a tag or a status that only one read shows counts.
        :raise CleanupError: if ECR doesn't return one of them.
        """
        found: List[Dict[str, Any]] = []
        for number in range(RECHECK_READS):
            if number and digests:
                time.sleep(RECHECK_INTERVAL)
            for chunk in _chunks(digests, BATCH_SIZE):
                details = self._ecr.describe_images(
                    registryId=self._settings.registry_id,
                    repositoryName=self._settings.repository_name,
                    imageIds=[{"imageDigest": digest} for digest in chunk],
                )["imageDetails"]
                missing = sorted(
                    set(chunk) - {detail["imageDigest"] for detail in details}
                )
                if missing:
                    raise CleanupError(f"ECR didn't return the images {missing}")
                found.extend(details)
        return found

    def read_all(self, known: Iterable[str]) -> List[Dict[str, Any]]:
        """
        Read the whole repository once more.

        :param known: Every image the first read showed.
        :return: Every image, whatever its status, as DescribeImages gives it now. A known one that isn't among them, as
            the lifecycle or someone deleted it meanwhile, has the status ``NOT_LISTED``: so the run leaves the rest of
            a candidate for the next one, and compares no candidate with an image that is gone.
        """
        details = read_images(self._settings, self._ecr)
        listed = {detail["imageDigest"] for detail in details}
        return details + [
            {"imageDigest": digest, "imageStatus": NOT_LISTED}
            for digest in known
            if digest not in listed
        ]


class DeployedFindings:
    """
    What Inspector finds in the images in use or retained.

    :param settings: The job's settings.
    :param inspector: An Inspector2 client.
    """

    def __init__(self, settings: Settings, inspector: Any) -> None:
        self._settings = settings
        self._inspector = inspector

    def read(self, digests: Sequence[str], evidence: Evidence) -> Evidence:
        """
        Read every finding on some images, suppressed ones too, whatever its severity, and whether it has a fix or not.

        :param digests: The images.
        :param evidence: What Inspector said so far.
        :return: The evidence with the ids of the vulnerabilities found in each, and the findings that name no image.
        """
        found: Dict[str, Set[Optional[str]]] = {digest: set() for digest in digests}
        unplaced: Set[str] = set()
        for chunk in _chunks(digests, FINDINGS_FILTER_SIZE):
            pages = self._inspector.get_paginator("list_findings").paginate(
                filterCriteria={
                    "awsAccountId": [_equals(self._settings.registry_id)],
                    "ecrImageRepositoryName": [_equals(self._settings.repository_name)],
                    "resourceType": [_equals("AWS_ECR_CONTAINER_IMAGE")],
                    "findingStatus": [_equals("ACTIVE"), _equals("SUPPRESSED")],
                    "ecrImageHash": [_equals(digest) for digest in chunk],
                },
                PaginationConfig={"PageSize": 100},
            )
            for page in pages:
                for finding in page["findings"]:
                    images = Evidence.digests_of(finding)
                    if images is None:
                        unplaced.add(
                            finding.get("findingArn", "a finding without an ARN")
                        )
                    for digest in found.keys() & (images or ()):
                        found[digest].add(Evidence.vulnerability_id_of(finding))
        return evidence.with_all_vulnerability_ids(
            {digest: frozenset(ids) for digest, ids in found.items()},
            frozenset(unplaced),
        )


class Remover:
    """
    Deletes or archives images, one unit at a time, and logs what ECR did.

    :param settings: The job's settings.
    :param ecr: An ECR client.
    :param unread: The indexes in the archive, whose manifests the job couldn't read.
    """

    def __init__(self, settings: Settings, ecr: Any, unread: FrozenSet[str]) -> None:
        self._settings = settings
        self._ecr = ecr
        self._unread = unread

    # --- Public methods ---

    def remove(self, removal: Removal) -> bool:
        """
        :param removal: What to delete or archive, in order.
        :return: True if ECR deleted or archived any of it.
        :raise DeletionError: if a deletion fails.
        :raise ArchiveError: if an archive fails.
        """
        if removal.action == selection.ARCHIVE:
            return self._archive(removal)
        return self._delete(removal)

    # --- Private methods ---

    def _delete(self, removal: Removal) -> bool:
        """
        :param removal: What to delete.
        :return: False if an index in the archive references its root: it is kept whole.
        :raise DeletionError: if a deletion fails.
        """
        root = removal.verdict.unit.root
        deleted: List[str] = []
        held: Dict[str, List[str]] = {}
        for batch in removal.batches:
            try:
                deleted.extend(
                    delete_images(self._settings, self._ecr, batch, self._unread, held)
                )
            except DeletionError as error:
                _log(
                    "delete_failed",
                    self._settings,
                    dict(
                        removal.describe(),
                        deleted_digests=deleted + error.deleted,
                        error=str(error),
                    ),
                )
                raise
            if root in held:
                kept = replace(
                    removal.verdict,
                    reasons=frozenset({selection.IN_ARCHIVED_INDEX}),
                    may_belong_to=tuple(held[root]),
                )
                _log(
                    "kept",
                    self._settings,
                    dict(kept.describe(), reasons=sorted(kept.reasons)),
                )
                return False
        facts = removal.describe()
        facts["digests"] = [digest for digest in facts["digests"] if digest not in held]
        facts["kept_for_another_index"] += list(held)
        _log("deleted", self._settings, facts)
        return True

    def _archive(self, removal: Removal) -> bool:
        """
        Archive the images one after the other: ECR takes an index first, then what it references. What the run archived
        stays so when a call fails.

        :param removal: What to archive.
        :return: False if every image of it was deleted meanwhile, so ECR archived none.
        :raise ArchiveError: if ECR refuses to archive one, or a call fails.
        """
        archived: List[str] = []
        missing: List[str] = []
        for digest in removal.digests:
            try:
                (archived if self._archive_image(digest) else missing).append(digest)
            except CleanupError as error:
                _log(
                    "archive_failed",
                    self._settings,
                    dict(
                        removal.describe(),
                        archived_digests=archived,
                        missing_digests=missing,
                        error=str(error),
                    ),
                )
                raise ArchiveError(str(error), archived) from error
        facts = dict(removal.describe(), digests=archived)
        if missing:
            facts["missing_digests"] = missing
        _log("archived" if archived else "already_deleted", self._settings, facts)
        return bool(archived)

    def _archive_image(self, digest: str) -> bool:
        """
        :param digest: An image.
        :return: True if ECR archived it; False if it isn't in the repository any more.
        :raise CleanupError: if ECR refuses, the call fails, or its answer shows another status.
        """
        try:
            status = self._ecr.update_image_storage_class(
                registryId=self._settings.registry_id,
                repositoryName=self._settings.repository_name,
                imageId={"imageDigest": digest},
                targetStorageClass="ARCHIVE",
            ).get("imageStatus")
        except (BotoCoreError, ClientError) as error:
            if (
                isinstance(error, ClientError)
                and error.response.get("Error", {}).get("Code")
                == "ImageNotFoundException"
            ):
                return False
            raise CleanupError(
                f"UpdateImageStorageClass failed for {digest}: {error}"
            ) from error
        if status != selection.ARCHIVED:
            raise CleanupError(
                f"ECR was asked to archive {digest}, and shows it as {status}"
            )
        return True


def lambda_handler(event: Mapping[str, Any], context: Any) -> Dict[str, Any]:
    """
    The Lambda's entry point. The event is ignored: the schedule only triggers a run.

    :param event: The EventBridge event.
    :param context: The Lambda context.
    :return: The run's summary.
    """
    settings = Settings.from_environment(os.environ)
    return run(settings, Clients.in_region(settings.region), datetime.now(timezone.utc))


def run(settings: Settings, clients: Clients, now: datetime) -> Dict[str, Any]:
    """
    Read, decide, act.

    :param settings: The job's settings.
    :param clients: The clients, in the repository's Region.
    :param now: The time of the run.
    :return: The run's summary.
    :raise CleanupError: if the run can't read what it needs, or ECR refuses a deletion or an archive.
    """
    check_models(clients)
    plan = decide(settings, clients, now)
    return execute(settings, clients.ecr, plan)


def check_models(clients: Clients) -> None:
    """
    Fail unless botocore's models have the fields the rules read.

    :param clients: The clients.
    :raise CleanupError: if a field is missing.
    """
    by_service = {
        "ecr": clients.ecr,
        "inspector2": clients.inspector,
        "ecs": clients.ecs,
        "lambda": clients.lambda_,
    }
    for (service, shape), fields in REQUIRED_MODEL_FIELDS.items():
        members = by_service[service].meta.service_model.shape_for(shape).members
        missing = [name for name in fields if name not in members]
        if missing:
            raise CleanupError(
                f"botocore {service} models {shape} without {missing}: the package's boto3 is too old to judge."
            )


def decide(settings: Settings, clients: Clients, now: datetime) -> Plan:
    """
    Read the repository, Inspector, the repository's policy, ECS and Lambda, and decide.

    :param settings: The job's settings.
    :param clients: The clients.
    :param now: The time of the run.
    :return: The plan.
    """
    details = read_images(settings, clients.ecr)
    repository = Repository.build(
        details, read_manifests(settings, clients.ecr, details)
    )
    evidence = Evidence.build(
        read_findings(settings, clients.inspector),
        read_coverage(settings, clients.inspector),
        settings,
    )
    view = read_view(settings, clients)
    plan = selection.plan(repository, evidence, view, settings, now)
    deployed = plan.baseline.digests if settings.archive_superseded else ()
    findings = DeployedFindings(settings, clients.inspector)
    if deployed:
        # A candidate is superseded by a finding that no image in use or retained has, so those images' findings are
        # read by themselves: the first read leaves out the less severe ones, and those without a fix.
        evidence = findings.read(deployed, evidence)
        plan = selection.plan(repository, evidence, view, settings, now)
    # One answer isn't enough to delete: read again the records of every candidate's runnable manifests, then the
    # running ECS tasks, right before deleting, to catch a pull or a task that started during the run. Last, look at
    # the whole repository once more: a tag, a restore or an archive that came meanwhile may be on any manifest, or on
    # an index in the archive, and an image pushed meanwhile may be in use, or share a candidate's manifest. What a read
    # shows can only protect more (selection.plan's earlier sees to it), so judging again with it needs no further read.
    digests = plan.recheck_digests
    if not plan.candidates:
        return plan
    details, tasks = recheck(settings, clients, digests)
    if plan.supersedes:
        # Inspector's answers may miss a finding now and then: what either read shows counts.
        evidence = findings.read(deployed, evidence)
    last_look = ImagesAgain(settings, clients.ecr).read_all(repository.images)
    late = [
        detail for detail in last_look if detail["imageDigest"] not in repository.images
    ]
    seen_again = repository.with_details(
        details + last_look, read_manifests(settings, clients.ecr, late)
    )
    # Only a pull newer than the first read's says something new.
    newer = {
        digest: seen_again.images[digest].last_pulled_at
        for digest in digests
        if seen_again.images[digest].last_pulled_at
        != repository.images[digest].last_pulled_at
    }
    rejudged = selection.plan(
        seen_again, evidence, view.merged(tasks), settings, now, earlier=plan
    )
    still = {verdict.unit.root for verdict in rejudged.candidates}
    dropped = tuple(
        verdict.unit.root
        for verdict in plan.candidates
        if verdict.unit.root not in still
    )
    facts = {
        "read_again": digests,
        "pulled": {digest: moment.isoformat() for digest, moment in newer.items()},
        "dropped": list(dropped),
    }
    if seen_again.late:
        facts["late"] = sorted(seen_again.late)
    _log("recheck", settings, facts)
    return replace(rejudged, pulled_on_recheck=tuple(newer), dropped_on_recheck=dropped)


def recheck(
    settings: Settings, clients: Clients, digests: Sequence[str]
) -> Tuple[List[Dict[str, Any]], Runtime]:
    """
    Read again, right before deleting: the records of the candidates' runnable manifests, then the running ECS tasks.

    :param settings: The job's settings.
    :param clients: The clients.
    :param digests: The candidates' runnable manifests.
    :return: What each read gave of each manifest, in order, and what the running tasks name.
    """
    details = ImagesAgain(settings, clients.ecr).read(digests)
    builder = RuntimeBuilder(settings)
    read_ecs(clients.ecs, builder, services=False)
    return details, builder.build()


def read_view(settings: Settings, clients: Clients) -> Runtime:
    """
    Read what can run the repository's images: the repository's and the registry's policies, ECS and Lambda.

    :param settings: The job's settings.
    :param clients: The clients.
    :return: The view.
    """
    builder = RuntimeBuilder(settings)
    builder.add_repository_policy(read_repository_policy(settings, clients.ecr))
    builder.add_registry_policy(read_registry_policy(clients.ecr))
    read_ecs(clients.ecs, builder, services=True)
    read_lambda(clients.lambda_, builder)
    return builder.build()


def read_repository_policy(settings: Settings, ecr: Any) -> Optional[str]:
    """
    :param settings: The job's settings.
    :param ecr: An ECR client.
    :return: The repository's policy, or None if it has none.
    """
    try:
        return ecr.get_repository_policy(
            registryId=settings.registry_id, repositoryName=settings.repository_name
        )["policyText"]
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == (
            "RepositoryPolicyNotFoundException"
        ):
            return None
        raise


def read_registry_policy(ecr: Any) -> Optional[str]:
    """
    :param ecr: An ECR client in the repository's Region.
    :return: The registry's policy, which may let another account pull from any repository, or None if it has none.
    """
    try:
        return ecr.get_registry_policy()["policyText"]
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == (
            "RegistryPolicyNotFoundException"
        ):
            return None
        raise


def read_ecs(ecs: Any, builder: RuntimeBuilder, services: bool) -> None:
    """
    Read every cluster's running tasks, and if asked, every service's deployed task definitions and the service
    revisions it runs or may go back to.

    :param ecs: An ECS client.
    :param builder: Where the uses go.
    :param services: Read the services too.
    :raise CleanupError: if ECS doesn't describe a task, service, service deployment or service revision it listed.
    """
    found: List[Tuple[str, Mapping[str, Any]]] = []
    for cluster in _paginate(ecs, "list_clusters", "clusterArns"):
        builder.add_cluster()
        task_arns = _paginate(
            ecs, "list_tasks", "taskArns", cluster=cluster, desiredStatus="RUNNING"
        )
        for chunk in _chunks(task_arns, TASKS_BATCH_SIZE):
            response = ecs.describe_tasks(cluster=cluster, tasks=list(chunk))
            for task in _described(response, "tasks", "taskArn", chunk, "tasks"):
                builder.add_task(cluster, task)
        if not services:
            continue
        service_arns = _paginate(ecs, "list_services", "serviceArns", cluster=cluster)
        for chunk in _chunks(service_arns, SERVICES_BATCH_SIZE):
            response = ecs.describe_services(cluster=cluster, services=list(chunk))
            found.extend(
                (cluster, service)
                for service in _described(
                    response, "services", "serviceArn", chunk, "services"
                )
            )
    # The current deployments of the services whose controller resolves tags: the revisions they replace, and the one
    # they roll back to.
    deployments = describe_by_service(
        ecs.describe_service_deployments,
        "serviceDeploymentArns",
        "serviceDeployments",
        "serviceDeploymentArn",
        {
            service["serviceArn"]: (
                [service["currentServiceDeployment"]]
                if selection.resolves_tags(service)
                and service.get("currentServiceDeployment")
                else []
            )
            for _, service in found
        },
        "service deployments",
    )
    revision_arns = {
        service["serviceArn"]: (
            selection.service_revision_arns(
                service, deployments.get(service.get("currentServiceDeployment"))
            )
            if selection.resolves_tags(service)
            else []
        )
        for _, service in found
    }
    revisions = describe_by_service(
        ecs.describe_service_revisions,
        "serviceRevisionArns",
        "serviceRevisions",
        "serviceRevisionArn",
        revision_arns,
        "service revisions",
    )
    task_definitions: Dict[str, Mapping[str, Any]] = {}
    for arn in sorted(
        {
            arn
            for _, service in found
            for arn in selection.deployed_task_definitions(service)
        }
    ):
        task_definitions[arn] = ecs.describe_task_definition(taskDefinition=arn)[
            "taskDefinition"
        ]
        builder.add_task_definition()
    for cluster, service in found:
        builder.add_service(
            cluster,
            service,
            [
                task_definitions[arn]
                for arn in selection.deployed_task_definitions(service)
            ],
            [revisions[arn] for arn in revision_arns[service["serviceArn"]]],
        )


def read_lambda(lambda_: Any, builder: RuntimeBuilder) -> None:
    """
    Read the image of every version of every container image function: a rollback to a version runs its image.

    :param lambda_: A Lambda client.
    :param builder: Where the uses go.
    """
    for function in _paginate(
        lambda_, "list_functions", "Functions", FunctionVersion="ALL"
    ):
        if function.get("PackageType") != "Image":
            continue
        code = lambda_.get_function(
            FunctionName=function["FunctionName"], Qualifier=function["Version"]
        )["Code"]
        builder.add_function_version(function, code)


def read_images(settings: Settings, ecr: Any) -> List[Dict[str, Any]]:
    """
    :param settings: The job's settings.
    :param ecr: An ECR client.
    :return: Every image in the repository, archived ones included.
    """
    details: List[Dict[str, Any]] = []
    pages = ecr.get_paginator("describe_images").paginate(
        registryId=settings.registry_id,
        repositoryName=settings.repository_name,
        filter={"tagStatus": "ANY", "imageStatus": "ANY"},
        PaginationConfig={"PageSize": 1000},
    )
    for page in pages:
        details.extend(page["imageDetails"])
    return details


def read_manifests(
    settings: Settings, ecr: Any, details: Sequence[Mapping[str, Any]]
) -> Dict[str, Dict[str, Any]]:
    """
    Read the manifest of every ACTIVE index, and of every ACTIVE image whose media type ECR didn't give. ECR returns no
    manifest of an image in the archive, or on its way back.

    :param settings: The job's settings.
    :param ecr: An ECR client.
    :param details: The repository's images.
    :return: The parsed manifests, by digest.
    :raise CleanupError: if ECR doesn't return one of them.
    """
    wanted = [
        detail["imageDigest"]
        for detail in details
        if detail.get("imageStatus") == selection.ACTIVE
        and selection.needs_manifest(detail.get("imageManifestMediaType"))
    ]
    manifests: Dict[str, Dict[str, Any]] = {}
    for chunk in _chunks(wanted, BATCH_SIZE):
        response = ecr.batch_get_image(
            registryId=settings.registry_id,
            repositoryName=settings.repository_name,
            imageIds=[{"imageDigest": digest} for digest in chunk],
            acceptedMediaTypes=ACCEPTED_MEDIA_TYPES,
        )
        if response.get("failures"):
            raise CleanupError(
                f"ECR didn't return these manifests: {response['failures']}"
            )
        for image in response["images"]:
            manifests[image["imageId"]["imageDigest"]] = selection.parse_manifest(
                image["imageManifest"]
            )
    missing = sorted(set(wanted) - set(manifests))
    if missing:
        raise CleanupError(f"ECR didn't return the manifests of {missing}")
    return manifests


def read_findings(settings: Settings, inspector: Any) -> List[Dict[str, Any]]:
    """
    :param settings: The job's settings.
    :param inspector: An Inspector2 client.
    :return: The ACTIVE findings on the repository's images, at or above the least severity, with a fix available.
    """
    findings: List[Dict[str, Any]] = []
    pages = inspector.get_paginator("list_findings").paginate(
        filterCriteria={
            "awsAccountId": [_equals(settings.registry_id)],
            "ecrImageRepositoryName": [_equals(settings.repository_name)],
            "resourceType": [_equals("AWS_ECR_CONTAINER_IMAGE")],
            "findingStatus": [_equals("ACTIVE")],
            # Values of one filter are OR'ed.
            "severity": [_equals(severity) for severity in settings.severities],
            "fixAvailable": [_equals("YES")],
        },
        PaginationConfig={"PageSize": 100},
    )
    for page in pages:
        findings.extend(page["findings"])
    return findings


def read_coverage(settings: Settings, inspector: Any) -> List[Dict[str, Any]]:
    """
    :param settings: The job's settings.
    :param inspector: An Inspector2 client.
    :return: The coverage records of the repository's images.
    """
    records: List[Dict[str, Any]] = []
    pages = inspector.get_paginator("list_coverage").paginate(
        filterCriteria={
            "accountId": [_equals(settings.registry_id)],
            "ecrRepositoryName": [_equals(settings.repository_name)],
            "resourceType": [_equals("AWS_ECR_CONTAINER_IMAGE")],
        },
        PaginationConfig={"PageSize": 200},
    )
    for page in pages:
        records.extend(page["coveredResources"])
    return records


def execute(settings: Settings, ecr: Any, plan: Plan) -> Dict[str, Any]:
    """
    Delete and archive what the plan says, or in a dry run, only log it. Log one line per image, and one summary line.

    :param settings: The job's settings.
    :param ecr: An ECR client.
    :param plan: The plan.
    :return: The run's summary.
    :raise DeletionError: if a deletion fails. A ``delete_failed`` line names the image and the digests ECR deleted
        before the failure, as a deletion can't be undone.
    :raise ArchiveError: if an archive fails. An ``archive_failed`` line names the image and the digests ECR archived.
    """
    summary = plan.summary(settings)
    remover = Remover(settings, ecr, plan.unread)
    for verdict in plan.kept:
        _log(
            "kept", settings, dict(verdict.describe(), reasons=sorted(verdict.reasons))
        )
    for removal in plan.removals:
        if settings.dry_run:
            _log(f"would_{removal.action}", settings, removal.describe())
        elif not remover.remove(removal):
            summary[f"{removal.action}d"] -= 1
    for verdict in plan.left_by_cap:
        _log("left_by_cap", settings, verdict.describe())
    LOG.info(json.dumps({"summary": summary}, sort_keys=True))
    return summary


def delete_images(
    settings: Settings,
    ecr: Any,
    digests: Sequence[str],
    unread: FrozenSet[str] = frozenset(),
    held: Optional[Dict[str, List[str]]] = None,
) -> List[str]:
    """
    Delete images by digest. An image already gone counts as deleted. One that only indexes in the archive reference
    stays: the job can't read those indexes, so it learns that from ECR's refusal.

    :param settings: The job's settings.
    :param ecr: An ECR client.
    :param digests: The digests.
    :param unread: The indexes in the archive.
    :param held: Gets the images those indexes hold, each with the indexes ECR named.
    :return: The digests ECR deleted, as its answers name them.
    :raise DeletionError: if ECR refuses to delete one for another reason, e.g. ImageReferencedByManifestList by an
        ACTIVE index, or a call fails. It holds the digests ECR deleted before: BatchDeleteImage deletes the rest of a
        batch when it refuses some.
    """
    deleted: List[str] = []
    for chunk in _chunks(digests, BATCH_SIZE):
        try:
            response = ecr.batch_delete_image(
                registryId=settings.registry_id,
                repositoryName=settings.repository_name,
                imageIds=[{"imageDigest": digest} for digest in chunk],
            )
        except (BotoCoreError, ClientError) as error:
            raise DeletionError(f"BatchDeleteImage failed: {error}", deleted) from error
        for image_id in response.get("imageIds", []):
            digest = image_id.get("imageDigest")
            if digest is not None and digest not in deleted:
                deleted.append(digest)
        refused = []
        for failure in response.get("failures", []):
            if failure.get("failureCode") == "ImageNotFound":
                continue
            holders = _DIGESTS.findall(failure.get("failureReason") or "")
            if (
                held is not None
                and failure.get("failureCode") == "ImageReferencedByManifestList"
                and holders
                and unread.issuperset(holders)
            ):
                held[failure["imageId"]["imageDigest"]] = holders
                continue
            refused.append(failure)
        if refused:
            raise DeletionError(f"ECR refused to delete: {refused}", deleted)
    return deleted


def describe_by_service(
    describe: Any,
    arns_param: str,
    key: str,
    arn_key: str,
    arns_by_service: Mapping[str, Sequence[str]],
    what: str,
) -> Dict[str, Mapping[str, Any]]:
    """
    Describe service deployments or service revisions by ARN: each service's in requests of their own, as ECS refuses
    a DescribeServiceDeployments or DescribeServiceRevisions request whose ARNs belong to more than one service ("Cross
    service requests are not allowed"), and ``REVISIONS_BATCH_SIZE`` at a time. Services go in ARN order, and each
    one's ARNs too.

    :param describe: The client's describe method.
    :param arns_param: Its parameter that takes the ARNs.
    :param key: Where its answer's items are.
    :param arn_key: Each item's ARN.
    :param arns_by_service: The ARNs, by the ARN of the service they belong to.
    :param what: What they are, for the error.
    :return: The items, by ARN.
    :raise CleanupError: if ECS gives a failure, or leaves one out.
    """
    items: Dict[str, Mapping[str, Any]] = {}
    for service_arn in sorted(arns_by_service):
        arns = sorted(set(arns_by_service[service_arn]))
        for chunk in _chunks(arns, REVISIONS_BATCH_SIZE):
            response = describe(**{arns_param: list(chunk)})
            for item in _described(response, key, arn_key, chunk, what):
                items[item[arn_key]] = item
    return items


def _chunks(items: Sequence[str], size: int) -> Iterator[Sequence[str]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _paginate(client: Any, operation: str, key: str, **params: Any) -> List[Any]:
    """
    :return: Every item of every page. A page that fails fails the read.
    """
    items: List[Any] = []
    for page in client.get_paginator(operation).paginate(**params):
        items.extend(page[key])
    return items


def _described(
    response: Mapping[str, Any],
    key: str,
    arn_key: str,
    asked: Sequence[str],
    what: str,
) -> List[Mapping[str, Any]]:
    """
    :param response: A DescribeTasks or DescribeServices answer.
    :param key: Where its items are.
    :param arn_key: Each item's ARN.
    :param asked: The ARNs asked for.
    :param what: What they are, for the error.
    :return: The items.
    :raise CleanupError: if ECS gives a failure, or leaves one out: what it runs would go unseen.
    """
    if response.get("failures"):
        raise CleanupError(f"ECS didn't describe these {what}: {response['failures']}")
    items = response[key]
    missing = sorted(set(asked) - {item.get(arn_key) for item in items})
    if missing:
        raise CleanupError(f"ECS didn't describe the {what} {missing}")
    return items


def _equals(value: str) -> Dict[str, str]:
    return {"comparison": "EQUALS", "value": value}


def _log(action: str, settings: Settings, facts: Mapping[str, Any]) -> None:
    LOG.info(
        json.dumps(
            dict(facts, action=action, repository=settings.repository_name),
            sort_keys=True,
        )
    )
