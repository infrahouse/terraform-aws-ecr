"""
Unit tests of what the vulnerable image cleanup does with ECR's archive, and of its two opt-in rules: no AWS.

The rules are ``min_age_newer_only`` (the least age protects only images newer than the newest one in use or retained)
and ``archive_superseded`` (a rollback candidate with a finding that no image in use or retained has is archived).
The repository, the stubbed clients and their answers are those of ``tests/test_vulnerable_image_cleanup.py``: a call a
test gave no answer for, such as an archive in a dry run or a BatchGetImage of an archived index, fails it.
"""

import json
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest import mock

import pytest

import cleanup
import selection
from tests.test_vulnerable_image_cleanup import (
    OCI_INDEX,
    OCI_MANIFEST,
    OTHER_ACCOUNT,
    REGION,
    REGISTRY,
    REPOSITORY,
    Repo,
    days_ago,
    deletes,
    digest,
    environment,
    image_lines,
    logged,
    make_clients,
    pull_statement,
    quick_recheck,  # noqa: F401  (an autouse fixture)
    uri,
    vulnerable_index,
)

ARCHIVED_STATUSES = ["ARCHIVED", "ACTIVATING"]
# Rule 2 with the lifecycle keeping three rollback candidates, and both rules.
ARCHIVE = {"archive_superseded": True, "rollback_candidate_retain_count": 3}
BOTH = dict(ARCHIVE, min_age_newer_only=True)
# Rule 2, with room for a candidate behind a dozen images in use.
MANY_KEPT = dict(ARCHIVE, rollback_candidate_retain_count=20)
CVE = "CVE-2026-0001"
OTHER_CVE = "CVE-2026-0002"


class ArchiveRepo(Repo):
    """The fake repository, with the images these tests are about."""

    # --- Public methods ---

    def running(
        self,
        name: str = "running",
        pushed: float = 10,
        last_in_use: float = 0,
        findings: Sequence[str] = (),
        **kwargs: Any,
    ) -> Dict[str, str]:
        """
        Add a deployed image that Inspector scanned and shows in use.

        :param name: Its name; its tag is ``deployed-at-<name>``.
        :param pushed: When it was pushed, in days before now.
        :param last_in_use: When Inspector last saw it in use, in days before now.
        :param findings: The vulnerabilities Inspector finds in it.
        :param kwargs: More of :meth:`Repo.index`.
        :return: Its digests, as :meth:`Repo.index` gives them.
        """
        made = self.index(name, tags=[f"deployed-at-{name}"], pushed=pushed, **kwargs)
        self.covered(made["platform"], in_use_count=0, last_in_use=last_in_use)
        for vulnerability in findings:
            self.vulnerable(made["platform"], vulnerability=vulnerability)
        return made

    def candidate(
        self,
        name: str = "candidate",
        pushed: float = 20,
        findings: Sequence[str] = (CVE,),
        tags: Sequence[str] = (),
        **kwargs: Any,
    ) -> Dict[str, str]:
        """
        Add a rollback candidate out of use.

        :param name: Its name; its first tag is ``deployed-at-<name>``.
        :param pushed: When it was pushed, in days before now.
        :param findings: The vulnerabilities Inspector finds in it.
        :param tags: More tags.
        :param kwargs: More of :meth:`Repo.index`.
        :return: Its digests, as :meth:`Repo.index` gives them.
        """
        made = self.index(
            name, tags=[f"deployed-at-{name}", *tags], pushed=pushed, **kwargs
        )
        platform = made.get("platform") or kwargs["platforms"][0]
        self.unused(platform)
        for vulnerability in findings:
            self.vulnerable(platform, vulnerability=vulnerability)
        return made

    def halfway(
        self,
        name: str = "halfway",
        pushed: float = 20,
        status: str = "ARCHIVED",
        archived: float = 1,
        activated: Optional[float] = None,
        index_tags: Sequence[str] = ("deployed-at-halfway",),
    ) -> Dict[str, str]:
        """
        Add an index in the archive whose platform image and attestation are ACTIVE, with a finding on the former.

        :param name: Its name.
        :param pushed: When it was pushed, in days before now.
        :param status: The index's status.
        :param archived: When the index was archived, in days before now.
        :param activated: None, for an archive that stopped after the index. Else when the manifests, archived before,
            were restored, in days before now: a restore takes them first.
        :param index_tags: The index's tags.
        :return: Its digests, as :meth:`Repo.index` gives them.
        """
        made = self.index(name, tags=index_tags, pushed=pushed)
        self.update(
            made["index"], imageStatus=status, lastArchivedAt=days_ago(archived)
        )
        if activated is not None:
            for child in (made["platform"], made["attestation"]):
                self.update(
                    child,
                    lastArchivedAt=days_ago(max(archived, activated + 1)),
                    lastActivatedAt=days_ago(activated),
                )
        self.unused(made["platform"])
        self.vulnerable(made["platform"])
        return made

    def restored(self, activated: float, tags: Sequence[str]) -> Dict[str, str]:
        """
        Add an image pushed 60 days ago, archived 20 days ago and restored whole.

        :param activated: When it was restored, in days before now.
        :param tags: Its index's tags.
        :return: Its digests, as :meth:`Repo.index` gives them.
        """
        made = self.index("restored", tags=tags, pushed=60)
        for image in made.values():
            self.update(
                image, lastArchivedAt=days_ago(20), lastActivatedAt=days_ago(activated)
            )
        self.unused(made["platform"])
        self.vulnerable(made["platform"])
        return made

    def without_id(self, image_digest: str, title: bool, **kwargs: Any) -> None:
        """
        Add a finding to which Inspector gave no vulnerability id.

        :param image_digest: The image.
        :param title: Whether it has a title, the same on every image. Without, only its own ARN names it.
        :param kwargs: More of :meth:`Repo.vulnerable`.
        """
        self.vulnerable(image_digest, **kwargs)
        del self.findings[-1]["packageVulnerabilityDetails"]
        if not title:
            del self.findings[-1]["title"]

    def without_details(
        self, image_digest: str, resource: Mapping[str, Any], **kwargs: Any
    ) -> str:
        """
        Add a finding whose resource has no details, which the API's model leaves optional.

        :param image_digest: The image Inspector found it on.
        :param resource: What the resource says instead of the image's ARN and type.
        :param kwargs: More of :meth:`Repo.vulnerable`.
        :return: The finding's ARN.
        """
        self.vulnerable(image_digest, **kwargs)
        finding = self.findings[-1]
        finding["findingArn"] += f"-without-details-{len(self.found_on)}"
        self.found_on[finding["findingArn"]] = image_digest
        del finding["resources"][0]["details"]
        finding["resources"][0].update(resource)
        return finding["findingArn"]

    @staticmethod
    def archives(made: Dict[str, str]) -> List[str]:
        """
        :param made: A whole index, as BuildKit pushes it.
        :return: Its archives, in order: the index, then its attestation, then the image with the findings.
        """
        return [made["index"], made["attestation"], made["platform"]]

    @staticmethod
    def lines_of(caplog: pytest.LogCaptureFixture, action: str) -> List[Dict[str, Any]]:
        """
        :param caplog: The run's log.
        :param action: An action.
        :return: The log's lines with it.
        """
        return [line for line in image_lines(caplog) if line["action"] == action]

    @classmethod
    def kept_line(cls, caplog: pytest.LogCaptureFixture, root: str) -> Dict[str, Any]:
        """
        :param caplog: The run's log.
        :param root: A digest.
        :return: The one ``kept`` line of the image with that root.
        """
        (line,) = [
            line for line in cls.lines_of(caplog, "kept") if line["digests"][0] == root
        ]
        return line


# --- Archived images in the repository, with both rules off ---


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_a_run_completes_beside_an_archived_image_and_logs_it_as_kept(
    status: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    BatchGetImage's stub takes a request for the ACTIVE index only.

    :param status: The archived image's status.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["abc"])
    archived = repo.index("archived", tags=["deployed-at-1"], status=status)
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=deletes(old))
    assert summary["deleted"] == 1
    assert summary["archived"] == 0
    kept = ArchiveRepo.lines_of(caplog, "kept")
    assert sorted(line["digests"][0] for line in kept) == sorted(archived.values())
    assert [line["reasons"] for line in kept] == [["not_active"]] * 3
    assert [line["status"] for line in kept] == [status] * 3
    (index,) = [line for line in kept if line["digests"] == [archived["index"]]]
    assert index["tags"] == ["deployed-at-1"]


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_an_archived_image_is_never_archived_or_deleted_again(status: str) -> None:
    """
    Its findings may still be there for the minutes Inspector takes to close them.

    :param status: The archived image's status.
    """
    repo = ArchiveRepo()
    image = repo.running()
    gone = repo.candidate(status=status)
    summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    assert summary["protected"]["not_active"] == 1
    assert gone


def test_an_archived_image_whose_media_type_ecr_did_not_give_is_not_read() -> None:
    """
    Its status alone says that BatchGetImage would fail.
    """
    repo = ArchiveRepo()
    repo.index("archived", tags=["a"], status="ARCHIVED", media_type=None)
    assert repo.run()["images_seen"] == 3


def test_an_index_goes_without_a_manifest_an_archived_index_references_too(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The job can't read the archived index, so it learns this from ECR's refusal, and only then.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["abc"], pushed=40)
    archived = repo.index(
        "archived", tags=["a"], platforms=[old["platform"]], status="ARCHIVED"
    )
    with caplog.at_level("INFO"):
        summary = repo.run(
            deletions=deletes(old),
            refused={old["platform"]: "ImageReferencedByManifestList"},
            referenced_by={old["platform"]: [archived["index"]]},
        )
    assert summary["deleted"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "deleted")
    assert line["digests"] == [old["index"], old["attestation"]]
    assert line["kept_for_another_index"] == [old["platform"]]


def test_a_refusal_that_names_an_index_the_job_read_still_fails_the_run() -> None:
    """
    The job knows what that index references, so its order was wrong.
    """
    repo = ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["abc"], pushed=40)
    archived = repo.index("archived", tags=["a"], status="ARCHIVED")
    with pytest.raises(cleanup.DeletionError, match="ImageReferencedByManifestList"):
        repo.run(
            deletions=deletes(old),
            refused={old["platform"]: "ImageReferencedByManifestList"},
            referenced_by={old["platform"]: [archived["index"], old["index"]]},
        )


def test_an_index_inside_an_archived_index_is_kept_whole(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    ECR refuses to delete the inner index, so nothing it references goes either, and the log says what to do.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    inner = vulnerable_index(repo, "inner", tags=["abc"], pushed=40)
    outer = repo.manifest(
        "outer", tags=["a"], media_type=OCI_INDEX, artifact=None, status="ARCHIVED"
    )
    with caplog.at_level("INFO"):
        summary = repo.run(
            deletions=[[inner["index"]]],
            refused={inner["index"]: "ImageReferencedByManifestList"},
            referenced_by={inner["index"]: [outer]},
        )
    assert summary["deleted"] == 0
    assert not ArchiveRepo.lines_of(caplog, "deleted")
    (line,) = [
        line
        for line in ArchiveRepo.lines_of(caplog, "kept")
        if line["digests"][0] == inner["index"]
    ]
    assert line["reasons"] == ["in_archived_index"]
    assert line["may_belong_to"] == [outer]
    assert "estore" in line["what_to_do"]


# --- Rule 1: the least age protects only what is newer than the newest image in use or retained ---


@pytest.mark.parametrize("rule, deleted", [(False, 0), (True, 1)], ids=["off", "on"])
def test_a_build_older_than_the_image_in_use_is_not_recent(
    rule: bool, deleted: int
) -> None:
    """
    With rule 1, the least age doesn't protect a build that was passed over.

    :param rule: Whether rule 1 is on.
    :param deleted: How many images the run deletes.
    """
    repo = ArchiveRepo()
    repo.running(pushed=2)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=3)
    summary = repo.run(
        deletions=deletes(passed_over) if rule else [], min_age_newer_only=rule
    )
    assert summary["deleted"] == deleted
    assert summary["protected"]["recent"] == 1 - deleted


@pytest.mark.parametrize("pushed, protected", [(0.9, True), (1.1, False)])
def test_a_passed_over_build_is_protected_for_one_day(
    pushed: float, protected: bool
) -> None:
    """
    Counted from its own push.

    :param pushed: When the build was pushed, in days before now.
    :param protected: Whether the run keeps it.
    """
    repo = ArchiveRepo()
    repo.running(pushed=0.5)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=pushed)
    summary = repo.run(
        deletions=[] if protected else deletes(passed_over), min_age_newer_only=True
    )
    assert summary["protected"]["recent"] == int(protected)


def test_a_build_newer_than_the_image_in_use_keeps_the_least_age() -> None:
    """
    It may be the next one to be deployed.
    """
    repo = ArchiveRepo()
    repo.running(pushed=6)
    vulnerable_index(repo, "newer", tags=["abc"], pushed=5)
    summary = repo.run(min_age_newer_only=True)
    assert summary["protected"]["recent"] == 1
    assert summary["deleted"] == 0


def test_a_build_pushed_with_the_image_in_use_keeps_the_least_age() -> None:
    """
    Nothing says which of the two came first.
    """
    repo = ArchiveRepo()
    repo.running(pushed=3)
    vulnerable_index(repo, "beside", tags=["abc"], pushed=3)
    assert repo.run(min_age_newer_only=True)["protected"]["recent"] == 1


def test_a_retained_image_passes_a_build_over_too() -> None:
    """
    The newest of the images in use or retained counts, whichever it is.
    """
    repo = ArchiveRepo()
    repo.running(pushed=6)
    repo.index("retained", tags=["pinned"], pushed=2)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=3)
    summary = repo.run(
        deletions=deletes(passed_over),
        min_age_newer_only=True,
        retain_tags=frozenset({"pinned"}),
    )
    assert summary["deleted"] == 1


def test_with_no_image_in_use_or_retained_the_least_age_is_as_before() -> None:
    """
    Neither an unused image nor one of unknown use passes a build over.
    """
    repo = ArchiveRepo()
    newest = repo.index("unused", tags=["a"], pushed=1)
    repo.unused(newest["platform"])
    unknown = repo.index("unknown", tags=["b"], pushed=2)
    repo.covered(unknown["platform"], in_use_count=0, last_in_use=None)
    vulnerable_index(repo, "build", tags=["abc"], pushed=3)
    summary = repo.run(min_age_newer_only=True)
    assert summary["protected"]["recent"] == 1


def test_rule_1_takes_no_other_protection_away() -> None:
    """
    A rollback candidate that was passed over is still one.
    """
    repo = ArchiveRepo()
    repo.running(pushed=2)
    repo.candidate(pushed=3)
    summary = repo.run(min_age_newer_only=True, rollback_candidate_retain_count=3)
    assert summary["protected"]["rollback_candidate"] == 1
    assert summary["protected"]["recent"] == 0
    assert summary["candidates"] == 0


def test_a_task_that_starts_during_the_run_passes_no_build_over() -> None:
    """
    The reads again covered the first read's candidates only, so what they show can't add another.
    """
    repo = ArchiveRepo()
    repo.cluster()
    old = vulnerable_index(repo, "old", tags=["a"], pushed=40)
    vulnerable_index(repo, "build", tags=["b"], pushed=3)
    starting = repo.index("starting", tags=["c"], pushed=2)
    repo.unused(starting["platform"])
    repo.task(None, starting["index"], on_recheck=True)
    summary = repo.run(
        deletions=deletes(old), recheck=[old["platform"]], min_age_newer_only=True
    )
    assert summary["deleted"] == 1
    assert summary["protected"]["recent"] == 1


# --- Rule 2: a superseded rollback candidate is archived ---


def test_a_superseded_candidate_is_archived_index_first(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    ECR takes the index first, and the image with the findings goes last. The log names both, and why.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(tags=["sha-1"], findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
        )
    assert summary["archived"] == 1
    assert summary["deleted"] == 0
    assert summary["candidates"] == 1
    assert summary["superseded"] == 1
    assert summary["not_superseded_because"] == []
    (line,) = image_lines(caplog)
    assert line["action"] == "archived"
    assert line["digests"] == ArchiveRepo.archives(old)
    assert line["tags"] == ["deployed-at-candidate", "sha-1"]
    assert line["fixed_vulnerabilities"] == [CVE, OTHER_CVE]


def test_with_rule_2_off_a_superseded_candidate_is_kept() -> None:
    """
    And the run reads the findings of the images in use no more than before.
    """
    repo = ArchiveRepo()
    repo.running()
    repo.candidate()
    summary = repo.run(rollback_candidate_retain_count=3)
    assert summary["candidates"] == 0
    assert summary["protected"]["rollback_candidate"] == 1


def test_a_candidate_whose_findings_the_image_in_use_has_too_is_kept(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    No fix of them is deployed, so a rollback to it loses nothing.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running(findings=[CVE])
    old = repo.candidate()
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    assert summary["superseded"] == 0
    (line,) = [
        line
        for line in ArchiveRepo.lines_of(caplog, "kept")
        if line["digests"][0] == old["index"]
    ]
    assert line["reasons"] == ["rollback_candidate"]
    assert line["fixed_vulnerabilities"] == []


def test_one_finding_the_image_in_use_does_not_have_is_enough(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The log names that one apart from all it has.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running(findings=[CVE])
    old = repo.candidate(findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        repo.run(
            deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
        )
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] == [OTHER_CVE]
    assert line["vulnerabilities"] == [CVE, OTHER_CVE]


@pytest.mark.parametrize(
    "finding",
    [
        {"severity": "MEDIUM"},
        {"fix": "PARTIAL"},
        {"fix": "NO"},
        {"status": "SUPPRESSED"},
    ],
    ids=["less-severe", "partly-fixed", "no-fix", "suppressed"],
)
def test_the_image_in_use_has_a_finding_that_would_not_qualify_too(
    finding: Dict[str, str],
) -> None:
    """
    The image in use still has the vulnerability: Inspector only rates it differently there.

    :param finding: What is different about the finding on the image in use.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.vulnerable(image["platform"], **finding)
    repo.candidate()
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0


def test_a_closed_finding_of_the_image_in_use_does_not_count() -> None:
    """
    Inspector no longer finds it there.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.vulnerable(image["platform"], status="CLOSED")
    old = repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
    )
    assert summary["archived"] == 1


@pytest.mark.parametrize("last_in_use, archived", [(1.9, 0), (2.1, 2)])
def test_the_replaced_image_counts_as_in_use_through_its_soak(
    last_in_use: float, archived: int
) -> None:
    """
    The fix is deployed. Until the replaced image's soak ends it is in use, and so are its findings: neither it nor an
    older candidate goes.

    :param last_in_use: When Inspector last saw the replaced image in use, in days before now.
    :param archived: How many images the run archives.
    """
    repo = ArchiveRepo()
    fixed = repo.running("fixed", pushed=2)
    replaced = repo.running(
        "replaced", pushed=20, last_in_use=last_in_use, findings=[CVE]
    )
    older = repo.candidate("older", pushed=30)
    deployed = [fixed["platform"]] + ([] if archived else [replaced["platform"]])
    summary = repo.run(
        deployed=sorted(deployed),
        reread=bool(archived),
        archives=(
            ArchiveRepo.archives(older) + ArchiveRepo.archives(replaced)
            if archived
            else []
        ),
        **ARCHIVE,
    )
    assert summary["archived"] == archived


def test_a_retained_image_with_the_finding_keeps_the_candidate() -> None:
    """
    A retained image counts as one in use does.
    """
    repo = ArchiveRepo()
    image = repo.running()
    pinned = repo.index("pinned", tags=["pinned"], pushed=25)
    repo.unused(pinned["platform"])
    repo.vulnerable(pinned["platform"])
    repo.candidate()
    summary = repo.run(
        deployed=sorted([image["platform"], pinned["platform"]]),
        reread=False,
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0


def test_a_retained_candidate_is_never_archived(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Its tag protects it, whatever is found in it.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    pinned = repo.candidate(tags=["pinned"])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=sorted([image["platform"], pinned["platform"]]),
            reread=False,
            retain_tags=frozenset({"pinned"}),
            **ARCHIVE,
        )
    assert summary["candidates"] == 0
    (line,) = ArchiveRepo.lines_of(caplog, "kept")
    assert line["reasons"] == ["retained_tag", "rollback_candidate"]


@pytest.mark.parametrize("rule_1", [False, True], ids=["rule-1-off", "rule-1-on"])
def test_a_recent_candidate_waits_for_the_least_age_without_rule_1(
    rule_1: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Rule 2 takes away the protection of a rollback candidate only.

    :param rule_1: Whether rule 1 is on.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running(pushed=2.5)
    old = repo.candidate(pushed=4)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            reread=rule_1,
            archives=ArchiveRepo.archives(old) if rule_1 else [],
            min_age_newer_only=rule_1,
            **ARCHIVE,
        )
    assert summary["archived"] == int(rule_1)
    assert summary["superseded"] == 1
    if not rule_1:
        (line,) = ArchiveRepo.lines_of(caplog, "kept")
        assert line["reasons"] == ["recent", "rollback_candidate"]


def test_a_finding_counts_from_its_first_report() -> None:
    """
    The soak is about use. Once that and the findings are known, a finding needs no age of its own.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    repo.findings[-1]["firstObservedAt"] = days_ago(0.01)
    summary = repo.run(
        deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
    )
    assert summary["archived"] == 1


def test_an_image_that_is_no_rollback_candidate_is_deleted_not_archived() -> None:
    """
    As before the rule.
    """
    repo = ArchiveRepo()
    image = repo.running()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    old = repo.candidate()
    summary = repo.run(
        deletions=deletes(build),
        deployed=[image["platform"]],
        archives=ArchiveRepo.archives(old),
        **ARCHIVE,
    )
    assert summary["deleted"] == 1
    assert summary["archived"] == 1


def test_a_superseded_single_manifest_is_archived() -> None:
    """
    An image without an index is one manifest.
    """
    repo = ArchiveRepo()
    image = repo.running()
    single = repo.manifest("single", tags=["deployed-at-0"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    summary = repo.run(deployed=[image["platform"]], archives=[single], **ARCHIVE)
    assert summary["archived"] == 1


# --- Rule 2 fails closed ---


def test_nothing_in_use_or_retained_supersedes_no_candidate() -> None:
    """
    Then no fix is known to be deployed, and every finding is one that no image in use has.
    """
    repo = ArchiveRepo()
    repo.candidate()
    summary = repo.run(**ARCHIVE)
    assert summary["candidates"] == 0
    assert summary["not_superseded_because"] == ["no image is in use or retained"]


@pytest.mark.parametrize(
    "scan",
    [
        None,
        ("INACTIVE", "PENDING_INITIAL_SCAN"),
        ("INACTIVE", "SCAN_ELIGIBILITY_EXPIRED"),
        ("INACTIVE", "UNSUPPORTED_OS"),
        ("ACTIVE", "SCAN_IN_PROGRESS"),
    ],
    ids=lambda scan: scan[1] if scan else "no-coverage",
)
def test_an_image_in_use_that_inspector_has_not_scanned_supersedes_none(
    scan: Optional[Tuple[str, str]],
) -> None:
    """
    What it holds isn't known, and the summary names it.

    :param scan: The status and the reason in Inspector's coverage; None without a record.
    """
    repo = ArchiveRepo()
    repo.cluster()
    image = repo.index("running", tags=["deployed-at-running"], pushed=10)
    repo.task(None, image["index"])
    if scan:
        repo.covered(image["platform"], scan=scan)
    repo.candidate()
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert image["platform"] in why
    assert scan is None or scan[1] in why


def test_every_platform_image_in_use_must_be_scanned() -> None:
    """
    One scanned platform says nothing of the other.
    """
    repo = ArchiveRepo()
    amd = repo.manifest("multi/amd64", pushed=10)
    arm = repo.manifest("multi/arm64", pushed=10)
    repo.index("multi", tags=["deployed-at-m"], pushed=10, platforms=[amd, arm])
    repo.covered(amd, in_use_count=1, last_in_use=0)
    repo.candidate()
    summary = repo.run(deployed=sorted([amd, arm]), reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert arm in why


@pytest.mark.parametrize("why", ["retained", "running"])
def test_an_image_whose_platform_ecr_does_not_list_supersedes_none(why: str) -> None:
    """
    Its other platform image is scanned, and what is in the missing one isn't known.

    :param why: What protects the index: ``retained`` or ``running``.
    """
    repo = ArchiveRepo()
    amd = repo.manifest("multi/amd64", pushed=10)
    arm = digest("multi/arm64")
    multi = repo.index("multi", tags=["pinned"], pushed=10, platforms=[amd, arm])
    repo.covered(amd)
    if why == "running":
        repo.cluster()
        repo.task(None, multi["index"])
    repo.candidate()
    summary = repo.run(
        deployed=[amd],
        reread=False,
        retain_tags=frozenset({"pinned"} if why == "retained" else ()),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0
    (reason,) = summary["not_superseded_because"]
    assert multi["index"] in reason and arm in reason


def test_a_candidate_whose_platform_ecr_does_not_list_is_kept() -> None:
    """
    What uses the missing one isn't known.
    """
    repo = ArchiveRepo()
    image = repo.running()
    amd = repo.manifest("multi/amd64", pushed=20)
    repo.candidate(platforms=[amd, digest("multi/arm64")])
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["not_superseded_because"] == []
    assert summary["candidates"] == 0


def test_an_image_of_unknown_use_supersedes_none() -> None:
    """
    A task in another account may still run it, and what Inspector finds in it isn't asked.
    """
    repo = ArchiveRepo()
    repo.allow(pull_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}))
    image = repo.running()
    unknown = repo.index("unknown", tags=["b"], pushed=30, platform_pulled=25)
    repo.candidate()
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert unknown["index"] in why


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_an_archived_image_of_unknown_use_does_not_stop_the_rule(
    status: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    What the rule archived was pulled when it was deployed. Another account may pull, and Inspector gives no in-use data
    for an image in the archive, so its use reads as unknown for as long as it stays there.

    :param status: The archived image's status.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    repo.allow(pull_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}))
    image = repo.running()
    archived = repo.manifest("archived", pushed=30, pulled=25, status=status)
    made = repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]], archives=ArchiveRepo.archives(made), **ARCHIVE
    )
    assert summary["not_superseded_because"] == []
    assert summary["archived"] == 1
    (kept,) = ArchiveRepo.lines_of(caplog, "kept")
    assert kept["digests"] == [archived]
    assert kept["reasons"] == ["in_use_unknown", "not_active"]


def test_a_retained_image_in_the_archive_supersedes_none() -> None:
    """
    Inspector closed its findings, so what it holds isn't known.
    """
    repo = ArchiveRepo()
    image = repo.running()
    pinned = repo.manifest(
        "pinned", tags=["pinned"], media_type=OCI_INDEX, status="ARCHIVED"
    )
    repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]],
        reread=False,
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert pinned in why and "ARCHIVED" in why


def test_a_retained_index_without_an_image_supersedes_none() -> None:
    """
    There is nothing in it to ask Inspector about.
    """
    repo = ArchiveRepo()
    image = repo.running()
    empty = repo.manifest(
        "empty", tags=["pinned"], pushed=10, media_type=OCI_INDEX, artifact=None
    )
    repo.manifests[empty] = json.dumps(
        {"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": []}
    )
    repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]],
        reread=False,
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert empty in why


@pytest.mark.parametrize("why", ["retained", "running"])
@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_a_deployed_image_in_the_archive_supersedes_none_whatever_inspector_says(
    status: str, why: str
) -> None:
    """
    Inspector's records take a while to follow ECR. Until then they still show the scan, and maybe not all findings.

    :param status: The deployed image's status.
    :param why: What makes it count: ``retained`` or ``running``.
    """
    repo = ArchiveRepo()
    pinned = repo.manifest("pinned", tags=["pinned"], pushed=10, status=status)
    repo.unused(pinned)
    if why == "running":
        repo.cluster()
        repo.task(None, pinned)
    repo.candidate()
    summary = repo.run(
        deployed=[pinned],
        reread=False,
        retain_tags=frozenset({"pinned"} if why == "retained" else ()),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0
    (reason,) = summary["not_superseded_because"]
    assert pinned in reason and status in reason


@pytest.mark.parametrize("why", ["retained", "running"])
@pytest.mark.parametrize("part", ["index", "attestation", "platform", "single"])
@pytest.mark.parametrize("status", [*ARCHIVED_STATUSES, None])
def test_a_deployed_image_that_leaves_during_the_run_supersedes_none(
    status: Optional[str], part: str, why: str
) -> None:
    """
    It was ACTIVE at first, and the job knows what it references and what Inspector found in it.

    :param status: Its status at the last look; None when it is gone.
    :param part: The manifest that changed.
    :param why: What makes it count: ``retained`` or ``running``.
    """
    repo = ArchiveRepo()
    if part == "single":
        changed = platform = repo.manifest("pinned", tags=["pinned"], pushed=10)
    else:
        made = repo.index("pinned", tags=["pinned"], pushed=10)
        changed, platform = made[part], made["platform"]
    repo.unused(platform)
    if why == "running":
        repo.cluster()
        repo.task(None, changed if part == "single" else made["index"])
    old = repo.candidate()
    summary = repo.run(
        deployed=[platform],
        recheck=[old["platform"]],
        last_look={changed: {"imageStatus": status} if status else None},
        retain_tags=frozenset({"pinned"} if why == "retained" else ()),
        **ARCHIVE,
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1
    (reason,) = summary["not_superseded_because"]
    assert changed in reason and (status or cleanup.NOT_LISTED) in reason


# --- Rule 2: findings without a vulnerability id ---


@pytest.mark.parametrize("title", [True, False], ids=["title", "arn-only"])
@pytest.mark.parametrize("severity", ["HIGH", "LOW"])
@pytest.mark.parametrize("candidate_has_id", [True, False], ids=["id", "no-id"])
def test_a_finding_without_an_id_on_the_image_in_use_supersedes_none(
    candidate_has_id: bool, severity: str, title: bool
) -> None:
    """
    It may be the candidate's vulnerability, by another name.

    :param candidate_has_id: Whether the candidate's finding has an id.
    :param severity: The severity of the finding on the image in use. The first read shows a HIGH one only.
    :param title: Whether that finding has a title.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.without_id(image["platform"], title, severity=severity)
    old = repo.candidate(findings=[CVE] if candidate_has_id else [])
    if not candidate_has_id:
        repo.without_id(old["platform"], title)
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["vulnerable"] == (2 if severity == "HIGH" else 1)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert image["platform"] in why and "no vulnerability id" in why


@pytest.mark.parametrize("read", ["repository", "first", "second"])
@pytest.mark.parametrize(
    "resource",
    [{}, {"details": {}}],
    ids=["no-details", "empty-details"],
)
def test_a_finding_without_details_counts_by_the_images_arn(
    resource: Dict[str, Any], read: str
) -> None:
    """
    A resource's details are optional. Its id is the image's ARN.

    :param resource: What the resource says besides its id.
    :param read: Which read shows it: the one of the ``repository``'s findings only, or the ``first`` (that one too) or
        the ``second`` of those of the images in use.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(findings=[CVE])
    arn = repo.without_details(image["platform"], resource, vulnerability=CVE)
    if read == "repository":
        # The reads of the images in use leave it out, as they do the candidate's.
        repo.found_on[arn] = old["platform"]
    if read == "second":
        repo.findings_on_reread = [repo.findings.pop()]
    summary = repo.run(deployed=[image["platform"]], reread=read == "second", **ARCHIVE)
    assert summary["not_superseded_because"] == []
    assert summary["superseded"] == summary["archived"] == 0
    assert summary["dropped_on_recheck"] == int(read == "second")


@pytest.mark.parametrize(
    "arn",
    [
        None,
        f"arn:aws:ecr:{REGION}:{REGISTRY}:repository/other/{digest('elsewhere')}",
        f"arn:aws:ecr:{REGION}:{OTHER_ACCOUNT}:repository/{REPOSITORY}/{digest('elsewhere')}",
    ],
    ids=["another-finding", "another-repository", "another-account"],
)
def test_a_finding_without_details_that_is_not_the_candidates_blocks_nothing(
    arn: Optional[str],
) -> None:
    """
    The image's ARN says which image it is on, so the comparison is known.

    :param arn: The image's ARN in the finding, if it isn't that of the image in use.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(findings=[CVE])
    repo.without_details(
        image["platform"],
        {"id": arn} if arn else {},
        vulnerability=CVE if arn else OTHER_CVE,
    )
    summary = repo.run(
        deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
    )
    assert summary["not_superseded_because"] == []
    assert summary["archived"] == 1


@pytest.mark.parametrize("read", ["first", "second"])
@pytest.mark.parametrize("running", [1, 3, 12])
@pytest.mark.parametrize(
    "resource",
    [
        {"id": f"arn:aws:ecr:{REGION}:{REGISTRY}:repository/{REPOSITORY}"},
        {"type": "AWS_EC2_INSTANCE", "id": "i-0123456789abcdef0"},
    ],
    ids=["no-digest", "no-image"],
)
def test_a_finding_that_names_no_image_supersedes_none(
    resource: Dict[str, Any], running: int, read: str
) -> None:
    """
    It may be on any image the read asked for.

    :param resource: What the resource says.
    :param running: How many images are in use: Inspector is asked about ten at a time.
    :param read: Which read of their findings shows it.
    """
    repo = ArchiveRepo()
    platforms = sorted(
        repo.running(f"running-{number}")["platform"] for number in range(running)
    )
    repo.candidate(findings=[CVE])
    arn = repo.without_details(platforms[-1], resource, vulnerability=CVE)
    if read == "second":
        repo.findings_on_reread = [repo.findings.pop()]
    summary = repo.run(deployed=platforms, reread=read == "second", **MANY_KEPT)
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == int(read == "second")
    (why,) = summary["not_superseded_because"]
    assert why.startswith(arn)


def test_a_finding_that_leaves_one_of_its_images_unnamed_supersedes_none() -> None:
    """
    The one it doesn't name may be the image in use.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.candidate(findings=[CVE])
    repository = f"arn:aws:ecr:{REGION}:{REGISTRY}:repository/{REPOSITORY}"
    arn = repo.without_details(image["platform"], {"id": repository}, vulnerability=CVE)
    repo.findings[-1]["resources"].insert(
        0,
        {
            "type": "AWS_ECR_CONTAINER_IMAGE",
            "id": f"{repository}/{digest('elsewhere')}",
        },
    )
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert why.startswith(arn)


def test_a_finding_that_names_no_image_in_the_repositorys_findings_supersedes_none() -> (
    None
):
    """
    Only the first read of the whole repository's findings shows it. The images in use may have it.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(findings=[CVE])
    arn = repo.without_details(old["platform"], {"id": "arn:aws:ecr:somewhere"})
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert why.startswith(arn)


def test_several_images_in_use_without_a_finding_are_known() -> None:
    """
    An answer without findings is one.
    """
    repo = ArchiveRepo()
    platforms = sorted(
        repo.running(f"running-{number}")["platform"] for number in range(12)
    )
    old = repo.candidate(findings=[CVE])
    summary = repo.run(
        deployed=platforms, archives=ArchiveRepo.archives(old), **MANY_KEPT
    )
    assert summary["not_superseded_because"] == []
    assert summary["archived"] == 1


@pytest.mark.parametrize("rules", [{}, ARCHIVE], ids=["rules-off", "rule-2-on"])
def test_a_finding_without_details_makes_no_image_vulnerable(
    rules: Dict[str, Any],
) -> None:
    """
    As in 1.1.1: the job deletes and archives by findings with the image's details only.

    :param rules: The rules that are on.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = vulnerable_index(repo, "old", tags=["abc"], pushed=20)
    repo.findings.clear()
    repo.without_details(old["platform"], {})
    summary = repo.run(
        deployed=[image["platform"]] if rules else [], reread=False, **rules
    )
    assert summary["vulnerable"] == summary["candidates"] == 0


def test_a_finding_without_an_id_only_the_second_read_shows_supersedes_none() -> None:
    """
    What either read of the findings of the images in use shows counts.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.candidate()
    repo.without_id(image["platform"], title=True)
    repo.findings_on_reread = [repo.findings.pop()]
    summary = repo.run(deployed=[image["platform"]], **ARCHIVE)
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1
    (why,) = summary["not_superseded_because"]
    assert image["platform"] in why


@pytest.mark.parametrize("title", [True, False], ids=["title", "arn-only"])
@pytest.mark.parametrize("in_use_has", [[], [CVE]], ids=["nothing", "the-id"])
def test_a_candidates_finding_without_an_id_shows_no_fix(
    in_use_has: Sequence[str], title: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """
    That no other image has a finding of that name says nothing.

    :param in_use_has: What Inspector finds in the image in use.
    :param title: Whether the finding has a title.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running(findings=in_use_has)
    old = repo.candidate(findings=[])
    repo.without_id(old["platform"], title)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["not_superseded_because"] == []
    assert summary["candidates"] == summary["superseded"] == 0
    line = ArchiveRepo.kept_line(caplog, old["index"])
    assert line["fixed_vulnerabilities"] == []
    # The log still names it, by its title or its ARN.
    (named,) = line["vulnerabilities"]
    assert named == (f"{CVE} - zlib" if title else repo.findings[-1]["findingArn"])


def test_a_fixed_id_supersedes_beside_a_finding_without_one(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    One vulnerability that is known to be fixed is enough, and only that one is named as fixed.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    repo.without_id(old["platform"], title=True)
    with caplog.at_level("INFO"):
        repo.run(
            deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
        )
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] == [CVE]
    assert line["vulnerabilities"] == [CVE, f"{CVE} - zlib"]


def test_the_summary_names_the_first_images_that_block_superseding() -> None:
    """
    Ten of them, and how many more there are.
    """
    repo = ArchiveRepo()
    repo.cluster()
    for number in range(12):
        image = repo.index(f"running-{number}", tags=[f"t{number}"], pushed=10)
        repo.task(None, image["platform"])
    repo.candidate()
    platforms = sorted(digest(f"running-{number}/platform") for number in range(12))
    summary = repo.run(deployed=platforms, reread=False, **ARCHIVE)
    assert len(summary["not_superseded_because"]) == 11
    assert summary["not_superseded_because"][-1] == "and 2 more"


def test_a_failed_read_of_the_findings_of_the_images_in_use_archives_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    The run fails before it archives.

    :param monkeypatch: Undoes what the test replaces.
    """
    repo = ArchiveRepo()
    repo.running()
    repo.candidate()

    failure = cleanup.CleanupError("ListFindings failed")
    monkeypatch.setattr(
        cleanup.DeployedFindings, "read", mock.Mock(side_effect=failure)
    )
    with pytest.raises(cleanup.CleanupError, match="ListFindings"):
        repo.run(**ARCHIVE)


# --- Reading again before archiving ---


def test_the_reads_again_cover_a_candidate_to_archive() -> None:
    """
    They read its platform image, as for a deletion.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        archives=ArchiveRepo.archives(old),
        **ARCHIVE,
    )
    assert summary["archived"] == 1


def test_a_candidate_pulled_during_the_run_is_kept() -> None:
    """
    Something may be starting from it.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        recheck_pulls=[{old["platform"]: 0}],
        **ARCHIVE,
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_an_image_that_starts_during_the_run_supersedes_none() -> None:
    """
    Its findings weren't read: it may be a rollback, to an image with the candidates' findings.
    """
    repo = ArchiveRepo()
    image = repo.running()
    older = repo.candidate("older", pushed=30)
    starting = repo.candidate("starting")
    repo.cluster()
    repo.task(None, starting["index"], on_recheck=True)
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[older["platform"], starting["platform"]],
        **ARCHIVE,
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 2
    (why,) = summary["not_superseded_because"]
    assert starting["platform"] in why


def test_a_use_the_reads_again_show_supersedes_no_other_candidate() -> None:
    """
    At first nothing was in use, so nothing was superseded, and no candidate's pull record was read again.
    """
    repo = ArchiveRepo()
    repo.cluster()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    repo.candidate()
    starting = repo.index("starting", tags=["c"], pushed=10)
    repo.unused(starting["platform"])
    repo.task(None, starting["index"], on_recheck=True)
    summary = repo.run(deletions=deletes(build), recheck=[build["platform"]], **ARCHIVE)
    assert summary["deleted"] == 1
    assert summary["archived"] == 0


def test_a_use_the_reads_again_settle_supersedes_no_candidate() -> None:
    """
    The use of the retained image was unknown at first, so nothing was superseded, and the candidate's pull record
    wasn't read again. The task that starts settles it, for the next run.
    """
    repo = ArchiveRepo()
    repo.cluster()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    repo.candidate()
    pinned = repo.index("pinned", tags=["pinned"], pushed=10)
    repo.covered(pinned["platform"], in_use_count=0, last_in_use=None)
    repo.task(None, pinned["index"], on_recheck=True)
    summary = repo.run(
        deletions=deletes(build),
        deployed=[pinned["platform"]],
        reread=False,
        recheck=[build["platform"]],
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["deleted"] == 1
    assert summary["archived"] == 0
    assert summary["not_superseded_because"] == []


def test_a_use_the_reads_again_settle_is_logged_as_one(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Its use was unknown at first. The log gives what is known since.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    repo.cluster()
    old = vulnerable_index(repo, "old", tags=["a"], pushed=40)
    unknown = repo.index("unknown", tags=["b"], pushed=20)
    repo.covered(unknown["platform"], in_use_count=0, last_in_use=None)
    repo.vulnerable(unknown["platform"])
    repo.task(None, unknown["index"], on_recheck=True)
    with caplog.at_level("INFO"):
        repo.run(deletions=deletes(old), recheck=[old["platform"]])
    line = ArchiveRepo.kept_line(caplog, unknown["index"])
    assert line["reasons"] == ["in_use"]


def test_a_finding_only_the_first_read_shows_counts_too(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    A read of Inspector's findings may miss some: what either read shows on the image in use counts.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(findings=[CVE, OTHER_CVE])
    # Not a qualifying one, so only the reads of the images in use can show it.
    repo.vulnerable(image["platform"], severity="LOW")
    repo.findings_on_reread = []
    with caplog.at_level("INFO"):
        repo.run(
            deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
        )
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] == [OTHER_CVE]


def test_a_finding_only_the_second_read_shows_keeps_the_candidate() -> None:
    """
    A read of Inspector's findings may miss some.
    """
    repo = ArchiveRepo()
    image = repo.running()
    repo.candidate()
    repo.vulnerable(image["platform"])
    repo.findings_on_reread = [repo.findings.pop()]
    summary = repo.run(deployed=[image["platform"]], **ARCHIVE)
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_the_findings_of_many_images_in_use_are_read_ten_at_a_time() -> None:
    """
    Inspector takes ten values in a filter.
    """
    repo = ArchiveRepo()
    made = [repo.running(f"running-{number}") for number in range(11)]
    old = repo.candidate()
    summary = repo.run(
        deployed=sorted(image["platform"] for image in made),
        archives=ArchiveRepo.archives(old),
        archive_superseded=True,
        rollback_candidate_retain_days=30,
    )
    assert summary["archived"] == 1


CHANGES: Dict[str, Dict[str, Any]] = {
    "archived": {"imageStatus": "ARCHIVED", "lastArchivedAt": days_ago(0)},
    "on-its-way-back": {"imageStatus": "ACTIVATING", "lastArchivedAt": days_ago(0)},
    "restored": {"lastArchivedAt": days_ago(0.02), "lastActivatedAt": days_ago(0)},
    "only-the-status": {"imageStatus": "ARCHIVED"},
    "only-the-archives-time": {"lastArchivedAt": days_ago(0)},
    "only-the-restores-time": {"lastActivatedAt": days_ago(0)},
    "retained": {"imageTags": ["deployed-at-old", "pinned"]},
}


@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES)
@pytest.mark.parametrize(
    "part, read",
    [
        ("single", "a-read-again"),
        ("single", "last-look"),
        ("index", "last-look"),
        ("attestation", "last-look"),
        ("platform", "a-read-again"),
        ("platform", "last-look"),
    ],
)
@pytest.mark.parametrize("action", ["archive", "delete"])
def test_a_change_during_the_run_keeps_the_image(
    action: str, part: str, read: str, change: Dict[str, Any]
) -> None:
    """
    One read shows it, and the reads after it may not: what any read shows counts.

    :param action: What the run was about to do with the image: ``archive`` or ``delete``.
    :param part: The manifest that changed.
    :param read: Which read shows the change.
    :param change: What changed in ECR's answer.
    """
    repo = ArchiveRepo()
    image = repo.running()
    tags = ["deployed-at-old" if action == "archive" else "old"]
    if part == "single":
        changed = platform = repo.manifest("old", tags=tags, pushed=20)
    else:
        made = repo.index("old", tags=tags, pushed=20)
        changed, platform = made[part], made["platform"]
    repo.unused(platform)
    repo.vulnerable(platform)
    summary = repo.run(
        deployed=[image["platform"]] if action == "archive" else [],
        recheck=[platform],
        recheck_changes=[{}, {changed: change}] if read == "a-read-again" else [],
        last_look={changed: change} if read == "last-look" else {},
        retain_tags=frozenset({"pinned"}),
        **(ARCHIVE if action == "archive" else {}),
    )
    assert summary["archived"] == summary["deleted"] == 0
    assert summary["dropped_on_recheck"] == 1


@pytest.mark.parametrize("part", ["index", "attestation", "platform"])
def test_a_candidate_the_last_look_no_longer_shows_is_kept_and_the_others_go(
    part: str,
) -> None:
    """
    The lifecycle, or someone, deleted a part of it meanwhile.

    :param part: The manifest that changed.
    """
    repo = ArchiveRepo()
    going = vulnerable_index(repo, "going", tags=["a"], pushed=40)
    old = vulnerable_index(repo, "old", tags=["b"], pushed=30)
    summary = repo.run(
        deletions=deletes(old),
        recheck=[going["platform"], old["platform"]],
        last_look={going[part]: None},
    )
    assert summary["deleted"] == 1
    assert summary["dropped_on_recheck"] == 1


# --- Images that only the last look shows ---


@pytest.mark.parametrize(
    "why",
    ["retained", "running-by-digest", "running-by-tag", "unused", "archived-index"],
)
def test_an_image_pushed_during_the_run_supersedes_none(
    why: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    No one asked Inspector what is in it, nor read its pull record again: it may be a rollback, with the candidate's
    finding.

    :param why: What makes it count.
    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    repo.cluster()
    image = repo.running()
    old = repo.candidate()
    late = later.manifest(
        "late",
        tags=["now"] if why == "running-by-tag" else ["pinned"],
        pushed=0,
        media_type=OCI_INDEX if why == "archived-index" else OCI_MANIFEST,
        status="ARCHIVED" if why == "archived-index" else "ACTIVE",
    )
    if why == "running-by-digest":
        repo.task(None, late, on_recheck=True)
    if why == "running-by-tag":
        repo.task(uri("now"), on_recheck=True)
    retained = why in ("retained", "archived-index")
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            recheck=[old["platform"]],
            pushed_meanwhile=later,
            retain_tags=frozenset({"pinned"} if retained else ()),
            **ARCHIVE,
        )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1
    assert summary["not_superseded_because"]
    assert all(late in reason for reason in summary["not_superseded_because"])
    (line,) = [line for line in logged(caplog) if line.get("action") == "recheck"]
    assert line["late"] == [late]


def test_a_platform_image_only_the_last_look_shows_counts_beside_its_archived_index() -> (
    None
):
    """
    Someone archives the index during the run. Its platform image, which the first read missed, is still ACTIVE, and may
    run in another account.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    other = repo.index("other", tags=["a"], pushed=30)
    (missed,) = [
        detail for detail in repo.details if detail["imageDigest"] == other["platform"]
    ]
    repo.details.remove(missed)
    later.details.append(missed)
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        last_look={
            other["index"]: {
                "imageStatus": "ARCHIVED",
                "lastArchivedAt": days_ago(0),
            }
        },
        pushed_meanwhile=later,
        **ARCHIVE,
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1
    (why,) = summary["not_superseded_because"]
    assert why.startswith(other["index"])


@pytest.mark.parametrize("action", ["archive", "delete"])
def test_a_platform_image_an_index_pushed_during_the_run_shares_stays(
    action: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    ECR would refuse to archive it, or to delete it, after the run archived or deleted its first index.

    :param action: What the run was about to do with the first index's image: ``archive`` or ``delete``.
    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    image = repo.running()
    if action == "archive":
        old = repo.candidate()
    else:
        old = vulnerable_index(repo, "old", tags=["abc"], pushed=20)
    later.index("late", tags=["new"], pushed=0, platforms=[old["platform"]])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deletions=(
                [[old["index"]], [old["attestation"]]] if action == "delete" else []
            ),
            deployed=[image["platform"]] if action == "archive" else [],
            recheck=[old["platform"]],
            pushed_meanwhile=later,
            **(ARCHIVE if action == "archive" else {}),
        )
    assert summary["archived"] == 0
    assert summary["deleted"] == int(action == "delete")
    for line in ArchiveRepo.lines_of(caplog, "deleted"):
        assert line["kept_for_another_index"] == [old["platform"]]


def test_an_archived_index_only_the_last_look_shows_keeps_its_manifest(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The job can't read what it references. ECR refuses to delete the manifest, and the run goes on.

    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["abc"], pushed=20)
    late = later.manifest(
        "late", tags=["new"], pushed=0, media_type=OCI_INDEX, status="ARCHIVED"
    )
    with caplog.at_level("INFO"):
        summary = repo.run(
            deletions=deletes(old),
            recheck=[old["platform"]],
            pushed_meanwhile=later,
            refused={old["platform"]: "ImageReferencedByManifestList"},
            referenced_by={old["platform"]: [late]},
        )
    assert summary["deleted"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "deleted")
    assert line["kept_for_another_index"] == [old["platform"]]


def test_an_index_pushed_during_the_run_over_a_scanned_image_blocks_nothing() -> None:
    """
    A task runs it, so its use is known, and so are the findings of its one image, which was in use before: the new
    build changed nothing. Its attestation is one by the index's annotation only.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    repo.cluster()
    image = repo.running()
    old = repo.candidate()
    late = later.index("late", tags=["new"], pushed=0, platforms=[image["platform"]])
    later.update(
        late["attestation"],
        artifactMediaType="application/vnd.oci.image.config.v1+json",
    )
    repo.task(None, late["index"], on_recheck=True)
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        pushed_meanwhile=later,
        archives=ArchiveRepo.archives(old),
        **ARCHIVE,
    )
    assert summary["not_superseded_because"] == []
    assert summary["archived"] == 1


@pytest.mark.parametrize(
    "late_status, archived, restored, why, goes",
    [
        ("ARCHIVED", 20, None, None, True),
        ("ACTIVATING", 20, None, None, False),
        ("ACTIVATING", 20, 10, None, False),
        ("ARCHIVED", 20, 10, None, False),
        ("ARCHIVED", 5, 10, None, True),
        ("ARCHIVED", None, None, None, False),
        ("ARCHIVED", 20, None, "retained", False),
        ("ARCHIVED", 20, None, "running", False),
    ],
)
def test_a_halfway_archive_is_not_finished_for_an_index_only_the_last_look_shows(
    late_status: str,
    archived: Optional[float],
    restored: Optional[float],
    why: Optional[str],
    goes: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The manifest may be that index's as well as the one's that the first read showed, so the same conditions hold for
    both.

    :param late_status: The index's status.
    :param archived: When it was archived, in days before now; None if ECR doesn't say.
    :param restored: When someone restored the manifest, in days before now; None if no one did.
    :param why: Why the index counts as deployed, if it does.
    :param goes: Whether the run archives the manifest.
    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    repo.cluster()
    left = repo.halfway(pushed=60, archived=1, activated=restored)
    late = later.manifest(
        "late",
        tags=["pinned"],
        pushed=50,
        media_type=OCI_INDEX,
        status=late_status,
    )
    if archived is not None:
        later.update(late, lastArchivedAt=days_ago(archived))
    if why == "running":
        repo.task(None, late, on_recheck=True)
    with caplog.at_level("INFO"):
        summary = repo.run(
            archives=[left["platform"]] if goes else [],
            recheck=[left["platform"]],
            pushed_meanwhile=later,
            retain_tags=frozenset({"pinned"} if why == "retained" else ()),
            **ARCHIVE,
        )
    assert summary["archived"] == int(goes)
    assert summary["deleted"] == 0
    if goes:
        (line,) = ArchiveRepo.lines_of(caplog, "archived")
    else:
        line = ArchiveRepo.kept_line(caplog, left["platform"])
        assert line["reasons"] == ["in_archived_index"]
        assert line["what_to_do"]
    assert line["may_belong_to"] == [left["index"], late]


@pytest.mark.parametrize("late_status", ARCHIVED_STATUSES)
@pytest.mark.parametrize("rule_2", [False, True], ids=["rule-2-off", "rule-2-on"])
def test_a_deletion_waits_when_the_last_look_shows_an_index_that_may_hold_the_image(
    rule_2: bool, late_status: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    It isn't deleted, nor archived instead: the next run judges it with the index from the start.

    :param rule_2: Whether the rule that archives is on.
    :param late_status: The index's status.
    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    single = repo.manifest("single", tags=["v1"], pushed=40)
    repo.vulnerable(single)
    repo.unused(single)
    late = later.manifest(
        "late", tags=["a"], pushed=30, media_type=OCI_INDEX, status=late_status
    )
    later.update(late, lastArchivedAt=days_ago(5))
    with caplog.at_level("INFO"):
        summary = repo.run(
            recheck=[single],
            pushed_meanwhile=later,
            **(ARCHIVE if rule_2 else {}),
        )
    assert summary["candidates"] == 0
    assert summary["dropped_on_recheck"] == 1
    line = ArchiveRepo.kept_line(caplog, single)
    assert line["reasons"] == ["in_archived_index"]
    assert line["may_belong_to"] == [late]


@pytest.mark.parametrize(
    "late_status, archived, goes",
    [("ACTIVATING", 5, False), ("ARCHIVED", 20, False), ("ARCHIVED", 5, True)],
)
def test_an_archive_undoes_no_restore_for_an_index_only_the_last_look_shows(
    late_status: str, archived: float, goes: bool
) -> None:
    """
    Someone restored the platform image that the candidate shares with that index, 10 days ago.

    :param late_status: The index's status.
    :param archived: When it was archived, in days before now.
    :param goes: Whether the run archives the candidate: when the index was archived after that restore.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    image = repo.running()
    old = repo.candidate(pushed=60)
    repo.update(
        old["platform"], lastArchivedAt=days_ago(25), lastActivatedAt=days_ago(10)
    )
    late = later.manifest(
        "late", tags=["a"], pushed=50, media_type=OCI_INDEX, status=late_status
    )
    later.update(late, lastArchivedAt=days_ago(archived))
    summary = repo.run(
        archives=ArchiveRepo.archives(old) if goes else [],
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        pushed_meanwhile=later,
        **ARCHIVE,
    )
    assert summary["archived"] == int(goes)
    assert summary["dropped_on_recheck"] == int(not goes)


@pytest.mark.parametrize("shared", [False, True], ids=["halfway", "shared"])
def test_manifests_pushed_again_during_a_restore_are_not_archived(shared: bool) -> None:
    """
    By their new push times the index on its way back can't hold them. By the first it may.

    :param shared: Whether an ACTIVE index, to be archived, references them too.
    """
    repo = ArchiveRepo()
    if shared:
        image = repo.running()
        old = repo.candidate(pushed=60)
        index = repo.manifest(
            "archived", tags=["a"], pushed=50, media_type=OCI_INDEX, status="ARCHIVED"
        )
        repo.update(index, lastArchivedAt=days_ago(5))
    else:
        old = repo.halfway(pushed=60)
        index = old["index"]
    summary = repo.run(
        deployed=[image["platform"]] if shared else [],
        recheck=[old["platform"]],
        last_look={
            old["platform"]: {"imagePushedAt": days_ago(40)},
            old["attestation"]: {"imagePushedAt": days_ago(40)},
            index: {"imageStatus": "ACTIVATING"},
        },
        **ARCHIVE,
    )
    assert summary["archived"] == summary["deleted"] == 0
    assert summary["dropped_on_recheck"] == 1


@pytest.mark.parametrize("rule_2", [False, True], ids=["rule-2-off", "rule-2-on"])
def test_a_manifest_an_index_pushed_during_the_run_references_is_kept(
    rule_2: bool,
) -> None:
    """
    It was an image of its own, to delete. Now it is a part of another.

    :param rule_2: Whether rule 2 is on.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    single = repo.manifest("single", tags=["abc"], pushed=20)
    repo.unused(single)
    repo.vulnerable(single)
    later.index("late", tags=["new"], pushed=0, platforms=[single])
    summary = repo.run(
        recheck=[single], pushed_meanwhile=later, archive_superseded=rule_2
    )
    assert summary["deleted"] == summary["candidates"] == 0
    assert summary["dropped_on_recheck"] == 1


@pytest.mark.parametrize("kind", ["single", "index"])
def test_an_image_the_first_read_missed_is_not_deleted(
    kind: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    It is old, and nothing protects it. But its pull record was read once only, so the next run judges it.

    :param kind: A ``single`` manifest, or an ``index``.
    :param caplog: The run's log.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["a"], pushed=40)
    if kind == "single":
        root = platform = later.manifest("missed", tags=["b"], pushed=50)
    else:
        missed = later.index("missed", tags=["b"], pushed=50)
        root, platform = missed["index"], missed["platform"]
    repo.unused(platform)
    repo.vulnerable(platform)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deletions=deletes(old),
            recheck=[old["platform"]],
            pushed_meanwhile=later,
        )
    assert summary["deleted"] == summary["candidates"] == 1
    line = ArchiveRepo.kept_line(caplog, root)
    assert line["reasons"] == ["in_use_unknown"]
    assert line["use_judged_by"] == "unknown"


def test_an_index_pushed_during_the_run_that_cannot_be_read_fails_the_run() -> None:
    """
    What it references isn't known, so the run deletes nothing.
    """
    repo, later = ArchiveRepo(), ArchiveRepo()
    old = vulnerable_index(repo, "old", tags=["a"], pushed=40)
    late = later.index("late", tags=["new"], pushed=0)
    later.manifests[late["index"]] = json.dumps(
        {"schemaVersion": 2, "mediaType": OCI_INDEX}
    )
    with pytest.raises(selection.RepositoryError, match="lists no manifests"):
        repo.run(recheck=[old["platform"]], pushed_meanwhile=later)


@pytest.mark.parametrize("again", ["manifest", "index"])
def test_a_push_during_the_run_does_not_change_what_happens_to_an_image(
    again: str,
) -> None:
    """
    ECR takes an index after its manifests. So by the new push times another index may hold the manifest, or none: an
    image to archive would be deleted, or one to delete archived. The first is archived all the same, the second kept.

    :param again: What was pushed again: the ``manifest``, or the archived ``index``.
    """
    repo = ArchiveRepo()
    archived = repo.manifest(
        "archived", tags=["a"], media_type=OCI_INDEX, status="ARCHIVED", pushed=30
    )
    repo.update(archived, lastArchivedAt=days_ago(5))
    single = repo.manifest(
        "single", tags=["v1"], pushed=40 if again == "manifest" else 20
    )
    repo.vulnerable(single)
    repo.unused(single)
    changed = single if again == "manifest" else archived
    summary = repo.run(
        archives=[single] if again == "manifest" else [],
        recheck=[single],
        last_look={changed: {"imagePushedAt": days_ago(10)}},
        **ARCHIVE,
    )
    assert summary["deleted"] == 0
    assert summary["dropped_on_recheck"] == int(again == "index")


@pytest.mark.parametrize("older_has", ["the-same-finding", "a-fixed-finding"])
def test_an_index_restored_during_the_run_frees_no_older_candidate(
    older_has: str,
) -> None:
    """
    Two rollback candidates are kept: the image in use, and the older one. The archived index, ACTIVE again, takes the
    older one's place. No one read the older one again (same finding), or it was to be archived (fixed finding): it must
    not be deleted.

    :param older_has: What Inspector finds in the older candidate.
    """
    repo = ArchiveRepo()
    image = repo.running(findings=[CVE])
    older = repo.candidate(
        "older", pushed=30, findings=[CVE if "same" in older_has else OTHER_CVE]
    )
    back = repo.halfway("back", pushed=20, index_tags=["deployed-at-back"])
    superseded = [older["platform"]] if "fixed" in older_has else []
    summary = repo.run(
        deployed=[image["platform"]],
        reread=bool(superseded),
        recheck=superseded + [back["platform"]],
        last_look={
            back["index"]: {"imageStatus": "ACTIVE", "lastActivatedAt": days_ago(0)}
        },
        archive_superseded=True,
        rollback_candidate_retain_count=2,
    )
    assert summary["deleted"] == summary["archived"] == 0
    assert summary["candidates"] == 0
    assert summary["dropped_on_recheck"] == 1 + len(superseded)


# --- Shared manifests, the cap, a dry run, a failure ---


def test_a_platform_image_an_active_index_references_is_not_archived(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    ECR would refuse, and that index needs it. The log says that it stays.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    # Not a rollback candidate, and too recent to be deleted.
    alias = repo.index("alias", tags=["alias"], pushed=3, platforms=[old["platform"]])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            archives=[old["index"], old["attestation"]],
            **ARCHIVE,
        )
    assert summary["archived"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["digests"] == [old["index"], old["attestation"]]
    assert line["kept_for_another_index"] == [old["platform"]]
    assert alias


def test_a_shared_platform_image_is_archived_with_the_last_of_its_indexes() -> None:
    """
    ECR takes it only once both indexes are in the archive.
    """
    repo = ArchiveRepo()
    image = repo.running()
    first = repo.candidate("first", pushed=30)
    second = repo.index(
        "second", tags=["deployed-at-second"], pushed=20, platforms=[first["platform"]]
    )
    summary = repo.run(
        deployed=[image["platform"]],
        archives=[
            first["index"],
            first["attestation"],
            second["index"],
            second["attestation"],
            first["platform"],
        ],
        **ARCHIVE,
    )
    assert summary["archived"] == 2


def test_a_deletion_leaves_a_manifest_of_an_index_archived_in_the_same_run() -> None:
    """
    The archived index is still in the repository, so ECR would refuse to delete what it references.
    """
    repo = ArchiveRepo()
    image = repo.running()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    old = repo.candidate(pushed=50, platforms=[build["platform"]])
    with_archive_first = repo.run(
        deletions=[],
        deployed=[image["platform"]],
        archives=[old["index"], old["attestation"]],
        max_deletions=1,
        **ARCHIVE,
    )
    assert with_archive_first["archived"] == 1
    assert with_archive_first["left_by_cap"] == 1
    order = selection.RemovalOrder(
        selection.Repository(
            {
                name: selection.Image(name, (), None, None, None, None, "ACTIVE")
                for name in ("a", "b", "shared")
            },
            {"a": ("shared",), "b": ("shared",)},
            frozenset(),
        ),
        frozenset({"shared"}),
    )
    archived = order.remove(selection.Unit("a", ("a", "shared")), selection.ARCHIVE)
    deleted = order.remove(selection.Unit("b", ("b", "shared")), selection.DELETE)
    assert archived == ((("a",),), ("shared",))
    assert deleted == ((("b",),), ("shared",))


def test_the_cap_counts_archived_images_with_deleted_ones_oldest_first() -> None:
    """
    Two go of the three: one deleted, one archived.
    """
    repo = ArchiveRepo()
    image = repo.running()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    first = repo.candidate("first", pushed=30)
    second = repo.candidate("second", pushed=20)
    summary = repo.run(
        deletions=deletes(build),
        deployed=[image["platform"]],
        archives=ArchiveRepo.archives(first),
        max_deletions=2,
        **ARCHIVE,
    )
    assert summary["deleted"] == 1
    assert summary["archived"] == 1
    assert summary["left_by_cap"] == 1
    assert summary["candidates"] == 3
    assert second


def test_a_dry_run_logs_what_it_would_archive_and_calls_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Its line is the real run's, but for the action.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running(findings=[OTHER_CVE])
    old = repo.candidate(findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], dry_run=True, **ARCHIVE)
    assert summary["would_archive"] == 1
    assert summary["archived"] == 0
    assert summary["would_delete"] == 0
    (would,) = ArchiveRepo.lines_of(caplog, "would_archive")
    caplog.clear()
    with caplog.at_level("INFO"):
        repo.run(
            deployed=[image["platform"]], archives=ArchiveRepo.archives(old), **ARCHIVE
        )
    (did,) = ArchiveRepo.lines_of(caplog, "archived")
    # The same line, whether it did or would.
    assert dict(would, action="archived") == did
    assert did["fixed_vulnerabilities"] == [CVE]


def test_an_archive_that_fails_names_the_digests_it_archived(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    They stay archived, and the run fails.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    with caplog.at_level("INFO"), pytest.raises(
        cleanup.ArchiveError, match="ThrottlingException"
    ):
        repo.run(
            deployed=[image["platform"]],
            archives=ArchiveRepo.archives(old),
            archive_error=(old["platform"], "ThrottlingException"),
            **ARCHIVE,
        )
    (line,) = image_lines(caplog)
    assert line["action"] == "archive_failed"
    assert line["digests"] == ArchiveRepo.archives(old)
    assert line["archived_digests"] == [old["index"], old["attestation"]]
    assert "ThrottlingException" in line["error"]


@pytest.mark.parametrize("action", ["archive", "delete"])
def test_a_run_stopped_between_two_writes_has_logged_its_reads_again(
    action: str, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Lambda stops a run that times out, and the run can't log that. The docs say that one without a ``recheck`` line
    changed nothing, and that with one the statuses in ECR tell.

    :param action: What the run does with the image: ``archive`` or ``delete``.
    :param caplog: The run's log.
    :param monkeypatch: Stops the run after ECR took the first call.
    """

    class Stopped(BaseException):
        """Lambda stopped the run: nothing in it can catch this."""

    def stop_after(write: Callable[..., Any]) -> Callable[..., Any]:
        """
        :param write: What makes one call to ECR.
        :return: The same, and then the run stops.
        """

        def stopped(*args: Any) -> None:
            """
            Make the call, and stop before the run learns that it went through.

            :param args: What the run calls ``write`` with, passed on as it is.
            :raise Stopped: always, after the call.
            """
            write(*args)
            raise Stopped

        return stopped

    repo = ArchiveRepo()
    image = repo.running()
    if action == "archive":
        old = repo.candidate()
    else:
        old = vulnerable_index(repo, "old", tags=["abc"], pushed=20)
    for owner, name in (
        (cleanup.Remover, "_archive_image"),
        (cleanup, "delete_images"),
    ):
        monkeypatch.setattr(owner, name, stop_after(getattr(owner, name)))
    with caplog.at_level("INFO"), pytest.raises(Stopped):
        repo.run(
            deletions=deletes(old) if action == "delete" else [],
            archives=ArchiveRepo.archives(old) if action == "archive" else [],
            deployed=[image["platform"]] if action == "archive" else [],
            **(ARCHIVE if action == "archive" else {}),
        )
    (line,) = logged(caplog)
    assert line["action"] == "recheck"
    assert line["read_again"] == [old["platform"]]


@pytest.mark.parametrize("gone", ["index", "attestation", "platform"])
def test_only_what_ecr_archived_is_logged_as_archived(
    gone: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Someone deleted a part of it meanwhile.

    :param gone: The manifest that ECR no longer has.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            archives=ArchiveRepo.archives(old),
            archive_error=(old[gone], "ImageNotFoundException"),
            **ARCHIVE,
        )
    assert summary["archived"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["digests"] == [
        image_digest
        for image_digest in ArchiveRepo.archives(old)
        if image_digest != old[gone]
    ]
    assert line["missing_digests"] == [old[gone]]


def test_an_image_that_was_deleted_meanwhile_counts_as_no_archive(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    ECR archived nothing, so neither the log nor the summary says it did.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    single = repo.manifest("single", tags=["deployed-at-0"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            archives=[single],
            archive_error=(single, "ImageNotFoundException"),
            **ARCHIVE,
        )
    assert summary["archived"] == 0
    assert not ArchiveRepo.lines_of(caplog, "archived")
    (line,) = ArchiveRepo.lines_of(caplog, "already_deleted")
    assert line["digests"] == []
    assert line["missing_digests"] == [single]


def test_an_archive_ecr_answers_with_another_status_fails_the_run(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    ECR took the call, and didn't archive the image.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate()
    with caplog.at_level("INFO"), pytest.raises(cleanup.ArchiveError, match="ACTIVE"):
        repo.run(
            deployed=[image["platform"]],
            archives=[old["index"]],
            archive_status="ACTIVE",
            **ARCHIVE,
        )
    (line,) = ArchiveRepo.lines_of(caplog, "archive_failed")
    assert line["archived_digests"] == []


# --- An archive that stopped halfway, and a restore that did ---


def test_the_next_run_finishes_an_archive_that_stopped_after_the_index(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    It archives the platform image that is still ACTIVE, and names the index that may hold it.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    made = repo.halfway()
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            reread=False,
            archives=[made["platform"]],
            **ARCHIVE,
        )
    assert summary["archived"] == 1
    assert summary["deleted"] == 0
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["digests"] == [made["platform"]]
    assert line["may_belong_to"] == [made["index"]]
    assert line["fixed_vulnerabilities"] == [CVE]


def test_finishing_an_archive_does_not_wait_for_the_findings_of_the_images_in_use(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The index was archived when they were known, and nothing can pull the image by it any more.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    made = repo.halfway()
    with caplog.at_level("INFO"):
        summary = repo.run(archives=[made["platform"]], **ARCHIVE)
    assert summary["archived"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] is None


def test_a_dry_run_logs_the_archive_it_would_finish(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    As for any other archive.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    made = repo.halfway()
    with caplog.at_level("INFO"):
        summary = repo.run(dry_run=True, **ARCHIVE)
    assert summary["would_archive"] == 1
    (line,) = ArchiveRepo.lines_of(caplog, "would_archive")
    assert line["digests"] == [made["platform"]]


def test_with_rule_2_off_a_halfway_archive_is_kept_and_the_log_says_what_to_do(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Not deleted: ECR would refuse it every night. Not a failed run either.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    made = repo.halfway()
    with caplog.at_level("INFO"):
        summary = repo.run()
    assert summary["candidates"] == 0
    assert summary["protected"]["in_archived_index"] == 1
    line = ArchiveRepo.kept_line(caplog, made["platform"])
    assert line["reasons"] == ["in_archived_index"]
    assert line["may_belong_to"] == [made["index"]]
    assert "estore" in line["what_to_do"] and "archive" in line["what_to_do"]


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_a_restore_in_progress_is_left_alone(
    status: str, caplog: pytest.LogCaptureFixture
) -> None:
    """
    The person restored the manifests, and the index is next or on its way.

    :param status: The archived image's status.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    made = repo.halfway(status=status, activated=0.01)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    line = ArchiveRepo.kept_line(caplog, made["platform"])
    assert line["reasons"] == ["in_archived_index", "restored"]


def test_a_restore_that_never_reached_the_index_is_kept_and_the_log_says_what_to_do(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Long after the least age: the job still doesn't undo it, and doesn't fail.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    made = repo.halfway(pushed=60, archived=40, activated=30)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    line = ArchiveRepo.kept_line(caplog, made["platform"])
    assert line["reasons"] == ["in_archived_index"]
    assert "estore" in line["what_to_do"]


def test_an_index_being_restored_keeps_manifests_that_were_never_archived() -> None:
    """
    An archive stopped halfway, and a person restores its index: the manifests need no restore.
    """
    repo = ArchiveRepo()
    repo.halfway(status="ACTIVATING")
    assert repo.run(**ARCHIVE)["candidates"] == 0


@pytest.mark.parametrize(
    "change",
    [{"imageStatus": "ACTIVATING"}, {"imageStatus": "ACTIVE"}],
    ids=["on-its-way", "restored"],
)
def test_a_restore_that_starts_during_the_run_is_not_undone(
    change: Dict[str, Any],
) -> None:
    """
    The index was in the archive at the first read, and isn't at the last look.

    :param change: What changed in ECR's answer.
    """
    repo = ArchiveRepo()
    made = repo.halfway()
    summary = repo.run(
        recheck=[made["platform"]], last_look={made["index"]: change}, **ARCHIVE
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_an_image_restored_before_its_index_was_archived_again_is_finished() -> None:
    """
    Archived, restored whole, and archived again by a run that stopped after the index.
    """
    repo = ArchiveRepo()
    made = repo.halfway(pushed=60, archived=1, activated=30)
    summary = repo.run(archives=[made["platform"]], **ARCHIVE)
    assert summary["archived"] == 1


@pytest.mark.parametrize("indexes", [1, 2])
def test_a_manifest_restored_for_an_archived_index_is_not_archived_with_another(
    indexes: int, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Someone restored the platform image and left its index in the archive, long before the least age. Newer indexes
    reference that platform image too, and would take it along: the last of them, when both go.

    :param indexes: How many ACTIVE indexes share the platform image.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    left = repo.halfway("left", pushed=60, archived=40, activated=30)
    newer = [
        repo.index(
            f"newer-{number}",
            tags=[f"deployed-at-newer-{number}"],
            pushed=20 + number,
            platforms=[left["platform"]],
        )
        for number in range(indexes)
    ]
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["superseded"] == indexes
    assert summary["candidates"] == 0
    for made in newer:
        line = ArchiveRepo.kept_line(caplog, made["index"])
        assert line["reasons"] == ["in_archived_index", "rollback_candidate"]
        assert line["may_belong_to"] == [left["index"]]
        assert "estore" in line["what_to_do"]


def test_a_manifest_an_index_on_its_way_back_may_share_is_not_archived() -> None:
    """
    ECR refuses to restore an index while one of its manifests is in the archive.
    """
    repo = ArchiveRepo()
    image = repo.running()
    old = repo.candidate(pushed=30)
    back = repo.index(
        "back",
        tags=["back"],
        pushed=20,
        platforms=[old["platform"]],
        status="ACTIVATING",
    )
    repo.update(back["index"], lastArchivedAt=days_ago(5))
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0


def test_an_image_restored_whole_is_archived_again_beside_another_archived_index() -> (
    None
):
    """
    Its index came back after its manifests, so they were restored for it, not for the one still in the archive.
    """
    repo = ArchiveRepo()
    image = repo.running()
    made = repo.restored(10, ["deployed-at-1"])
    other = repo.index("other", tags=["other"], pushed=50, status="ARCHIVED")
    repo.update(other["index"], lastArchivedAt=days_ago(25))
    summary = repo.run(
        deployed=[image["platform"]], archives=ArchiveRepo.archives(made), **ARCHIVE
    )
    assert summary["archived"] == 1


@pytest.mark.parametrize(
    "times",
    [
        {"lastArchivedAt": days_ago(40)},
        {"lastArchivedAt": days_ago(30), "lastActivatedAt": days_ago(40)},
    ],
    ids=["no-restore", "a-restore-before-the-archive"],
)
@pytest.mark.parametrize("left", ["halfway", "whole"])
def test_an_image_restored_at_an_unknown_time_is_kept(
    left: str, times: Dict[str, datetime], caplog: pytest.LogCaptureFixture
) -> None:
    """
    It was archived and is ACTIVE, so someone restored it. ECR doesn't say when.

    :param left: How the image was left: ``halfway``, its index still in the archive, or ``whole``.
    :param times: The times ECR gives for its platform image.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    image = repo.running()
    if left == "halfway":
        made = repo.halfway(pushed=60)
    else:
        made = repo.candidate(pushed=60)
    repo.update(made["platform"], **times)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    if left == "halfway":
        line = ArchiveRepo.kept_line(caplog, made["platform"])
        assert line["reasons"] == ["in_archived_index", "restored"]
        assert line["what_to_do"] == selection.WHAT_TO_DO
    else:
        line = ArchiveRepo.kept_line(caplog, made["index"])
        assert line["reasons"] == ["restored", "rollback_candidate"]
        assert line["what_to_do"] == selection.RESTORE_TIME_UNKNOWN


def test_a_manifest_of_an_index_archived_at_an_unknown_time_is_kept() -> None:
    """
    Whether someone restored the manifest since isn't known.
    """
    repo = ArchiveRepo()
    made = repo.halfway(pushed=60, activated=30)
    repo.update(made["index"], lastArchivedAt=None)
    summary = repo.run(**ARCHIVE)
    assert summary["candidates"] == 0
    assert summary["protected"]["in_archived_index"] == 1


@pytest.mark.parametrize("why", ["retained", "running"])
def test_the_manifests_of_an_archived_index_in_use_or_retained_are_kept(
    why: str,
) -> None:
    """
    What protects an index protects its manifests, though the job can't read which they are.

    :param why: What protects the index: ``retained`` or ``running``.
    """
    repo = ArchiveRepo()
    made = repo.halfway(index_tags=["pinned"])
    if why == "running":
        repo.cluster()
        repo.task(None, made["index"])
    retain = frozenset({"pinned"}) if why == "retained" else frozenset()
    assert repo.run(retain_tags=retain, **ARCHIVE)["candidates"] == 0


def test_an_archived_index_pushed_before_a_manifest_does_not_hold_it() -> None:
    """
    ECR takes an index only once its manifests are there.
    """
    repo = ArchiveRepo()
    repo.manifest(
        "archived", tags=["a"], media_type=OCI_INDEX, status="ARCHIVED", pushed=30
    )
    single = repo.manifest("single", tags=["v1"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    assert repo.run(deletions=[[single]])["deleted"] == 1


def test_an_archived_single_manifest_holds_nothing() -> None:
    """
    Only an index references other manifests.
    """
    repo = ArchiveRepo()
    repo.manifest("archived", tags=["a"], status="ARCHIVED", pushed=10)
    single = repo.manifest("single", tags=["v1"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    assert repo.run(deletions=[[single]])["deleted"] == 1


# --- A restored image ---


@pytest.mark.parametrize("activated, protected", [(6.9, True), (7.1, False)])
def test_a_restored_image_is_protected_for_the_least_age(
    activated: float, protected: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Counted from its restore, with a reason of its own.

    :param activated: When the image was restored, in days before now.
    :param protected: Whether the run keeps it.
    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    made = repo.restored(activated, ["abc"])
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=[] if protected else deletes(made))
    assert summary["protected"]["restored"] == int(protected)
    assert summary["deleted"] == int(not protected)
    (line,) = image_lines(caplog)
    if protected:
        assert line["reasons"] == ["restored"]
        assert line["last_activated_at"] == days_ago(activated).isoformat()


@pytest.mark.parametrize("activated, archived", [(6.9, 0), (7.1, 1)])
def test_both_rules_leave_a_restored_candidate_its_least_age(
    activated: float, archived: int
) -> None:
    """
    The image in use is newer and has none of its findings: only the restore protects it.

    :param activated: When the image was restored, in days before now.
    :param archived: How many images the run archives.
    """
    repo = ArchiveRepo()
    image = repo.running(pushed=2)
    made = repo.restored(activated, ["deployed-at-1"])
    summary = repo.run(
        deployed=[image["platform"]],
        reread=bool(archived),
        archives=ArchiveRepo.archives(made) if archived else [],
        **BOTH,
    )
    assert summary["archived"] == archived


# --- Settings, the models, the summary ---


def test_the_rules_are_off_unless_the_environment_turns_them_on() -> None:
    """
    With both off, the module leaves the variables out.
    """
    off = selection.Settings.from_environment(environment())
    assert (off.min_age_newer_only, off.archive_superseded) == (False, False)
    on = selection.Settings.from_environment(
        environment(MIN_AGE_NEWER_ONLY="true", ARCHIVE_SUPERSEDED="true")
    )
    assert (on.min_age_newer_only, on.archive_superseded) == (True, True)


@pytest.mark.parametrize("name", ["MIN_AGE_NEWER_ONLY", "ARCHIVE_SUPERSEDED"])
def test_a_wrong_rule_setting_fails_the_run(name: str) -> None:
    """
    It must say true or false.

    :param name: The setting's variable.
    """
    with pytest.raises(selection.SettingsError, match=name):
        selection.Settings.from_environment(environment(**{name: "yes"}))


@pytest.mark.parametrize("field", ["lastArchivedAt", "lastActivatedAt"])
def test_an_ecr_model_without_the_archives_times_fails_the_run(
    field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Without them a restored image would look like any old one.

    :param field: The field the model lacks.
    :param monkeypatch: Undoes what the test replaces.
    """
    clients = make_clients()
    shape = clients.ecr.meta.service_model.shape_for("ImageDetail")
    assert field in shape.members
    monkeypatch.delitem(shape.members, field)
    monkeypatch.setattr(
        clients.ecr.meta.service_model, "shape_for", lambda _name: shape
    )
    required = {
        ("ecr", "ImageDetail"): cleanup.REQUIRED_MODEL_FIELDS[("ecr", "ImageDetail")]
    }
    monkeypatch.setattr(cleanup, "REQUIRED_MODEL_FIELDS", required)
    with pytest.raises(cleanup.CleanupError, match=field):
        cleanup.check_models(clients)


def test_the_summary_with_both_rules_off_archives_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    The new counts are there, and zero.

    :param caplog: The run's log.
    """
    repo = ArchiveRepo()
    made = vulnerable_index(repo, "old", tags=["abc"])
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=deletes(made))
    assert summary["archived"] == summary["would_archive"] == summary["superseded"] == 0
    assert summary["not_superseded_because"] == []
    (line,) = ArchiveRepo.lines_of(caplog, "deleted")
    # The line of an image nothing archived says no more than it did.
    assert not {"status", "may_belong_to", "fixed_vulnerabilities"} & set(line)
    assert json.loads(json.dumps(logged(caplog)[-1]["summary"])) == summary
