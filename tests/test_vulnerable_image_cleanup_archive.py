"""
Unit tests of what the vulnerable image cleanup does with ECR's archive, and of its two opt-in rules: no AWS.

The rules are ``min_age_newer_only`` (the least age protects only images newer than the newest one in use or retained)
and ``archive_superseded`` (a rollback candidate with a finding that no image in use or retained has is archived).
The repository, the stubbed clients and their answers are those of ``tests/test_vulnerable_image_cleanup.py``: a call a
test gave no answer for, such as an archive in a dry run or a BatchGetImage of an archived index, fails it.
"""

import json
from typing import Any, Dict, List, Optional, Sequence

import pytest

import cleanup
import selection
from tests.test_vulnerable_image_cleanup import (
    OCI_INDEX,
    OTHER_ACCOUNT,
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
    vulnerable_index,
)

ARCHIVED_STATUSES = ["ARCHIVED", "ACTIVATING"]
# Rule 2 with the lifecycle keeping three rollback candidates, and both rules.
ARCHIVE = {"archive_superseded": True, "rollback_candidate_retain_count": 3}
BOTH = dict(ARCHIVE, min_age_newer_only=True)
CVE = "CVE-2026-0001"
OTHER_CVE = "CVE-2026-0002"


def running(
    repo: Repo,
    name: str = "running",
    pushed: float = 10,
    last_in_use: float = 0,
    findings: Sequence[str] = (),
    **kwargs: Any,
) -> Dict[str, str]:
    """A deployed image that Inspector scanned and shows in use, with the findings given."""
    made = repo.index(name, tags=[f"deployed-at-{name}"], pushed=pushed, **kwargs)
    repo.covered(made["platform"], in_use_count=0, last_in_use=last_in_use)
    for vulnerability in findings:
        repo.vulnerable(made["platform"], vulnerability=vulnerability)
    return made


def candidate(
    repo: Repo,
    name: str = "candidate",
    pushed: float = 20,
    findings: Sequence[str] = (CVE,),
    tags: Sequence[str] = (),
    first_observed: float = 10,
    **kwargs: Any,
) -> Dict[str, str]:
    """A rollback candidate out of use, with the findings given."""
    made = repo.index(
        name, tags=[f"deployed-at-{name}", *tags], pushed=pushed, **kwargs
    )
    platform = made.get("platform") or kwargs["platforms"][0]
    repo.unused(platform)
    for vulnerability in findings:
        repo.vulnerable(
            platform, vulnerability=vulnerability, first_observed=first_observed
        )
    return made


def archives(made: Dict[str, str]) -> List[str]:
    """The archives of a whole BuildKit index: the index, then its attestation, then the image with the findings."""
    return [made["index"], made["attestation"], made["platform"]]


def lines_of(caplog: pytest.LogCaptureFixture, action: str) -> List[Dict[str, Any]]:
    """The run's log lines with an action."""
    return [line for line in image_lines(caplog) if line["action"] == action]


# --- Archived images in the repository, with both rules off ---


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_a_run_completes_beside_an_archived_image_and_logs_it_as_kept(status, caplog):
    # BatchGetImage's stub takes a request for the ACTIVE index only.
    repo = Repo()
    old = vulnerable_index(repo, "old", tags=["abc"])
    archived = repo.index("archived", tags=["deployed-at-1"], status=status)
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=deletes(old))
    assert summary["deleted"] == 1
    assert summary["archived"] == 0
    kept = lines_of(caplog, "kept")
    assert sorted(line["digests"][0] for line in kept) == sorted(archived.values())
    assert [line["reasons"] for line in kept] == [["not_active"]] * 3
    assert [line["status"] for line in kept] == [status] * 3
    (index,) = [line for line in kept if line["digests"] == [archived["index"]]]
    assert index["tags"] == ["deployed-at-1"]


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_an_archived_image_is_never_archived_or_deleted_again(status):
    # Its findings may still be there for the minutes Inspector takes to close them.
    repo = Repo()
    image = running(repo)
    gone = candidate(repo, status=status)
    summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    assert summary["protected"]["not_active"] == 1
    assert gone


def test_an_archived_image_whose_media_type_ecr_did_not_give_is_not_read():
    repo = Repo()
    repo.index("archived", tags=["a"], status="ARCHIVED", media_type=None)
    assert repo.run()["images_seen"] == 3


def test_an_index_goes_without_a_manifest_an_archived_index_references_too(caplog):
    # The job can't read the archived index, so it learns this from ECR's refusal, and only then.
    repo = Repo()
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
    (line,) = lines_of(caplog, "deleted")
    assert line["digests"] == [old["index"], old["attestation"]]
    assert line["kept_for_another_index"] == [old["platform"]]


def test_a_refusal_that_names_an_index_the_job_read_still_fails_the_run():
    repo = Repo()
    old = vulnerable_index(repo, "old", tags=["abc"], pushed=40)
    archived = repo.index("archived", tags=["a"], status="ARCHIVED")
    with pytest.raises(cleanup.DeletionError, match="ImageReferencedByManifestList"):
        repo.run(
            deletions=deletes(old),
            refused={old["platform"]: "ImageReferencedByManifestList"},
            referenced_by={old["platform"]: [archived["index"], old["index"]]},
        )


def test_an_index_inside_an_archived_index_is_kept_whole(caplog):
    repo = Repo()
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
    assert not lines_of(caplog, "deleted")
    (line,) = [
        line
        for line in lines_of(caplog, "kept")
        if line["digests"][0] == inner["index"]
    ]
    assert line["reasons"] == ["in_archived_index"]
    assert line["may_belong_to"] == [outer]
    assert "estore" in line["what_to_do"]


# --- Rule 1: the least age protects only what is newer than the newest image in use or retained ---


@pytest.mark.parametrize("rule, deleted", [(False, 0), (True, 1)], ids=["off", "on"])
def test_a_build_older_than_the_image_in_use_is_not_recent(rule, deleted):
    repo = Repo()
    running(repo, pushed=2)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=3)
    summary = repo.run(
        deletions=deletes(passed_over) if rule else [], min_age_newer_only=rule
    )
    assert summary["deleted"] == deleted
    assert summary["protected"]["recent"] == 1 - deleted


@pytest.mark.parametrize("pushed, protected", [(0.9, True), (1.1, False)])
def test_a_passed_over_build_is_protected_for_one_day(pushed, protected):
    repo = Repo()
    running(repo, pushed=0.5)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=pushed)
    summary = repo.run(
        deletions=[] if protected else deletes(passed_over), min_age_newer_only=True
    )
    assert summary["protected"]["recent"] == int(protected)


def test_a_build_newer_than_the_image_in_use_keeps_the_least_age():
    repo = Repo()
    running(repo, pushed=6)
    vulnerable_index(repo, "newer", tags=["abc"], pushed=5)
    summary = repo.run(min_age_newer_only=True)
    assert summary["protected"]["recent"] == 1
    assert summary["deleted"] == 0


def test_a_build_pushed_with_the_image_in_use_keeps_the_least_age():
    repo = Repo()
    running(repo, pushed=3)
    vulnerable_index(repo, "beside", tags=["abc"], pushed=3)
    assert repo.run(min_age_newer_only=True)["protected"]["recent"] == 1


def test_a_retained_image_passes_a_build_over_too():
    # The newest of the images in use or retained counts, whichever it is.
    repo = Repo()
    running(repo, pushed=6)
    repo.index("retained", tags=["pinned"], pushed=2)
    passed_over = vulnerable_index(repo, "passed-over", tags=["abc"], pushed=3)
    summary = repo.run(
        deletions=deletes(passed_over),
        min_age_newer_only=True,
        retain_tags=frozenset({"pinned"}),
    )
    assert summary["deleted"] == 1


def test_with_no_image_in_use_or_retained_the_least_age_is_as_before():
    # Neither an unused image nor one of unknown use passes a build over.
    repo = Repo()
    newest = repo.index("unused", tags=["a"], pushed=1)
    repo.unused(newest["platform"])
    unknown = repo.index("unknown", tags=["b"], pushed=2)
    repo.covered(unknown["platform"], in_use_count=0, last_in_use=None)
    vulnerable_index(repo, "build", tags=["abc"], pushed=3)
    summary = repo.run(min_age_newer_only=True)
    assert summary["protected"]["recent"] == 1


def test_rule_1_takes_no_other_protection_away():
    repo = Repo()
    running(repo, pushed=2)
    candidate(repo, pushed=3)
    summary = repo.run(min_age_newer_only=True, rollback_candidate_retain_count=3)
    assert summary["protected"]["rollback_candidate"] == 1
    assert summary["protected"]["recent"] == 0
    assert summary["candidates"] == 0


def test_a_task_that_starts_during_the_run_passes_no_build_over():
    # The reads again covered the first read's candidates only, so what they show can't add another.
    repo = Repo()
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


def test_a_superseded_candidate_is_archived_index_first(caplog):
    repo = Repo()
    image = running(repo)
    old = candidate(repo, tags=["sha-1"], findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]], archives=archives(old), **ARCHIVE
        )
    assert summary["archived"] == 1
    assert summary["deleted"] == 0
    assert summary["candidates"] == 1
    assert summary["superseded"] == 1
    assert summary["not_superseded_because"] == []
    (line,) = image_lines(caplog)
    assert line["action"] == "archived"
    assert line["digests"] == archives(old)
    assert line["tags"] == ["deployed-at-candidate", "sha-1"]
    assert line["fixed_vulnerabilities"] == [CVE, OTHER_CVE]


def test_with_rule_2_off_a_superseded_candidate_is_kept():
    # And the run reads the findings of the images in use no more than before.
    repo = Repo()
    running(repo)
    candidate(repo)
    summary = repo.run(rollback_candidate_retain_count=3)
    assert summary["candidates"] == 0
    assert summary["protected"]["rollback_candidate"] == 1


def test_a_candidate_whose_findings_the_image_in_use_has_too_is_kept(caplog):
    repo = Repo()
    image = running(repo, findings=[CVE])
    old = candidate(repo)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    assert summary["superseded"] == 0
    (line,) = [
        line for line in lines_of(caplog, "kept") if line["digests"][0] == old["index"]
    ]
    assert line["reasons"] == ["rollback_candidate"]
    assert line["fixed_vulnerabilities"] == []


def test_one_finding_the_image_in_use_does_not_have_is_enough(caplog):
    repo = Repo()
    image = running(repo, findings=[CVE])
    old = candidate(repo, findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        repo.run(deployed=[image["platform"]], archives=archives(old), **ARCHIVE)
    (line,) = lines_of(caplog, "archived")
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
def test_the_image_in_use_has_a_finding_that_would_not_qualify_too(finding):
    # The image in use still has the vulnerability: Inspector only rates it differently there.
    repo = Repo()
    image = running(repo)
    repo.vulnerable(image["platform"], **finding)
    candidate(repo)
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0


def test_a_closed_finding_of_the_image_in_use_does_not_count():
    repo = Repo()
    image = running(repo)
    repo.vulnerable(image["platform"], status="CLOSED")
    old = candidate(repo)
    summary = repo.run(deployed=[image["platform"]], archives=archives(old), **ARCHIVE)
    assert summary["archived"] == 1


@pytest.mark.parametrize("last_in_use, archived", [(1.9, 0), (2.1, 2)])
def test_the_replaced_image_counts_as_in_use_through_its_soak(last_in_use, archived):
    # The fix is deployed. Until the replaced image's soak ends it is in use, and so are its findings: neither it nor
    # an older candidate goes.
    repo = Repo()
    fixed = running(repo, "fixed", pushed=2)
    replaced = running(
        repo, "replaced", pushed=20, last_in_use=last_in_use, findings=[CVE]
    )
    older = candidate(repo, "older", pushed=30)
    deployed = [fixed["platform"]] + ([] if archived else [replaced["platform"]])
    summary = repo.run(
        deployed=sorted(deployed),
        reread=bool(archived),
        archives=archives(older) + archives(replaced) if archived else [],
        **ARCHIVE,
    )
    assert summary["archived"] == archived


def test_a_retained_image_with_the_finding_keeps_the_candidate():
    repo = Repo()
    image = running(repo)
    pinned = repo.index("pinned", tags=["pinned"], pushed=25)
    repo.unused(pinned["platform"])
    repo.vulnerable(pinned["platform"])
    candidate(repo)
    summary = repo.run(
        deployed=sorted([image["platform"], pinned["platform"]]),
        reread=False,
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0


def test_a_retained_candidate_is_never_archived(caplog):
    repo = Repo()
    image = running(repo)
    pinned = candidate(repo, tags=["pinned"])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=sorted([image["platform"], pinned["platform"]]),
            reread=False,
            retain_tags=frozenset({"pinned"}),
            **ARCHIVE,
        )
    assert summary["candidates"] == 0
    (line,) = lines_of(caplog, "kept")
    assert line["reasons"] == ["retained_tag", "rollback_candidate"]


@pytest.mark.parametrize("rule_1", [False, True], ids=["rule-1-off", "rule-1-on"])
def test_a_recent_candidate_waits_for_the_least_age_without_rule_1(rule_1, caplog):
    repo = Repo()
    image = running(repo, pushed=2.5)
    old = candidate(repo, pushed=4)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            reread=rule_1,
            archives=archives(old) if rule_1 else [],
            min_age_newer_only=rule_1,
            **ARCHIVE,
        )
    assert summary["archived"] == int(rule_1)
    assert summary["superseded"] == 1
    if not rule_1:
        (line,) = lines_of(caplog, "kept")
        assert line["reasons"] == ["recent", "rollback_candidate"]


@pytest.mark.parametrize("first_observed, archived", [(1.9, 0), (2.1, 1)])
def test_a_finding_supersedes_only_after_the_soak(first_observed, archived):
    # Inspector reports a new vulnerability image by image. A run in between would see it on every candidate, and not
    # yet on the image in use, and archive them all.
    repo = Repo()
    image = running(repo)
    old = candidate(repo, first_observed=first_observed)
    summary = repo.run(
        deployed=[image["platform"]],
        reread=bool(archived),
        archives=archives(old) if archived else [],
        **ARCHIVE,
    )
    assert summary["archived"] == archived


def test_an_image_that_is_no_rollback_candidate_is_deleted_not_archived():
    repo = Repo()
    image = running(repo)
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    old = candidate(repo)
    summary = repo.run(
        deletions=deletes(build),
        deployed=[image["platform"]],
        archives=archives(old),
        **ARCHIVE,
    )
    assert summary["deleted"] == 1
    assert summary["archived"] == 1


def test_a_superseded_single_manifest_is_archived():
    repo = Repo()
    image = running(repo)
    single = repo.manifest("single", tags=["deployed-at-0"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    summary = repo.run(deployed=[image["platform"]], archives=[single], **ARCHIVE)
    assert summary["archived"] == 1


# --- Rule 2 fails closed ---


def test_nothing_in_use_or_retained_supersedes_no_candidate():
    # Then no fix is known to be deployed, and every finding is one that no image in use has.
    repo = Repo()
    candidate(repo)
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
def test_an_image_in_use_that_inspector_has_not_scanned_supersedes_none(scan):
    repo = Repo()
    repo.cluster()
    image = repo.index("running", tags=["deployed-at-running"], pushed=10)
    repo.task(None, image["index"])
    if scan:
        repo.covered(image["platform"], scan=scan)
    candidate(repo)
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert image["platform"] in why
    assert scan is None or scan[1] in why


def test_every_platform_image_in_use_must_be_scanned():
    repo = Repo()
    amd = repo.manifest("multi/amd64", pushed=10)
    arm = repo.manifest("multi/arm64", pushed=10)
    repo.index("multi", tags=["deployed-at-m"], pushed=10, platforms=[amd, arm])
    repo.covered(amd, in_use_count=1, last_in_use=0)
    candidate(repo)
    summary = repo.run(deployed=sorted([amd, arm]), reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert arm in why


def test_an_image_of_unknown_use_supersedes_none():
    # A task in another account may still run it, and what Inspector finds in it isn't asked.
    repo = Repo()
    repo.allow(pull_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}))
    image = running(repo)
    unknown = repo.index("unknown", tags=["b"], pushed=30, platform_pulled=25)
    candidate(repo)
    summary = repo.run(deployed=[image["platform"]], reread=False, **ARCHIVE)
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert unknown["index"] in why


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_an_archived_image_of_unknown_use_does_not_stop_the_rule(status, caplog):
    # What the rule archived was pulled when it was deployed. Another account may pull, and Inspector gives no in-use
    # data for an image in the archive, so its use reads as unknown for as long as it stays there.
    repo = Repo()
    repo.allow(pull_statement({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:root"}))
    image = running(repo)
    archived = repo.manifest("archived", pushed=30, pulled=25, status=status)
    made = candidate(repo)
    summary = repo.run(deployed=[image["platform"]], archives=archives(made), **ARCHIVE)
    assert summary["not_superseded_because"] == []
    assert summary["archived"] == 1
    (kept,) = lines_of(caplog, "kept")
    assert kept["digests"] == [archived]
    assert kept["reasons"] == ["in_use_unknown", "not_active"]


def test_a_retained_image_in_the_archive_supersedes_none():
    # Inspector closed its findings, so what it holds isn't known.
    repo = Repo()
    image = running(repo)
    pinned = repo.manifest(
        "pinned", tags=["pinned"], media_type=OCI_INDEX, status="ARCHIVED"
    )
    candidate(repo)
    summary = repo.run(
        deployed=[image["platform"]],
        reread=False,
        retain_tags=frozenset({"pinned"}),
        **ARCHIVE,
    )
    assert summary["candidates"] == 0
    (why,) = summary["not_superseded_because"]
    assert pinned in why and "ARCHIVED" in why


def test_the_summary_names_the_first_images_that_block_superseding():
    repo = Repo()
    repo.cluster()
    for number in range(12):
        image = repo.index(f"running-{number}", tags=[f"t{number}"], pushed=10)
        repo.task(None, image["platform"])
    candidate(repo)
    platforms = sorted(digest(f"running-{number}/platform") for number in range(12))
    summary = repo.run(deployed=platforms, reread=False, **ARCHIVE)
    assert len(summary["not_superseded_because"]) == 11
    assert summary["not_superseded_because"][-1] == "and 2 more"


def test_a_failed_read_of_the_findings_of_the_images_in_use_archives_nothing(
    monkeypatch,
):
    repo = Repo()
    running(repo)
    candidate(repo)

    def fail(*_args: Any) -> None:
        raise cleanup.CleanupError("ListFindings failed")

    monkeypatch.setattr(cleanup, "read_vulnerabilities", fail)
    with pytest.raises(cleanup.CleanupError, match="ListFindings"):
        repo.run(**ARCHIVE)


# --- Reading again before archiving ---


def test_the_reads_again_cover_a_candidate_to_archive():
    repo = Repo()
    image = running(repo)
    old = candidate(repo)
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        archives=archives(old),
        **ARCHIVE,
    )
    assert summary["archived"] == 1


def test_a_candidate_pulled_during_the_run_is_kept():
    repo = Repo()
    image = running(repo)
    old = candidate(repo)
    summary = repo.run(
        deployed=[image["platform"]],
        recheck=[old["platform"]],
        recheck_pulls=[{old["platform"]: 0}],
        **ARCHIVE,
    )
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_an_image_that_starts_during_the_run_supersedes_none():
    # Its findings weren't read: it may be a rollback, to an image with the candidates' findings.
    repo = Repo()
    image = running(repo)
    older = candidate(repo, "older", pushed=30)
    starting = candidate(repo, "starting")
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


def test_a_use_the_reads_again_show_supersedes_no_other_candidate():
    # At first nothing was in use, so nothing was superseded, and no candidate's pull record was read again.
    repo = Repo()
    repo.cluster()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    candidate(repo)
    starting = repo.index("starting", tags=["c"], pushed=10)
    repo.unused(starting["platform"])
    repo.task(None, starting["index"], on_recheck=True)
    summary = repo.run(deletions=deletes(build), recheck=[build["platform"]], **ARCHIVE)
    assert summary["deleted"] == 1
    assert summary["archived"] == 0


def test_a_use_the_reads_again_settle_supersedes_no_candidate():
    # The use of the retained image was unknown at first, so nothing was superseded, and the candidate's pull record
    # wasn't read again. The task that starts settles it, for the next run.
    repo = Repo()
    repo.cluster()
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    candidate(repo)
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


def test_a_finding_only_the_first_read_shows_counts_too(caplog):
    repo = Repo()
    image = running(repo)
    old = candidate(repo, findings=[CVE, OTHER_CVE])
    # Not a qualifying one, so only the reads of the images in use can show it.
    repo.vulnerable(image["platform"], severity="LOW")
    repo.findings_on_reread = []
    with caplog.at_level("INFO"):
        repo.run(deployed=[image["platform"]], archives=archives(old), **ARCHIVE)
    (line,) = lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] == [OTHER_CVE]


def test_a_finding_only_the_second_read_shows_keeps_the_candidate():
    # A read of Inspector's findings may miss some.
    repo = Repo()
    image = running(repo)
    candidate(repo)
    repo.vulnerable(image["platform"])
    repo.findings_on_reread = [repo.findings.pop()]
    summary = repo.run(deployed=[image["platform"]], **ARCHIVE)
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_the_findings_of_many_images_in_use_are_read_ten_at_a_time():
    repo = Repo()
    made = [running(repo, f"running-{number}") for number in range(11)]
    old = candidate(repo)
    summary = repo.run(
        deployed=sorted(image["platform"] for image in made),
        archives=archives(old),
        archive_superseded=True,
        rollback_candidate_retain_days=30,
    )
    assert summary["archived"] == 1


# --- Shared manifests, the cap, a dry run, a failure ---


def test_a_platform_image_an_active_index_references_is_not_archived(caplog):
    repo = Repo()
    image = running(repo)
    old = candidate(repo)
    # Not a rollback candidate, and too recent to be deleted.
    alias = repo.index("alias", tags=["alias"], pushed=3, platforms=[old["platform"]])
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            archives=[old["index"], old["attestation"]],
            **ARCHIVE,
        )
    assert summary["archived"] == 1
    (line,) = lines_of(caplog, "archived")
    assert line["digests"] == [old["index"], old["attestation"]]
    assert line["kept_for_another_index"] == [old["platform"]]
    assert alias


def test_a_shared_platform_image_is_archived_with_the_last_of_its_indexes():
    repo = Repo()
    image = running(repo)
    first = candidate(repo, "first", pushed=30)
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


def test_a_deletion_leaves_a_manifest_of_an_index_archived_in_the_same_run():
    # The archived index is still in the repository, so ECR would refuse to delete what it references.
    repo = Repo()
    image = running(repo)
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    old = candidate(repo, pushed=50, platforms=[build["platform"]])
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


def test_the_cap_counts_archived_images_with_deleted_ones_oldest_first():
    repo = Repo()
    image = running(repo)
    build = vulnerable_index(repo, "build", tags=["abc"], pushed=40)
    first = candidate(repo, "first", pushed=30)
    second = candidate(repo, "second", pushed=20)
    summary = repo.run(
        deletions=deletes(build),
        deployed=[image["platform"]],
        archives=archives(first),
        max_deletions=2,
        **ARCHIVE,
    )
    assert summary["deleted"] == 1
    assert summary["archived"] == 1
    assert summary["left_by_cap"] == 1
    assert summary["candidates"] == 3
    assert second


def test_a_dry_run_logs_what_it_would_archive_and_calls_nothing(caplog):
    repo = Repo()
    image = running(repo, findings=[OTHER_CVE])
    old = candidate(repo, findings=[CVE, OTHER_CVE])
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], dry_run=True, **ARCHIVE)
    assert summary["would_archive"] == 1
    assert summary["archived"] == 0
    assert summary["would_delete"] == 0
    (would,) = lines_of(caplog, "would_archive")
    caplog.clear()
    with caplog.at_level("INFO"):
        repo.run(deployed=[image["platform"]], archives=archives(old), **ARCHIVE)
    (did,) = lines_of(caplog, "archived")
    # The same line, whether it did or would.
    assert dict(would, action="archived") == did
    assert did["fixed_vulnerabilities"] == [CVE]


def test_an_archive_that_fails_names_the_digests_it_archived(caplog):
    repo = Repo()
    image = running(repo)
    old = candidate(repo)
    with caplog.at_level("INFO"), pytest.raises(
        cleanup.ArchiveError, match="ThrottlingException"
    ):
        repo.run(
            deployed=[image["platform"]],
            archives=archives(old),
            archive_error=(old["platform"], "ThrottlingException"),
            **ARCHIVE,
        )
    (line,) = image_lines(caplog)
    assert line["action"] == "archive_failed"
    assert line["digests"] == archives(old)
    assert line["archived_digests"] == [old["index"], old["attestation"]]
    assert "ThrottlingException" in line["error"]


def test_an_image_deleted_meanwhile_does_not_fail_the_archive(caplog):
    repo = Repo()
    image = running(repo)
    old = candidate(repo)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            archives=archives(old),
            archive_error=(old["attestation"], "ImageNotFoundException"),
            **ARCHIVE,
        )
    assert summary["archived"] == 1


def test_an_archive_ecr_answers_with_another_status_fails_the_run(monkeypatch):
    class Ecr:
        @staticmethod
        def update_image_storage_class(**_kwargs: Any) -> Dict[str, Any]:
            return {"imageStatus": "ACTIVE"}

    from tests.test_vulnerable_image_cleanup import settings

    with pytest.raises(cleanup.ArchiveError, match="ACTIVE"):
        cleanup.archive_images(settings(), Ecr(), ["sha256:a"])


# --- An archive that stopped halfway, and a restore that did ---


def halfway(
    repo: Repo,
    name: str = "halfway",
    pushed: float = 20,
    status: str = "ARCHIVED",
    archived: float = 1,
    activated: Optional[float] = None,
    index_tags: Sequence[str] = ("deployed-at-halfway",),
) -> Dict[str, str]:
    """
    An index in the archive whose platform image and attestation are ACTIVE, with Inspector's finding on the former.

    Without ``activated``, as an archive that stopped after the index leaves them. With it, as a restore does, which
    takes the manifests first.
    """
    made = repo.index(name, tags=index_tags, pushed=pushed)
    repo.update(made["index"], imageStatus=status, lastArchivedAt=days_ago(archived))
    for child in (made["platform"], made["attestation"]):
        if activated is not None:
            repo.update(
                child,
                lastArchivedAt=days_ago(archived),
                lastActivatedAt=days_ago(activated),
            )
    repo.unused(made["platform"])
    repo.vulnerable(made["platform"])
    return made


def test_the_next_run_finishes_an_archive_that_stopped_after_the_index(caplog):
    repo = Repo()
    image = running(repo)
    made = halfway(repo)
    with caplog.at_level("INFO"):
        summary = repo.run(
            deployed=[image["platform"]],
            reread=False,
            halfway={made["index"]: {}},
            archives=[made["platform"]],
            **ARCHIVE,
        )
    assert summary["archived"] == 1
    assert summary["deleted"] == 0
    (line,) = lines_of(caplog, "archived")
    assert line["digests"] == [made["platform"]]
    assert line["may_belong_to"] == [made["index"]]
    assert line["fixed_vulnerabilities"] == [CVE]


def test_finishing_an_archive_does_not_wait_for_the_findings_of_the_images_in_use(
    caplog,
):
    # The index was archived when they were known, and nothing can pull the image by it any more.
    repo = Repo()
    made = halfway(repo)
    with caplog.at_level("INFO"):
        summary = repo.run(
            halfway={made["index"]: {}}, archives=[made["platform"]], **ARCHIVE
        )
    assert summary["archived"] == 1
    (line,) = lines_of(caplog, "archived")
    assert line["fixed_vulnerabilities"] is None


def test_a_dry_run_logs_the_archive_it_would_finish(caplog):
    repo = Repo()
    made = halfway(repo)
    with caplog.at_level("INFO"):
        summary = repo.run(halfway={made["index"]: {}}, dry_run=True, **ARCHIVE)
    assert summary["would_archive"] == 1
    (line,) = lines_of(caplog, "would_archive")
    assert line["digests"] == [made["platform"]]


def test_with_rule_2_off_a_halfway_archive_is_kept_and_the_log_says_what_to_do(caplog):
    # Not deleted: ECR would refuse it every night. Not a failed run either.
    repo = Repo()
    made = halfway(repo)
    with caplog.at_level("INFO"):
        summary = repo.run()
    assert summary["candidates"] == 0
    assert summary["protected"]["in_archived_index"] == 1
    (line,) = [
        line
        for line in lines_of(caplog, "kept")
        if line["digests"] == [made["platform"]]
    ]
    assert line["reasons"] == ["in_archived_index"]
    assert line["may_belong_to"] == [made["index"]]
    assert "estore" in line["what_to_do"] and "archive" in line["what_to_do"]


@pytest.mark.parametrize("status", ARCHIVED_STATUSES)
def test_a_restore_in_progress_is_left_alone(status, caplog):
    # The person restored the manifests, and the index is next or on its way.
    repo = Repo()
    image = running(repo)
    made = halfway(repo, status=status, activated=0.01)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    (line,) = [
        line
        for line in lines_of(caplog, "kept")
        if line["digests"] == [made["platform"]]
    ]
    assert line["reasons"] == ["in_archived_index", "restored"]


def test_a_restore_that_never_reached_the_index_is_kept_and_the_log_says_what_to_do(
    caplog,
):
    # Long after the least age: the job still doesn't undo it, and doesn't fail.
    repo = Repo()
    image = running(repo)
    made = halfway(repo, pushed=60, archived=40, activated=30)
    with caplog.at_level("INFO"):
        summary = repo.run(deployed=[image["platform"]], reread=False, **BOTH)
    assert summary["candidates"] == 0
    (line,) = [
        line
        for line in lines_of(caplog, "kept")
        if line["digests"] == [made["platform"]]
    ]
    assert line["reasons"] == ["in_archived_index"]
    assert "estore" in line["what_to_do"]


def test_an_index_being_restored_keeps_manifests_that_were_never_archived():
    # An archive stopped halfway, and a person restores its index: the manifests need no restore.
    repo = Repo()
    halfway(repo, status="ACTIVATING")
    assert repo.run(**ARCHIVE)["candidates"] == 0


@pytest.mark.parametrize(
    "change",
    [{"imageStatus": "ACTIVATING"}, {"imageStatus": "ACTIVE"}],
    ids=["on-its-way", "restored"],
)
def test_a_restore_that_starts_during_the_run_is_not_undone(change):
    repo = Repo()
    made = halfway(repo)
    summary = repo.run(halfway={made["index"]: change}, **ARCHIVE)
    assert summary["archived"] == 0
    assert summary["dropped_on_recheck"] == 1


def test_an_image_restored_before_its_index_was_archived_again_is_finished():
    # Archived, restored whole, and archived again by a run that stopped after the index.
    repo = Repo()
    made = halfway(repo, pushed=60, archived=1, activated=30)
    summary = repo.run(
        halfway={made["index"]: {}}, archives=[made["platform"]], **ARCHIVE
    )
    assert summary["archived"] == 1


@pytest.mark.parametrize("why", ["retained", "running"])
def test_the_manifests_of_an_archived_index_in_use_or_retained_are_kept(why):
    # What protects an index protects its manifests, though the job can't read which they are.
    repo = Repo()
    made = halfway(repo, index_tags=["pinned"])
    if why == "running":
        repo.cluster()
        repo.task(None, made["index"])
    retain = frozenset({"pinned"}) if why == "retained" else frozenset()
    assert repo.run(retain_tags=retain, **ARCHIVE)["candidates"] == 0


def test_an_archived_index_pushed_before_a_manifest_does_not_hold_it():
    # ECR takes an index only once its manifests are there.
    repo = Repo()
    repo.manifest(
        "archived", tags=["a"], media_type=OCI_INDEX, status="ARCHIVED", pushed=30
    )
    single = repo.manifest("single", tags=["v1"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    assert repo.run(deletions=[[single]])["deleted"] == 1


def test_an_archived_single_manifest_holds_nothing():
    repo = Repo()
    repo.manifest("archived", tags=["a"], status="ARCHIVED", pushed=10)
    single = repo.manifest("single", tags=["v1"], pushed=20)
    repo.vulnerable(single)
    repo.unused(single)
    assert repo.run(deletions=[[single]])["deleted"] == 1


# --- A restored image ---


def restored(repo: Repo, activated: float, tags: Sequence[str]) -> Dict[str, str]:
    """An image pushed 60 days ago, archived 20 days ago and restored whole."""
    made = repo.index("restored", tags=tags, pushed=60)
    for image in made.values():
        repo.update(
            image, lastArchivedAt=days_ago(20), lastActivatedAt=days_ago(activated)
        )
    repo.unused(made["platform"])
    repo.vulnerable(made["platform"])
    return made


@pytest.mark.parametrize("activated, protected", [(6.9, True), (7.1, False)])
def test_a_restored_image_is_protected_for_the_least_age(activated, protected, caplog):
    repo = Repo()
    made = restored(repo, activated, ["abc"])
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=[] if protected else deletes(made))
    assert summary["protected"]["restored"] == int(protected)
    assert summary["deleted"] == int(not protected)
    (line,) = image_lines(caplog)
    if protected:
        assert line["reasons"] == ["restored"]
        assert line["last_activated_at"] == days_ago(activated).isoformat()


@pytest.mark.parametrize("activated, archived", [(6.9, 0), (7.1, 1)])
def test_both_rules_leave_a_restored_candidate_its_least_age(activated, archived):
    # The image in use is newer and has none of its findings: only the restore protects it.
    repo = Repo()
    image = running(repo, pushed=2)
    made = restored(repo, activated, ["deployed-at-1"])
    summary = repo.run(
        deployed=[image["platform"]],
        reread=bool(archived),
        archives=archives(made) if archived else [],
        **BOTH,
    )
    assert summary["archived"] == archived


# --- Settings, the models, the summary ---


def test_the_rules_are_off_unless_the_environment_turns_them_on():
    # With both off, the module leaves the variables out.
    off = selection.Settings.from_environment(environment())
    assert (off.min_age_newer_only, off.archive_superseded) == (False, False)
    on = selection.Settings.from_environment(
        environment(MIN_AGE_NEWER_ONLY="true", ARCHIVE_SUPERSEDED="true")
    )
    assert (on.min_age_newer_only, on.archive_superseded) == (True, True)


@pytest.mark.parametrize("name", ["MIN_AGE_NEWER_ONLY", "ARCHIVE_SUPERSEDED"])
def test_a_wrong_rule_setting_fails_the_run(name):
    with pytest.raises(selection.SettingsError, match=name):
        selection.Settings.from_environment(environment(**{name: "yes"}))


@pytest.mark.parametrize("field", ["lastArchivedAt", "lastActivatedAt"])
def test_an_ecr_model_without_the_archives_times_fails_the_run(field, monkeypatch):
    # Without them a restored image would look like any old one.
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


def test_the_summary_with_both_rules_off_archives_nothing(caplog):
    repo = Repo()
    made = vulnerable_index(repo, "old", tags=["abc"])
    with caplog.at_level("INFO"):
        summary = repo.run(deletions=deletes(made))
    assert summary["archived"] == summary["would_archive"] == summary["superseded"] == 0
    assert summary["not_superseded_because"] == []
    (line,) = lines_of(caplog, "deleted")
    # The line of an image nothing archived says no more than it did.
    assert not {"status", "may_belong_to", "fixed_vulnerabilities"} & set(line)
    assert json.loads(json.dumps(logged(caplog)[-1]["summary"])) == summary
