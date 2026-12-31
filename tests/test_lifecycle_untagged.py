"""
Which manifests a lifecycle rule for untagged images expires: AWS's behaviour, not the module's.

BuildKit pushes an image as an index, its platform image and its attestation. The index carries the tags, and the other
two are untagged. The test pushes one synthetic image of each shape, and previews the module's rule for untagged images
(``expire_count_untagged``) with one count after another. It finds that:

1. Every untagged ACTIVE manifest takes one of the places the rule keeps, by its push time, newest first. So do the
   platform image and the attestation of an index that is in the repository, tagged or archived. An archived manifest
   takes none.
2. The rule expires the ones without a place, but not one that an index references, ACTIVE or ARCHIVED, unless it
   expires that index too.
3. It expires nothing newer in place of a manifest it can't expire. So it can keep more than its count.

A preview expires nothing. What ECR's real passes did with these shapes, and with those that a test can't wait for, is
in the description of the pull request that added this test.
"""

import json
import time
import uuid
from os import path as osp
from typing import Dict, Optional, Set

import boto3
import pytest
from pytest_infrahouse import terraform_apply

from tests.archive_behaviour import ACTIVE, ARCHIVED, ArchiveRepository
from tests.conftest import LOG, TERRAFORM_ROOT_DIR, prepare_terraform_root
from tests.ecr_images import push_synthetic_index, push_synthetic_platform

# The Makefile's Region. CI runs `make test`, which names none, and would run the test in pytest-infrahouse's default.
REGION = "us-west-2"


class UntaggedScenario:
    """
    One image of each shape in one repository, and what the rule for untagged images would expire of them.

    A manifest's name is its shape and its role, such as ``live.platform``. The shapes, in push order:

    * ``untagged``: an index without a tag, and its two manifests;
    * ``plain``: one untagged manifest that no index references;
    * ``orphans``: the index was deleted, and its two manifests remain;
    * ``live``: the index is tagged, and all three are ACTIVE;
    * ``mid-archive``: the index is ARCHIVED, and its two manifests are still ACTIVE;
    * ``archived``: all three are ARCHIVED.

    :param repository: The test's repository.
    """

    ARCHIVE_TIMEOUT = 120
    PREVIEW_TIMEOUT = 300
    CHILDREN = ("platform", "attestation")
    GONE = "gone"
    STATUSES = {
        "untagged.platform": ACTIVE,
        "untagged.attestation": ACTIVE,
        "untagged.index": ACTIVE,
        "plain.platform": ACTIVE,
        "orphans.platform": ACTIVE,
        "orphans.attestation": ACTIVE,
        "orphans.index": GONE,
        "live.platform": ACTIVE,
        "live.attestation": ACTIVE,
        "live.index": ACTIVE,
        "mid-archive.platform": ACTIVE,
        "mid-archive.attestation": ACTIVE,
        "mid-archive.index": ARCHIVED,
        "archived.platform": ARCHIVED,
        "archived.attestation": ARCHIVED,
        "archived.index": ARCHIVED,
    }
    TAGS = {
        "live.index": ["live"],
        "mid-archive.index": ["mid-archive"],
        "archived.index": ["archived"],
    }
    UNTAGGED = {"untagged.platform", "untagged.attestation", "untagged.index"}
    # What the rule would expire, by its count. Ten untagged manifests are ACTIVE. The oldest are the untagged index's
    # two, then that index, the plain one, the orphans, and last those of the live and of the half archived image.
    EXPIRED: Dict[int, Set[str]] = {
        10: set(),
        # The two without a place are referenced by an index that has one. The rule doesn't take the next two instead.
        8: set(),
        7: UNTAGGED,
        6: UNTAGGED | {"plain.platform"},
        # The orphans aren't a pair to ECR: one can go without the other.
        5: UNTAGGED | {"plain.platform", "orphans.platform"},
        4: UNTAGGED | {"plain.platform", "orphans.platform", "orphans.attestation"},
        # Nothing more with the lowest count there is: neither the live image's manifests nor the half archived one's.
        1: UNTAGGED | {"plain.platform", "orphans.platform", "orphans.attestation"},
    }

    def __init__(self, repository: ArchiveRepository) -> None:
        self._repository = repository
        self._digests: Dict[str, str] = {}

    def run(self) -> None:
        """
        Push the images, bring them into their shapes, check those, and preview the rule with each count.
        """
        self._push()
        self._shape()
        self._check_shapes()
        for count, expired in self.EXPIRED.items():
            assert self._expiring(count) == expired, f"with a count of {count}"

    def _archive(self, name: str) -> None:
        """
        :param name: The name of the manifest to archive.
        """
        digest = self._digests[name]
        assert self._repository.set_storage_class(digest, "ARCHIVE") == ARCHIVED
        self._repository.wait_for_status(
            [digest], ARCHIVED, [ACTIVE], self.ARCHIVE_TIMEOUT
        )

    def _check_shapes(self) -> None:
        """
        Check in one listing that the repository holds the manifests the test left there and no other, and each one's
        status, its tags, and that they were pushed one after the other, as the rule goes by it.
        """
        details = self._repository.describe()
        unknown = set(details) - set(self._digests.values())
        assert not unknown, "manifests the test didn't push"
        present = {
            name: details[digest]
            for name, digest in self._digests.items()
            if digest in details
        }
        statuses = {name: detail["imageStatus"] for name, detail in present.items()}
        assert {
            name: statuses.get(name, self.GONE) for name in self._digests
        } == self.STATUSES
        assert {
            name: detail["imageTags"]
            for name, detail in present.items()
            if detail.get("imageTags")
        } == self.TAGS
        pushed = [detail["imagePushedAt"] for detail in present.values()]
        assert pushed == sorted(set(pushed)), "two manifests with one push time"

    def _expiring(self, count: int) -> Set[str]:
        """
        :param count: How many untagged images the rule keeps.
        :return: The names of the manifests it would expire.
        """
        names = {digest: name for name, digest in self._digests.items()}
        expiring = {
            names[digest]
            for digest in self._repository.expiring(count, self.PREVIEW_TIMEOUT)
        }
        LOG.info("With a count of %d it would expire %s", count, sorted(expiring))
        return expiring

    def _push(self) -> None:
        """
        Push the images, each manifest at least a second after the one before it, so that ECR can't take two of them
        for equally old.
        """
        ecr = self._repository.ecr
        ecr.meta.events.register(
            "before-call.ecr.PutImage", lambda **_: time.sleep(1.1)
        )
        self._push_index("untagged", None)
        self._digests["plain.platform"] = push_synthetic_platform(
            ecr, self._repository.name, "plain"
        )["digest"]
        for shape in ("orphans", "live", "mid-archive", "archived"):
            self._push_index(shape, shape)
        LOG.info("Pushed %s", json.dumps(self._digests, indent=4))

    def _push_index(self, shape: str, tag: Optional[str]) -> None:
        """
        :param shape: The image's shape.
        :param tag: The index's tag, if it gets one.
        """
        made = push_synthetic_index(
            self._repository.ecr, self._repository.name, shape, tag
        )
        for role in (*self.CHILDREN, "index"):
            self._digests[f"{shape}.{role}"] = made[role]

    def _shape(self) -> None:
        """
        Delete one index, and archive two: one alone, and one with its manifests after it.
        """
        answer = self._repository.ecr.batch_delete_image(
            repositoryName=self._repository.name,
            imageIds=[{"imageDigest": self._digests["orphans.index"]}],
        )
        assert not answer["failures"], answer["failures"]
        self._archive("mid-archive.index")
        self._archive("archived.index")
        for role in self.CHILDREN:
            self._archive(f"archived.{role}")


@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_expire_untagged(
    test_role_arn: Optional[str],
    keep_after: bool,
    aws_provider_version: str,
    boto3_session: boto3.Session,
) -> None:
    """
    Make a repository with the module, run the scenario in it, destroy it, and check that it is gone.

    :param test_role_arn: The role Terraform assumes, if any.
    :param keep_after: Whether to keep the repository.
    :param aws_provider_version: The AWS provider's version constraint.
    :param boto3_session: A session of the test role.
    """
    terraform_dir = osp.join(TERRAFORM_ROOT_DIR, "lifecycle_untagged")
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
        UntaggedScenario(repository).run()
    if not keep_after:
        repository.check_deleted()
