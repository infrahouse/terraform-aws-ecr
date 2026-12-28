"""
What ECR's archive storage class does to an image, and what Inspector says of it: AWS's behaviour, not the module's.

Two images are built from an old Debian base, so Inspector reports HIGH and CRITICAL findings in them, and pushed as
BuildKit pushes them: an index with the platform image and its attestation. "archived", the older one, is archived and
restored. "kept" isn't touched, and shows what would have happened anyway.

1. ECR refuses to archive a manifest while an ACTIVE index references it.
2. Archiving the index archives the index alone. Its platform image and attestation stay ACTIVE, and are archived on
   their own after it. The tag stays on the index.
3. An archived image can't be pulled, by its tag, its index's digest or its platform image's digest.
4. Inspector closes every finding the archived platform image had, and its coverage says why.
5. A restore goes the other way: ECR refuses to restore the index before the manifests it references are ACTIVE.
6. A restored image has its tag and its push time, and can be pulled. Inspector scans it, and reports its findings
   again. The lifecycle's count rule ranks it by its push time, as selection.rollback_candidates_kept() does.

Every wait has a bound, and raises when it reaches it. tests/archive_behaviour.py has the scenario.
"""

import json
import uuid
from os import path as osp
from pathlib import Path
from typing import Optional

import boto3
import pytest
from pytest_infrahouse import terraform_apply

from tests.archive_behaviour import ArchiveRepository, ArchiveScenario, Docker
from tests.conftest import LOG, TERRAFORM_ROOT_DIR, prepare_terraform_root
from tests.ecr_images import docker_available

# The Makefile's Region. CI runs `make test`, which names none, and would run the test in pytest-infrahouse's default.
REGION = "us-west-2"


@pytest.mark.skipif(
    not docker_available(),
    reason="The archive test builds images with docker buildx.",
)
@pytest.mark.parametrize("aws_provider_version", ["~> 6.0"], ids=["aws-6"])
def test_archive_and_restore(
    test_role_arn: Optional[str],
    keep_after: bool,
    aws_provider_version: str,
    boto3_session: boto3.Session,
    tmp_path: Path,
) -> None:
    """
    Make a repository with the module, run the scenario in it, destroy it, and check that it is gone.

    :param test_role_arn: The role Terraform assumes, if any.
    :param keep_after: Whether to keep the repository.
    :param aws_provider_version: The AWS provider's version constraint.
    :param boto3_session: A session of the test role.
    :param tmp_path: A directory for the build contexts.
    """
    terraform_dir = osp.join(TERRAFORM_ROOT_DIR, "archive_behaviour")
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
        ArchiveScenario(boto3_session, repository, Docker(), tmp_path).run()
    if not keep_after:
        repository.check_deleted()
