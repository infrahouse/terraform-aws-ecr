"""
What the module plans for the vulnerable image cleanup's two rules: the lifecycle policy's JSON, the role's policy and
the inputs it refuses. No AWS: ``terraform test`` plans a copy of the module with made-up credentials.

The runs are in ``test_data/vulnerable_image_cleanup_plan/archive.tftest.hcl``. They pass at the lowest AWS provider the
module takes, which can't write the archive's lifecycle rule by itself, and at the newest.
"""

import os
import shutil
import subprocess
from os import path as osp
from pathlib import Path

import pytest

from tests.conftest import LOG, TERRAFORM_ROOT_DIR

MODULE_DIR = Path(osp.dirname(osp.dirname(osp.abspath(__file__))))
TERRAFORM_TIMEOUT = 600


def terraform(directory: Path, *args: str) -> str:
    """
    Run terraform with no AWS credentials but those the test's provider block makes up.

    :param directory: Where to run it.
    :param args: Its arguments.
    :return: What it printed.
    """
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("AWS_")
    }
    result = subprocess.run(
        ["terraform", *args],
        cwd=directory,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=TERRAFORM_TIMEOUT,
    )
    LOG.info("terraform %s:\n%s", " ".join(args), result.stdout)
    assert result.returncode == 0, result.stdout
    return result.stdout


@pytest.mark.parametrize(
    "aws_provider_version", ["6.0.0", "~> 6.0"], ids=["lowest-aws-6", "aws-6"]
)
def test_plan(aws_provider_version: str, tmp_path: Path) -> None:
    """
    Plan the module with each rule on and off.

    :param aws_provider_version: The AWS provider's version constraint.
    :param tmp_path: Where the copy of the module goes.
    """
    for source in MODULE_DIR.glob("*.tf"):
        shutil.copy(source, tmp_path)
    shutil.copytree(
        MODULE_DIR / "vulnerable_image_cleanup",
        tmp_path / "vulnerable_image_cleanup",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (tmp_path / "tests").mkdir()
    shutil.copy(
        MODULE_DIR
        / TERRAFORM_ROOT_DIR
        / "vulnerable_image_cleanup_plan"
        / "archive.tftest.hcl",
        tmp_path / "tests",
    )
    (tmp_path / "version_override.tf").write_text(
        "terraform {\n  required_providers {\n    aws = {\n"
        f'      source  = "hashicorp/aws"\n      version = "{aws_provider_version}"\n'
        "    }\n  }\n}\n"
    )
    terraform(tmp_path, "init", "-backend=false", "-input=false", "-no-color")
    output = terraform(tmp_path, "test", "-no-color")
    assert "9 passed, 0 failed" in output
