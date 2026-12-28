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
RUNS = "archive.tftest.hcl"


class ModuleCopy:
    """
    A copy of the module, with the runs of ``archive.tftest.hcl``, that ``terraform test`` plans without AWS.

    :param directory: An empty directory for it.
    """

    # What the runs' made-up ARNs name. It is no account's, and nothing sends it anywhere.
    ACCOUNT_ID = "0" * 12

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    # --- Public methods ---

    def create(self, aws_provider_version: str) -> None:
        """
        Copy the module and the runs, and initialize it.

        :param aws_provider_version: The AWS provider's version constraint.
        """
        for source in MODULE_DIR.glob("*.tf"):
            shutil.copy(source, self._directory)
        shutil.copytree(
            MODULE_DIR / "vulnerable_image_cleanup",
            self._directory / "vulnerable_image_cleanup",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        runs = MODULE_DIR / TERRAFORM_ROOT_DIR / "vulnerable_image_cleanup_plan"
        (self._directory / "tests").mkdir()
        (self._directory / "tests" / RUNS).write_text(
            (runs / RUNS).read_text().replace("ACCOUNT_ID", self.ACCOUNT_ID)
        )
        (self._directory / "version_override.tf").write_text(
            "terraform {\n  required_providers {\n    aws = {\n"
            f'      source  = "hashicorp/aws"\n      version = "{aws_provider_version}"\n'
            "    }\n  }\n}\n"
        )
        self._terraform("init", "-backend=false", "-input=false", "-no-color")

    def test(self) -> str:
        """
        :return: What ``terraform test`` printed.
        """
        return self._terraform("test", "-no-color")

    # --- Private methods ---

    def _terraform(self, *args: str) -> str:
        """
        Run terraform with no AWS credentials but those the runs' provider block makes up.

        :param args: Its arguments.
        :return: What it printed.
        """
        result = subprocess.run(
            ["terraform", *args],
            cwd=self._directory,
            env={
                name: value
                for name, value in os.environ.items()
                if not name.startswith("AWS_")
            },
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
    module = ModuleCopy(tmp_path)
    module.create(aws_provider_version)
    assert "11 passed, 0 failed" in module.test()
