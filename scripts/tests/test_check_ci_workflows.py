#!/usr/bin/env python3
"""Tests for scripts/check_ci_workflows.py action SHA-pinning enforcement."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "check_ci_workflows.py"


class CheckCiWorkflowsTest(unittest.TestCase):
    def run_checker(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_repo_workflows_pass(self) -> None:
        result = self.run_checker()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pinned action references", result.stdout)

    def test_unpinned_step_action_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / "unpinned-step.yml"
            workflow.write_text(
                "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n",
                encoding="utf-8",
            )
            result = self.run_checker(str(workflow))
            self.assertEqual(result.returncode, 1)
            self.assertIn("actions/checkout@v6", result.stderr)

    def test_unpinned_job_reusable_workflow_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / "unpinned-job.yml"
            workflow.write_text(
                "name: test\non: push\njobs:\n  reusable:\n    uses: org/repo/.github/workflows/ci.yml@main\n",
                encoding="utf-8",
            )
            result = self.run_checker(str(workflow))
            self.assertEqual(result.returncode, 1)
            self.assertIn("org/repo/.github/workflows/ci.yml@main", result.stderr)

    def test_docker_uses_requires_sha256_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "docker-tag.yml"
            bad.write_text(
                "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker://alpine:latest\n",
                encoding="utf-8",
            )
            bad_res = self.run_checker(str(bad))
            self.assertEqual(bad_res.returncode, 1)
            self.assertIn("docker://alpine:latest", bad_res.stderr)

            good = Path(tmp) / "docker-digest.yml"
            good.write_text(
                "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                encoding="utf-8",
            )
            good_res = self.run_checker(str(good))
            self.assertEqual(good_res.returncode, 0, good_res.stderr)

    def test_sha_pinned_and_local_actions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workflow = Path(tmp) / "pinned.yml"
            workflow.write_text(
                "name: test\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n"
                "      - uses: ./.github/actions/local\n",
                encoding="utf-8",
            )
            result = self.run_checker(str(workflow))
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
