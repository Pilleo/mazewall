#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Run with python3 scripts/test_ci_required_gate.py; no external dependencies."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Final

LANES: Final = (
    "core-quality", "mutation-tests", "security-check", "build-logic-validation",
    "go-validation", "optional-integrations", "confined-helper-kernel",
)
GATE: Final = Path(__file__).with_name("ci_required_gate.py")


class RequiredGateTest(unittest.TestCase):
    def run_gate(self, needs: object, variable: str = "", dispatch: str = "") -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, CI_NEEDS=json.dumps(needs), GO_VARIABLE=variable, GO_INPUT=dispatch)
        return subprocess.run([sys.executable, str(GATE)], env=env, capture_output=True, text=True, check=False)

    def test_each_required_lane_reports_every_result_and_fails_closed(self) -> None:
        for lane in LANES:
            for result in ("success", "failure", "cancelled", "skipped", "", "unknown", "failure\n::warning::injected"):
                with self.subTest(lane=lane, result=result):
                    needs = {name: {"result": result if name == lane else "success"} for name in LANES}
                    completed = self.run_gate(needs, variable="true")
                    self.assertEqual(completed.returncode, 0 if result == "success" else 1, completed.stderr)
                    self.assertEqual(len(completed.stdout.splitlines()), len(LANES))
                    display = "unknown" if "\n" in result else result or "missing"
                    self.assertIn(f"{lane}: result={display} ", completed.stdout)
                    self.assertIn("outcome=required-success" if result == "success" else "outcome=rejected", completed.stdout)

    def test_go_skip_is_accepted_only_when_both_flags_are_disabled(self) -> None:
        for variable in ("", "false", "true"):
            for dispatch in ("", "false", "true"):
                for result in ("success", "failure", "cancelled", "skipped", "", "unknown"):
                    with self.subTest(variable=variable, dispatch=dispatch, result=result):
                        needs = {lane: {"result": result if lane == "go-validation" else "success"} for lane in LANES}
                        completed = self.run_gate(needs, variable, dispatch)
                        allowed_skip = result == "skipped" and variable != "true" and dispatch != "true"
                        self.assertEqual(completed.returncode, 0 if result == "success" or allowed_skip else 1, completed.stderr)
                        if allowed_skip:
                            self.assertIn("go-validation: result=skipped outcome=optional-skip", completed.stdout)

    def test_required_job_set_is_exact(self) -> None:
        needs = {lane: {"result": "success", "outputs": {}} for lane in LANES}
        self.assertEqual(self.run_gate(needs).returncode, 0)
        for lane in LANES:
            with self.subTest(lane=lane):
                completed = self.run_gate({name: job for name, job in needs.items() if name != lane})
                self.assertEqual(completed.returncode, 1)
                self.assertIn(f"{lane}: result=missing", completed.stdout)
        unexpected = self.run_gate(dict(needs, unexpected={"result": "success"}))
        self.assertEqual(unexpected.returncode, 1)
        self.assertIn("Unexpected required jobs", unexpected.stderr)

    def test_duplicate_job_and_result_keys_are_rejected(self) -> None:
        normal = json.dumps({lane: {"result": "success"} for lane in LANES})
        job = '"core-quality": {"result": "success"}'
        for raw in (
            normal.replace(job, f"{job}, {job}"),
            normal.replace(job, '"core-quality": {"result": "success", "result": "success"}'),
        ):
            with self.subTest(raw=raw):
                env = dict(os.environ, CI_NEEDS=raw, GO_VARIABLE="", GO_INPUT="")
                completed = subprocess.run(
                    [sys.executable, str(GATE)], env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 1, "Duplicate CI evidence was accepted")
                self.assertIn("duplicate key", completed.stderr)

    def test_invalid_result_envelopes_fail(self) -> None:
        needs = {lane: {"result": "success"} for lane in LANES}
        for invalid in ([], "", 7, None, {}):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.run_gate(invalid).returncode, 1)
        needs["core-quality"] = {"result": []}
        self.assertEqual(self.run_gate(needs).returncode, 1)


if __name__ == "__main__":
    unittest.main()
