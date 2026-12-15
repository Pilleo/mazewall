#!/usr/bin/env python3
"""Tests for scripts/check_ci_workflows.py action SHA-pinning enforcement."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
SCRIPT = SCRIPTS_DIR / "check_ci_workflows.py"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_required_gate  # noqa: E402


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

    def test_required_gate_lanes_match_ci_workflow(self) -> None:
        doc = yaml.safe_load((SCRIPTS_DIR.parent / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        jobs = doc["jobs"]
        gate = jobs["build-test-publish"]
        expected_lanes = [lane.value for lane in ci_required_gate.Lane]
        self.assertEqual(gate["name"], "Build, Test, Security Scan & Publish")
        self.assertEqual(gate["needs"], expected_lanes)
        for lane_id in expected_lanes:
            self.assertIn(lane_id, jobs)

    def test_native_and_agentless_path_gating_and_go_cache(self) -> None:
        doc = yaml.safe_load((SCRIPTS_DIR.parent / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        native_job = doc["jobs"]["native-and-agentless"]
        steps = {step.get("name"): step for step in native_job["steps"]}

        self.assertEqual(steps["Checkout Code"]["with"]["fetch-depth"], 0)
        self.assertEqual(steps["Detect Native and Agentless Go Changes"]["id"], "changes")
        self.assertEqual(
            steps["Run Native Stack Agent CMake and CTest"]["if"],
            "steps.changes.outputs.native == 'true'",
        )

        setup_go = steps["Set up Go"]
        self.assertEqual(setup_go["if"], "steps.changes.outputs.go == 'true'")
        self.assertIs(setup_go["with"]["cache"], True)
        cache_paths = setup_go["with"]["cache-dependency-path"]
        self.assertIn("profiler/hotspot-agentless/go.sum", cache_paths)
        self.assertIn("profiler/hotspot-agentless/dependencies.lock.json", cache_paths)

        self.assertEqual(
            steps["Run HotSpot Agentless Go Unit and Vulnerability Gates"]["if"],
            "steps.changes.outputs.go == 'true'",
        )

    def test_dependabot_excludes_demos_and_groups_updates(self) -> None:
        doc = yaml.safe_load((SCRIPTS_DIR.parent / ".github/dependabot.yml").read_text(encoding="utf-8"))
        self.assertEqual(doc["version"], 2)
        updates = doc["updates"]
        self.assertTrue(all(entry.get("directory") != "/build-logic" for entry in updates))
        self.assertTrue(all(entry.get("open-pull-requests-limit") == 1 for entry in updates))

        gradle_root = next(
            entry for entry in updates if entry.get("package-ecosystem") == "gradle" and entry.get("directory") == "/"
        )
        self.assertIn("demos/**", gradle_root["exclude-paths"])
        self.assertIn("tests/consumers/**", gradle_root["exclude-paths"])
        self.assertIn("gradle-dependencies", gradle_root["groups"])
        ignored = {item["dependency-name"] for item in gradle_root["ignore"]}
        for expected in (
            "org.apache.logging.log4j:*",
            "com.thoughtworks.xstream:*",
            "org.yaml:snakeyaml",
            "dev.langchain4j:*",
            "org.springframework.boot:org.springframework.boot.gradle.plugin",
        ):
            self.assertIn(expected, ignored)

    def test_ci_80_20_efficiency_and_fail_closed_controls(self) -> None:
        doc = yaml.safe_load((SCRIPTS_DIR.parent / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        jobs = doc["jobs"]

        core_run = jobs["core-quality"]["steps"][-2]["run"]
        for task in (
            ":unitCheck",
            ":verifyGradleReproducibility",
            ":portals:runtime:assemble",
            ":portals:codegen:assemble",
            ":portals:worker:assemble",
            ":profiler:assemble",
        ):
            self.assertIn(task, core_run)

        integ_steps = {step.get("name"): step for step in jobs["integrations-and-consumers"]["steps"]}
        self.assertIn("--build-cache", integ_steps["Run Build Logic Checks"]["run"])
        spring_demo_run = integ_steps["Run Spring Integration and Demo Checks"]["run"]
        self.assertIn("-PincludeSpringIntegration=true", spring_demo_run)
        self.assertIn(":integrations:spring:mazewall-spring-boot:assemble", spring_demo_run)
        self.assertIn(":demos:vulnerable-web-app:assemble", spring_demo_run)
        self.assertIn("--continue", spring_demo_run)

        baseline_steps = {step.get("name"): step for step in jobs["baseline-kernel"]["steps"]}
        baseline_run = baseline_steps["Run Privileged Kernel Gate"]["run"]
        self.assertIn("--max-workers=3", baseline_run)
        self.assertNotIn(" assemble ", f" {baseline_run} ")

        confined_steps = {step.get("name"): step for step in jobs["confined-helper-kernel"]["steps"]}
        self.assertEqual(confined_steps["Checkout Code"]["with"]["fetch-depth"], 0)
        self.assertEqual(confined_steps["Detect Confined Helper Changes"]["id"], "targets")
        self.assertIn("scripts/ci_confined_targets.py", confined_steps["Detect Confined Helper Changes"]["run"])
        for gated_name in (
            "Identify Confined Runner Image",
            "Restore Confined Runner Image",
            "Load or Build Confined Runner Image",
            "Identify Confined Gradle Inputs",
            "Restore Confined Gradle Dependencies",
            "Restore Confined Gradle Task Outputs",
            "Run Fresh Confined Helper Kernel Tests",
        ):
            self.assertEqual(confined_steps[gated_name]["if"], "steps.targets.outputs.run == 'true'")
        self.assertEqual(
            confined_steps["Upload Confined Helper Evidence"]["if"],
            "always() && steps.targets.outputs.run == 'true'",
        )
        restore_deps = confined_steps["Restore Confined Gradle Dependencies"]["with"]
        save_deps = confined_steps["Save Confined Gradle Dependencies"]["with"]
        self.assertTrue(restore_deps["key"].startswith("confined-dependencies-v3-"))
        self.assertEqual(restore_deps["key"], save_deps["key"])
        self.assertIn("steps.confined_gradle_key.outputs.wrapper", restore_deps["restore-keys"])

        mutation_steps = {step.get("name"): step for step in jobs["mutation-tests"]["steps"]}
        self.assertEqual(mutation_steps["Checkout Code"]["with"]["fetch-depth"], 0)
        self.assertEqual(mutation_steps["Detect Mutation Test Targets"]["id"], "targets")
        for gated_name in ("Set up JDK 25", "Setup Gradle", "Run PIT Mutation Coverage"):
            self.assertEqual(mutation_steps[gated_name]["if"], "steps.targets.outputs.run == 'true'")
        self.assertIn("--max-workers=2", mutation_steps["Run PIT Mutation Coverage"]["run"])

        security_steps = {step.get("name"): step for step in jobs["security-check"]["steps"]}
        self.assertNotIn("Set up JDK 25", security_steps)
        self.assertNotIn("Setup Gradle", security_steps)
        self.assertNotIn("Verify Dependency Locks and Checksums", security_steps)
        self.assertIn("scripts/tests/test_ci_mutation_targets.py", security_steps["Validate CI Workflows and Required Gate"]["run"])
        self.assertIn("scripts/tests/test_ci_confined_targets.py", security_steps["Validate CI Workflows and Required Gate"]["run"])


if __name__ == "__main__":
    unittest.main()
