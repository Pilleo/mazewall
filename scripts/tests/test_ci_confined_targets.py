#!/usr/bin/env python3
"""Tests for scripts/ci_confined_targets.py fail-closed PR path gating."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_confined_targets  # noqa: E402


class ShouldRunConfinedTest(unittest.TestCase):
    def test_safe_skip_paths_return_false(self) -> None:
        self.assertFalse(
            ci_confined_targets.should_run_confined(
                [
                    "docs/architecture/testing-strategy.md",
                    "README.md",
                    "GETTING_STARTED.md",
                    "SECURITY.md",
                    "AGENTS.md",
                    "CLAUDE.md",
                    "CONTRIBUTING.md",
                    "LICENSE",
                    ".github/dependabot.yml",
                    ".gitignore",
                    ".gitattributes",
                    ".editorconfig",
                    ".agents/CODE_QUALITY.md",
                    "demos/vulnerable-web-app/build.gradle.kts",
                    "integrations/spring/mazewall-spring-boot/build.gradle.kts",
                    "detekt-rules/src/main/kotlin/Rule.kt",
                    "config/detekt/detekt.yml",
                    "tests/repository/src/test/kotlin/RepoTest.kt",
                    "portals/build.gradle.kts",
                    "portals/runtime/src/main/kotlin/Codec.kt",
                    "portals/worker/src/main/kotlin/Worker.kt",
                    "portals/codegen/src/main/kotlin/Gen.kt",
                    "profiler/src/main/kotlin/Daemon.kt",
                    "profiler/hotspot-agentless/main.go",
                    "profiler/native/src/agent.cpp",
                    "test-support/containers/build.gradle.kts",
                ],
            ),
        )
        self.assertFalse(ci_confined_targets.should_run_confined([]))

    def test_triggering_and_malformed_paths_fail_closed_to_true(self) -> None:
        triggering_paths = (
            "platform/src/main/kotlin/Foo.kt",
            "enforcer/src/main/kotlin/Policy.kt",
            "enforcer/src/confinedIntegrationTest/kotlin/ConfinedTest.kt",
            "test-support/shared/src/main/kotlin/Helper.kt",
            "test-support/native-fixtures/src/main/kotlin/Fixture.kt",
            "test-support/enforcer-fixtures/src/main/kotlin/EnforcerFixture.kt",
            "profiler/native/include/live_stack_context_abi.h",
            "build-logic/src/main/kotlin/mazewall.jacoco-conventions.gradle.kts",
            "gradle/libs.versions.toml",
            "gradle/wrapper/gradle-wrapper.properties",
            "infra/dev/Containerfile",
            "infra/dev/Containerfile.confined",
            "infra/dev/confined-helper-seccomp.json",
            "scripts/run_confined_helper_tests.sh",
            "scripts/ci_confined_targets.py",
            ".github/workflows/ci.yml",
            "build.gradle.kts",
            "settings.gradle.kts",
            "gradle.properties",
            "gradle.lockfile",
            "settings-gradle.lockfile",
            "new-module/src/main/kotlin/Unexpected.kt",
            "unknown-root-file.txt",
            "docs/../enforcer/Foo.kt",
            "../escape",
            "/absolute/path",
            "",
        )
        for path in triggering_paths:
            with self.subTest(path=path):
                self.assertTrue(ci_confined_targets.should_run_confined([path]))

    def test_mixed_safe_and_triggering_paths_return_true(self) -> None:
        self.assertTrue(
            ci_confined_targets.should_run_confined(
                [
                    "docs/architecture/testing-strategy.md",
                    "portals/worker/build.gradle.kts",
                    "enforcer/src/main/kotlin/Policy.kt",
                ],
            ),
        )


class ResolveRunGitTest(unittest.TestCase):
    def _git(self, repo: Path, *args: str) -> str:
        res = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    def _init_repo_with_pr_merge(self, base_files: dict[str, str], setup_pr) -> tuple[Path, str]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        self._git(repo, "init", "-b", "master")
        self._git(repo, "config", "user.name", "Test")
        self._git(repo, "config", "user.email", "test@example.invalid")
        for rel, body in base_files.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "base")

        self._git(repo, "checkout", "-b", "pr-branch")
        setup_pr(repo)
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-m", "pr change")
        pr_head = self._git(repo, "rev-parse", "HEAD")

        self._git(repo, "checkout", "master")
        self._git(repo, "merge", "--no-ff", "pr-branch", "-m", "Merge pr")
        return repo, pr_head

    def test_pr_merge_safe_skip_paths(self) -> None:
        def update_docs_and_portals(repo: Path) -> None:
            (repo / "docs/a.md").write_text("updated\n", encoding="utf-8")
            (repo / "portals/runtime/Codec.kt").parent.mkdir(parents=True, exist_ok=True)
            (repo / "portals/runtime/Codec.kt").write_text("class Codec\n", encoding="utf-8")

        repo, pr_head = self._init_repo_with_pr_merge(
            {"docs/a.md": "hello\n"},
            update_docs_and_portals,
        )
        should_run, reason = ci_confined_targets.resolve_run("pull_request", pr_head, repo)
        self.assertFalse(should_run, reason)

    def test_pr_merge_enforcer_and_platform_header_run(self) -> None:
        def add_enforcer(repo: Path) -> None:
            target = repo / "enforcer/Policy.kt"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("class Policy\n", encoding="utf-8")

        repo_e, pr_head_e = self._init_repo_with_pr_merge({"docs/a.md": "hello\n"}, add_enforcer)
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", pr_head_e, repo_e)[0])

        def add_header(repo: Path) -> None:
            target = repo / "profiler/native/include/abi.h"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("#pragma once\n", encoding="utf-8")

        repo_h, pr_head_h = self._init_repo_with_pr_merge({"docs/a.md": "hello\n"}, add_header)
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", pr_head_h, repo_h)[0])

    def test_non_pr_and_invalid_repo_fail_closed(self) -> None:
        repo, pr_head = self._init_repo_with_pr_merge(
            {"docs/a.md": "hello\n"},
            lambda r: (r / "docs/a.md").write_text("updated\n", encoding="utf-8"),
        )
        self.assertTrue(ci_confined_targets.resolve_run("push", pr_head, repo)[0])
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", "deadbeef", repo)[0])
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", "", repo)[0])

        # Non-merge commit fails closed.
        self._git(repo, "checkout", pr_head)
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", pr_head, repo)[0])

        # Missing repo fails closed.
        missing = repo / "does-not-exist"
        self.assertTrue(ci_confined_targets.resolve_run("pull_request", pr_head, missing)[0])


if __name__ == "__main__":
    unittest.main()
