#!/usr/bin/env python3
"""Tests for scripts/ci_mutation_targets.py fail-closed PR target selection."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_mutation_targets  # noqa: E402


class ClassifyPathsTest(unittest.TestCase):
    def test_non_pit_paths_select_empty(self) -> None:
        self.assertEqual(
            [],
            ci_mutation_targets.classify_paths(
                [
                    "docs/architecture/testing-strategy.md",
                    "README.md",
                    ".github/dependabot.yml",
                    "demos/vulnerable-web-app/build.gradle.kts",
                    "integrations/spring/mazewall-spring-boot/build.gradle.kts",
                    "detekt-rules/src/main/kotlin/Rule.kt",
                    "portals/codegen/src/main/kotlin/Gen.kt",
                    "portals/worker/src/main/kotlin/Worker.kt",
                    "profiler/hotspot-agentless/main.go",
                    "profiler/native/src/agent.cpp",
                    "config/detekt/detekt.yml",
                    "infra/dev/Containerfile",
                    "tests/repository/src/test/kotlin/RepoTest.kt",
                    "scripts/check_ci_workflows.py",
                ],
            ),
        )

    def test_global_and_platform_paths_fail_closed_to_all(self) -> None:
        all_tasks = list(ci_mutation_targets.ALL_TASKS)
        for path in (
            "platform/src/main/kotlin/Foo.kt",
            "test-support/shared/src/main/kotlin/Helper.kt",
            "test-support/native-fixtures/src/main/kotlin/Fixture.kt",
            "profiler/native/include/live_stack_context_abi.h",
            "build-logic/src/main/kotlin/mazewall.pitest-conventions.gradle.kts",
            "gradle/libs.versions.toml",
            "build.gradle.kts",
            "settings.gradle.kts",
            "gradle.properties",
            "gradle.lockfile",
            ".github/workflows/ci.yml",
            "scripts/ci_mutation_targets.py",
            "scripts/tests/test_ci_mutation_targets.py",
            "new-module/src/main/kotlin/Unexpected.kt",
            "unknown-root-file.txt",
            "../escape",
            "/absolute/path",
            "",
        ):
            with self.subTest(path=path):
                self.assertEqual(all_tasks, ci_mutation_targets.classify_paths([path]))

    def test_enforcer_closure_triggers_downstream_dependents(self) -> None:
        expected = [":enforcer:pitest", ":profiler:pitest", ":portals:runtime:pitest"]
        self.assertEqual(expected, ci_mutation_targets.classify_paths(["enforcer/src/main/kotlin/Policy.kt"]))
        self.assertEqual(
            expected,
            ci_mutation_targets.classify_paths(["test-support/enforcer-fixtures/src/main/kotlin/F.kt"]),
        )

    def test_profiler_only_and_portals_runtime_only_closures(self) -> None:
        for path in (
            "profiler/src/main/kotlin/Daemon.kt",
            "profiler/src/main/c/btf/invocation_state.c",
            "profiler/native/tests/TierEAllTargetWorkload.java",
            "profiler/experiments/hotspot-agentless/src/ObservedWorkload.java",
            "test-support/containers/build.gradle.kts",
        ):
            with self.subTest(path=path):
                self.assertEqual([":profiler:pitest"], ci_mutation_targets.classify_paths([path]))

        for path in (
            "portals/runtime/src/main/kotlin/Codec.kt",
            "portals/build.gradle.kts",
            "portals/gradle.lockfile",
        ):
            with self.subTest(path=path):
                self.assertEqual([":portals:runtime:pitest"], ci_mutation_targets.classify_paths([path]))

        self.assertEqual(
            [":profiler:pitest", ":portals:runtime:pitest"],
            ci_mutation_targets.classify_paths(
                ["portals/runtime/Codec.kt", "profiler/src/main/kotlin/Profiler.kt"],
            ),
        )


class ResolveTargetsGitTest(unittest.TestCase):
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

    def test_non_pr_and_unverified_head_fail_closed(self) -> None:
        repo, pr_head = self._init_repo_with_pr_merge(
            {"docs/a.md": "hello\n"},
            lambda r: (r / "docs/a.md").write_text("updated\n", encoding="utf-8"),
        )
        all_tasks = list(ci_mutation_targets.ALL_TASKS)
        self.assertEqual(
            (True, all_tasks),
            ci_mutation_targets.resolve_targets("push", pr_head, repo)[:2],
        )
        self.assertEqual(
            (True, all_tasks),
            ci_mutation_targets.resolve_targets("pull_request", "deadbeef", repo)[:2],
        )
        self.assertEqual(
            (True, all_tasks),
            ci_mutation_targets.resolve_targets("pull_request", "", repo)[:2],
        )
        # Normal non-merge HEAD (only 1 parent) also fails closed.
        self._git(repo, "checkout", pr_head)
        self.assertEqual(
            (True, all_tasks),
            ci_mutation_targets.resolve_targets("pull_request", pr_head, repo)[:2],
        )

    def test_pr_merge_docs_only_skips_pit(self) -> None:
        repo, pr_head = self._init_repo_with_pr_merge(
            {"docs/a.md": "hello\n"},
            lambda r: (r / "docs/a.md").write_text("updated\n", encoding="utf-8"),
        )
        self.assertEqual(
            (False, []),
            ci_mutation_targets.resolve_targets("pull_request", pr_head, repo)[:2],
        )

    def test_pr_merge_rename_out_of_enforcer(self) -> None:
        def move_to_docs(repo: Path) -> None:
            (repo / "docs").mkdir(parents=True, exist_ok=True)
            (repo / "enforcer/Foo.kt").rename(repo / "docs/Foo.md")

        repo, pr_head = self._init_repo_with_pr_merge(
            {"enforcer/Foo.kt": "class Foo\n"},
            move_to_docs,
        )
        self.assertEqual(
            (True, [":enforcer:pitest", ":profiler:pitest", ":portals:runtime:pitest"]),
            ci_mutation_targets.resolve_targets("pull_request", pr_head, repo)[:2],
        )

    def test_pr_merge_unicode_and_space_path(self) -> None:
        def add_spaced_file(repo: Path) -> None:
            (repo / "enforcer").mkdir(parents=True, exist_ok=True)
            (repo / "enforcer/spacy café.kt").write_text("class Spacy\n", encoding="utf-8")

        repo, pr_head = self._init_repo_with_pr_merge({"docs/a.md": "hello\n"}, add_spaced_file)
        self.assertEqual(
            (True, [":enforcer:pitest", ":profiler:pitest", ":portals:runtime:pitest"]),
            ci_mutation_targets.resolve_targets("pull_request", pr_head, repo)[:2],
        )


if __name__ == "__main__":
    unittest.main()
