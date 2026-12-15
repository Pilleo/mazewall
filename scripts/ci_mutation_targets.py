#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Resolve fail-closed PIT mutation test targets for CI runs."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

ALL_TASKS: tuple[str, ...] = (
    ":platform:pitest",
    ":enforcer:pitest",
    ":profiler:pitest",
    ":portals:runtime:pitest",
)

ALL_PREFIXES: tuple[str, ...] = (
    "platform/",
    "test-support/shared/",
    "test-support/native-fixtures/",
    "profiler/native/include/",
    "build-logic/",
    "gradle/",
)

ALL_EXACT: frozenset[str] = frozenset(
    {
        "build.gradle.kts",
        "settings.gradle.kts",
        "gradle.properties",
        "gradle.lockfile",
        "settings-gradle.lockfile",
        "gradlew",
        "gradlew.bat",
        ".github/workflows/ci.yml",
        "scripts/ci_mutation_targets.py",
        "scripts/tests/test_ci_mutation_targets.py",
    },
)

ENFORCER_PREFIXES: tuple[str, ...] = (
    "enforcer/",
    "test-support/enforcer-fixtures/",
)

PORTALS_RUNTIME_EXACT: frozenset[str] = frozenset(
    {
        "portals/build.gradle.kts",
        "portals/gradle.lockfile",
    },
)

SAFE_SKIP_PREFIXES: tuple[str, ...] = (
    "docs/",
    ".agents/",
    "demos/",
    "integrations/spring/",
    "detekt-rules/",
    "config/",
    "infra/",
    "tests/",
    "portals/codegen/",
    "portals/worker/",
    "profiler/hotspot-agentless/",
    "profiler/native/",
    "scripts/",
)

SAFE_SKIP_EXACT: frozenset[str] = frozenset(
    {
        ".github/dependabot.yml",
        ".gitignore",
        ".gitattributes",
        ".editorconfig",
        "LICENSE",
        "README.md",
        "GETTING_STARTED.md",
        "SECURITY.md",
        "AGENTS.md",
        "CLAUDE.md",
    },
)


def classify_paths(paths: Iterable[str]) -> list[str]:
    """Classify changed repo-relative paths into ordered PIT Gradle tasks (fail-closed)."""
    selected: set[str] = set()
    for raw_path in paths:
        if not raw_path or raw_path.startswith("/") or ".." in raw_path.split("/"):
            return list(ALL_TASKS)

        if raw_path in ALL_EXACT or raw_path.startswith(ALL_PREFIXES):
            return list(ALL_TASKS)

        if raw_path.startswith(ENFORCER_PREFIXES):
            selected.update((":enforcer:pitest", ":profiler:pitest", ":portals:runtime:pitest"))
            continue

        if (
            raw_path == "profiler/native/tests/TierEAllTargetWorkload.java"
            or raw_path.startswith("test-support/containers/")
            or (
                raw_path.startswith("profiler/")
                and not raw_path.startswith("profiler/hotspot-agentless/")
                and not raw_path.startswith("profiler/native/")
            )
        ):
            selected.add(":profiler:pitest")
            continue

        if raw_path.startswith("portals/runtime/") or raw_path in PORTALS_RUNTIME_EXACT:
            selected.add(":portals:runtime:pitest")
            continue

        if (
            raw_path in SAFE_SKIP_EXACT
            or raw_path.startswith(SAFE_SKIP_PREFIXES)
            or ("/" not in raw_path and raw_path.endswith(".md"))
        ):
            continue

        # Any unrecognized or new top-level path fails closed to all 4 suites.
        return list(ALL_TASKS)

    return [task for task in ALL_TASKS if task in selected]


def resolve_targets(
    event_name: str,
    pr_head_sha: str,
    repo_root: Path,
) -> tuple[bool, list[str], str]:
    """Compute whether PIT should run and which tasks apply for the current checkout."""
    expected_head = pr_head_sha.strip()
    if event_name != "pull_request" or not expected_head:
        return True, list(ALL_TASKS), f"non-PR event ({event_name or 'unknown'})"

    rev_res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-list", "--parents", "-n", "1", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if rev_res.returncode != 0:
        return True, list(ALL_TASKS), "rev-list failed"

    parts = rev_res.stdout.strip().split()
    if len(parts) != 3 or parts[2] != expected_head:
        return True, list(ALL_TASKS), "HEAD is not verified PR merge commit"

    head_sha, parent1 = parts[0], parts[1]
    diff_res = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            parent1,
            head_sha,
        ],
        capture_output=True,
        check=False,
    )
    if diff_res.returncode != 0:
        return True, list(ALL_TASKS), "git diff failed"

    try:
        changed_paths = [
            entry.decode("utf-8", errors="strict")
            for entry in diff_res.stdout.split(b"\0")
            if entry
        ]
    except UnicodeDecodeError:
        return True, list(ALL_TASKS), "non-UTF-8 changed path"

    tasks = classify_paths(changed_paths)
    return bool(tasks), tasks, f"matched {len(tasks)}/4 targets across {len(changed_paths)} changed path(s)"


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    event_name = os.environ.get("EVENT_NAME", "")
    pr_head_sha = os.environ.get("PR_HEAD_SHA", "")
    should_run, tasks, reason = resolve_targets(event_name, pr_head_sha, repo_root)

    run_str = "true" if should_run else "false"
    tasks_str = " ".join(tasks)
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"run={run_str}\n")
            handle.write(f"tasks={tasks_str}\n")

    print(f"Detected mutation targets: run={run_str}, tasks={tasks_str or '<none>'} ({reason})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
