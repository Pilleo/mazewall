#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Resolve fail-closed PR path gating for the Confined Helper Kernel CI lane."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

CONFINED_TRIGGER_OVERRIDE_PREFIX: str = "profiler/native/include/"

SAFE_SKIP_PREFIXES: tuple[str, ...] = (
    "docs/",
    ".agents/",
    "demos/",
    "integrations/",
    "detekt-rules/",
    "config/",
    "tests/",
    "portals/",
    "profiler/",
    "test-support/containers/",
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


def should_run_confined(paths: Iterable[str]) -> bool:
    """Return True if any path can affect :enforcer:confinedIntegrationTest or is unrecognized (fail-closed)."""
    for raw_path in paths:
        if not raw_path or raw_path.startswith("/") or ".." in raw_path.split("/"):
            return True

        # :platform consumes headers under profiler/native/include/. Check before SAFE_SKIP_PREFIXES.
        if raw_path.startswith(CONFINED_TRIGGER_OVERRIDE_PREFIX):
            return True

        if (
            raw_path in SAFE_SKIP_EXACT
            or raw_path.startswith(SAFE_SKIP_PREFIXES)
            or ("/" not in raw_path and raw_path.endswith(".md"))
        ):
            continue

        # Any other path (platform/, enforcer/, test-support/{shared,native-fixtures,enforcer-fixtures}/,
        # build-logic/, gradle/, infra/, scripts/, .github/workflows/, root build files, unknown paths)
        # fails closed to running the confined lane.
        return True

    return False


def resolve_run(
    event_name: str,
    pr_head_sha: str,
    repo_root: Path,
) -> tuple[bool, str]:
    """Compute whether Confined Helper Kernel should run for the current checkout (fail-closed)."""
    expected_head = pr_head_sha.strip()
    if event_name != "pull_request" or not expected_head:
        return True, f"non-PR event ({event_name or 'unknown'})"

    rev_res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-list", "--parents", "-n", "1", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if rev_res.returncode != 0:
        return True, "rev-list failed"

    parts = rev_res.stdout.strip().split()
    if len(parts) != 3 or parts[2] != expected_head:
        return True, "HEAD is not verified PR merge commit"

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
        return True, "git diff failed"

    try:
        changed_paths = [
            entry.decode("utf-8", errors="strict")
            for entry in diff_res.stdout.split(b"\0")
            if entry
        ]
    except UnicodeDecodeError:
        return True, "non-UTF-8 changed path"

    run_confined = should_run_confined(changed_paths)
    status = "triggered" if run_confined else "safe-skip"
    return run_confined, f"{status} across {len(changed_paths)} changed path(s)"


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    event_name = os.environ.get("EVENT_NAME", "")
    pr_head_sha = os.environ.get("PR_HEAD_SHA", "")
    run_confined, reason = resolve_run(event_name, pr_head_sha, repo_root)

    run_str = "true" if run_confined else "false"
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"run={run_str}\n")

    print(f"Detected confined helper target state: run={run_str} ({reason})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
