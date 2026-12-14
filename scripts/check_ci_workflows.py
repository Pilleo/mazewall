#!/usr/bin/env python3
"""Validate GitHub Actions workflow and composite action YAML files using PyYAML."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

PINNED_ACTION_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@]+)?@[0-9a-f]{40}")
PINNED_DOCKER_RE = re.compile(r"docker://[^\s@]+@sha256:[0-9a-f]{64}")


def discover_files(root: Path) -> list[Path]:
    patterns = (
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
        ".github/actions/**/action.yml",
        ".github/actions/**/action.yaml",
    )
    found: set[Path] = set()
    for pattern in patterns:
        found.update(p for p in root.glob(pattern) if p.is_file())
    return sorted(found)


def is_pinned_uses(value: object) -> bool:
    if not isinstance(value, str):
        return False
    uses = value.strip()
    if not uses:
        return False
    if uses.startswith("./"):
        return True
    if uses.startswith("docker://"):
        return bool(PINNED_DOCKER_RE.fullmatch(uses))
    return bool(PINNED_ACTION_RE.fullmatch(uses))


def collect_uses_violations(doc: dict[object, object], display: Path) -> list[str]:
    violations: list[str] = []

    jobs = doc.get("jobs")
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if "uses" in job and not is_pinned_uses(job["uses"]):
                violations.append(f"{display}: job '{job_id}' has unpinned uses: {job['uses']!r}")
            steps = job.get("steps")
            if isinstance(steps, list):
                for idx, step in enumerate(steps):
                    if isinstance(step, dict) and "uses" in step and not is_pinned_uses(step["uses"]):
                        step_name = step.get("name") or f"step[{idx}]"
                        violations.append(
                            f"{display}: job '{job_id}' ({step_name}) has unpinned uses: {step['uses']!r}",
                        )

    runs = doc.get("runs")
    if isinstance(runs, dict):
        steps = runs.get("steps")
        if isinstance(steps, list):
            for idx, step in enumerate(steps):
                if isinstance(step, dict) and "uses" in step and not is_pinned_uses(step["uses"]):
                    step_name = step.get("name") or f"runs.steps[{idx}]"
                    violations.append(
                        f"{display}: composite action ({step_name}) has unpinned uses: {step['uses']!r}",
                    )

    return violations


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parent.parent
    if argv:
        files = [(Path(arg) if Path(arg).is_absolute() else (root / arg)) for arg in argv]
    else:
        files = discover_files(root)

    if not files:
        print("No workflow or action YAML found", file=sys.stderr)
        return 1

    violations: list[str] = []
    for path in files:
        try:
            display = path.relative_to(root)
        except ValueError:
            display = path
        try:
            content = path.read_text(encoding="utf-8")
            documents = list(yaml.safe_load_all(content))
        except (OSError, yaml.YAMLError) as error:
            print(f"{display}: {error}", file=sys.stderr)
            return 1

        if len(documents) != 1 or not isinstance(documents[0], dict):
            print(f"{display}: expected one YAML mapping", file=sys.stderr)
            return 1

        violations.extend(collect_uses_violations(documents[0], display))

    if violations:
        for violation in violations:
            print(violation, file=sys.stderr)
        return 1

    print(f"Validated YAML syntax and pinned action references for {len(files)} workflows and actions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
