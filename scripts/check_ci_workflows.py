#!/usr/bin/env python3
"""Validate GitHub Actions workflow and composite action YAML files using PyYAML."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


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


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parent.parent
    if argv:
        files = [(Path(arg) if Path(arg).is_absolute() else (root / arg)) for arg in argv]
    else:
        files = discover_files(root)

    if not files:
        print("No workflow or action YAML found", file=sys.stderr)
        return 1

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

    print(f"Validated YAML syntax for {len(files)} workflows and actions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
