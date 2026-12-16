#!/usr/bin/env python3
"""Normalize tracked file and directory mtimes to last-modifying git commit timestamps."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path


def normalize_git_mtimes(repo_root: Path, subdir: str, now_ts: int | None = None) -> int:
    clean_subdir = subdir.strip().strip("/")
    if not clean_subdir or ".." in Path(clean_subdir).parts:
        raise ValueError(f"Invalid subdirectory: {subdir!r}")

    target_dir = repo_root / clean_subdir
    if not target_dir.is_dir():
        raise FileNotFoundError(f"Subdirectory does not exist: {target_dir}")

    tracked_raw = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "-z", "--", clean_subdir],
    )
    tracked = {p.decode("utf-8") for p in tracked_raw.split(b"\0") if p}
    if not tracked:
        raise ValueError(f"No tracked files under {clean_subdir!r}")

    effective_now = int(time.time()) if now_ts is None else now_ts
    now_floor = effective_now - 5
    log_raw = subprocess.check_output(
        [
            "git",
            "-C",
            str(repo_root),
            "log",
            "--format=%x00COMMIT:%ct",
            "--name-only",
            "-z",
            "--no-renames",
            "--",
            clean_subdir,
        ],
    )

    mtimes: dict[str, int] = {}
    cur_ts: int | None = None
    for tok in log_raw.split(b"\0"):
        if not tok:
            continue
        text = tok.lstrip(b"\n").decode("utf-8")
        if text.startswith("COMMIT:"):
            cur_ts = min(int(text[7:].split("\n", 1)[0]), now_floor)
        elif text in tracked and text not in mtimes and cur_ts is not None:
            mtimes[text] = cur_ts
        if len(mtimes) == len(tracked):
            break

    missing_history = tracked - mtimes.keys()
    if missing_history:
        raise ValueError(f"Missing commit timestamps for tracked file(s): {sorted(missing_history)}")

    dir_mtimes: dict[str, int] = {}
    updated_count = 0
    for rel_path, ts in mtimes.items():
        abs_path = repo_root / rel_path
        if abs_path.exists() and not abs_path.is_symlink():
            os.utime(abs_path, (ts, ts))
            updated_count += 1
        parent = os.path.dirname(rel_path)
        while parent and (parent == clean_subdir or parent.startswith(clean_subdir + "/")):
            if ts > dir_mtimes.get(parent, 0):
                dir_mtimes[parent] = ts
            if parent == clean_subdir:
                break
            parent = os.path.dirname(parent)

    for rel_dir in sorted(dir_mtimes, key=len, reverse=True):
        abs_dir = repo_root / rel_dir
        if abs_dir.is_dir() and not abs_dir.is_symlink():
            ts = dir_mtimes[rel_dir]
            os.utime(abs_dir, (ts, ts))

    return updated_count


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: normalize_git_mtimes.py <subdir>", file=sys.stderr)
        return 2
    try:
        normalize_git_mtimes(Path.cwd(), argv[0])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Failed to normalize git mtimes: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
