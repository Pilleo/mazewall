#!/usr/bin/env python3
"""Unit tests for scripts/normalize_git_mtimes.py."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import normalize_git_mtimes as mod


class NormalizeGitMtimesTest(unittest.TestCase):
    def _git(self, repo: Path, *args: str, commit_date: str | None = None) -> None:
        env = {**os.environ}
        if commit_date is not None:
            env["GIT_AUTHOR_DATE"] = commit_date
            env["GIT_COMMITTER_DATE"] = commit_date
        subprocess.run(
            ["git", "-C", str(repo), *args],
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )

    def _init_repo(self, repo: Path) -> None:
        self._git(repo, "init", "-b", "main")
        self._git(repo, "config", "user.name", "Normalizer Test")
        self._git(repo, "config", "user.email", "normalizer@example.invalid")

    def test_multi_commit_nested_dir_clamping_symlinks_and_untracked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)

            pkg = repo / "sub/pkg/deep"
            pkg.mkdir(parents=True)
            a_file = repo / "sub/a.txt"
            b_file = pkg / "b.txt"
            future_file = repo / "sub/future.txt"
            external_target = repo / "outside.txt"
            external_target.write_text("outside\n", encoding="utf-8")
            os.utime(external_target, (1_500_000_000, 1_500_000_000))

            a_file.write_text("a1\n", encoding="utf-8")
            self._git(repo, "add", "sub/a.txt")
            self._git(repo, "commit", "-m", "c1", commit_date="1700000100 +0000")

            b_file.write_text("b1\n", encoding="utf-8")
            link_path = repo / "sub/link.txt"
            link_path.symlink_to(external_target)
            self._git(repo, "add", "sub/pkg/deep/b.txt", "sub/link.txt")
            self._git(repo, "commit", "-m", "c2", commit_date="1700000200 +0000")

            future_file.write_text("future\n", encoding="utf-8")
            self._git(repo, "add", "sub/future.txt")
            self._git(repo, "commit", "-m", "c3", commit_date="2000000000 +0000")

            untracked = repo / "sub/untracked.txt"
            untracked.write_text("temp\n", encoding="utf-8")
            os.utime(untracked, (1_600_000_000, 1_600_000_000))

            # Clobber tracked mtimes before normalizing.
            for target in (a_file, b_file, future_file):
                os.utime(target, (1_800_000_000, 1_800_000_000))

            now_ts = 1_750_000_005
            count = mod.normalize_git_mtimes(repo, "sub", now_ts=now_ts)
            self.assertEqual(3, count)

            self.assertEqual(1_700_000_100, int(a_file.stat().st_mtime))
            self.assertEqual(1_700_000_200, int(b_file.stat().st_mtime))
            self.assertEqual(now_ts - 5, int(future_file.stat().st_mtime))

            # Parent dirs receive max mtime of child tracked files.
            self.assertEqual(1_700_000_200, int((repo / "sub/pkg/deep").stat().st_mtime))
            self.assertEqual(1_700_000_200, int((repo / "sub/pkg").stat().st_mtime))
            self.assertEqual(now_ts - 5, int((repo / "sub").stat().st_mtime))

            # Symlink target and untracked file are untouched.
            self.assertEqual(1_500_000_000, int(external_target.stat().st_mtime))
            self.assertEqual(1_600_000_000, int(untracked.stat().st_mtime))

            # Rewriting/touching restores identically on rerun.
            os.utime(b_file, (1_900_000_000, 1_900_000_000))
            mod.normalize_git_mtimes(repo, "sub", now_ts=now_ts)
            self.assertEqual(1_700_000_200, int(b_file.stat().st_mtime))

    def test_cli_validation_and_missing_subdir(self) -> None:
        self.assertEqual(2, mod.main([]))
        self.assertEqual(2, mod.main(["a", "b"]))
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            self._init_repo(repo)
            with self.assertRaises(FileNotFoundError):
                mod.normalize_git_mtimes(repo, "missing")
            empty_sub = repo / "empty"
            empty_sub.mkdir()
            with self.assertRaises(ValueError):
                mod.normalize_git_mtimes(repo, "empty")


if __name__ == "__main__":
    unittest.main()
