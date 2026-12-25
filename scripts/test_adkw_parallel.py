#!/usr/bin/env python3
"""Unit tests for parallel-agent guardrails in scripts/adkw (setup-git and pr-overlaps)."""

import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
ADKW_SRC = SCRIPT_DIR / "adkw"
ADKW_PROPS_SRC = SCRIPT_DIR / "adk-wrapper.properties"


def _git(cwd: pathlib.Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=check,
    )


def _install_adkw(repo: pathlib.Path) -> pathlib.Path:
    scripts = repo / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    dest = scripts / "adkw"
    shutil.copy2(ADKW_SRC, dest)
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    shutil.copy2(ADKW_PROPS_SRC, scripts / "adk-wrapper.properties")
    return dest


def _write_gh_stub(bin_dir: pathlib.Path, prs: list[dict], exit_code: int = 0, stderr: str = "") -> pathlib.Path:
    stub = bin_dir / "gh"
    payload = json.dumps(prs)
    stub.write_text(
        f"""#!/usr/bin/env python3
import sys
if {stderr!r}:
    sys.stderr.write({stderr!r})
if {exit_code} != 0:
    sys.exit({exit_code})
sys.stdout.write({payload!r})
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


class AdkwParallelGuardrailsTest(unittest.TestCase):
    def test_setup_git_configures_driver_and_rebases_conflicting_atlas_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            upstream = root / "upstream"
            clone = root / "clone"
            upstream.mkdir()

            _git(upstream, "init", "-b", "master")
            (upstream / ".gitattributes").write_text("docs/architecture/atlas.md merge=ours-regen\n", encoding="utf-8")
            atlas = upstream / "docs" / "architecture" / "atlas.md"
            atlas.parent.mkdir(parents=True)
            atlas.write_text("total: 100\n", encoding="utf-8")
            _git(upstream, "add", ".")
            _git(upstream, "commit", "-m", "initial")

            subprocess.run(["git", "clone", str(upstream), str(clone)], check=True, capture_output=True)
            _git(clone, "checkout", "-b", "feat/a")
            (clone / "docs" / "architecture" / "atlas.md").write_text("total: 110\n", encoding="utf-8")
            (clone / "feature.txt").write_text("feat-a\n", encoding="utf-8")
            _git(clone, "add", ".")
            _git(clone, "commit", "-m", "feat-a change")

            (upstream / "docs" / "architecture" / "atlas.md").write_text("total: 120\n", encoding="utf-8")
            (upstream / "master.txt").write_text("master\n", encoding="utf-8")
            _git(upstream, "add", ".")
            _git(upstream, "commit", "-m", "master change")

            _git(clone, "fetch", "origin", "master")
            conflict = _git(clone, "rebase", "origin/master", check=False)
            self.assertNotEqual(conflict.returncode, 0, "expected rebase conflict before setup-git")
            _git(clone, "rebase", "--abort")

            adkw = _install_adkw(clone)
            setup = subprocess.run([str(adkw), "setup-git"], cwd=clone, text=True, capture_output=True)
            self.assertEqual(setup.returncode, 0, setup.stderr)
            self.assertEqual(_git(clone, "config", "--local", "merge.ours-regen.driver").stdout.strip(), "true")
            self.assertEqual(_git(clone, "config", "--local", "rerere.enabled").stdout.strip(), "true")

            clean = _git(clone, "rebase", "origin/master", check=False)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            rebased_atlas = (clone / "docs" / "architecture" / "atlas.md").read_text(encoding="utf-8")
            self.assertEqual(rebased_atlas, "total: 120\n")
            self.assertNotIn("<<<<<<<", rebased_atlas)

    def test_pr_overlaps_detects_exact_and_directory_prefix_and_excludes_self(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / "repo"
            stub_dir = root / "bin"
            repo.mkdir()
            stub_dir.mkdir()

            _git(repo, "init", "-b", "feat/self")
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            adkw = _install_adkw(repo)

            gh_stub = _write_gh_stub(
                stub_dir,
                [
                    {
                        "number": 101,
                        "title": "Draft touching enforcer",
                        "isDraft": True,
                        "headRefName": "feat/other",
                        "url": "https://example.test/pull/101",
                        "files": [{"path": "enforcer/src/main/Foo.kt"}],
                    },
                    {
                        "number": 102,
                        "title": "Own branch PR",
                        "isDraft": True,
                        "headRefName": "feat/self",
                        "url": "https://example.test/pull/102",
                        "files": [{"path": "portals/worker/Bar.kt"}],
                    },
                ],
            )
            env = {**os.environ, "GH_BIN": str(gh_stub)}

            hit = subprocess.run([str(adkw), "pr-overlaps", "enforcer/src"], cwd=repo, env=env, text=True, capture_output=True)
            self.assertEqual(hit.returncode, 1, hit.stdout + hit.stderr)
            self.assertIn("[OVERLAP] PR #101 [DRAFT]", hit.stdout)
            self.assertIn("enforcer/src/main/Foo.kt", hit.stdout)

            self_excluded = subprocess.run(
                [str(adkw), "pr-overlaps", "portals/worker/Bar.kt"], cwd=repo, env=env, text=True, capture_output=True
            )
            self.assertEqual(self_excluded.returncode, 0, self_excluded.stdout + self_excluded.stderr)

            self_included = subprocess.run(
                [str(adkw), "pr-overlaps", "--include-self", "portals/worker/Bar.kt"],
                cwd=repo,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(self_included.returncode, 1, self_included.stdout + self_included.stderr)
            self.assertIn("PR #102", self_included.stdout)

    def test_pr_overlaps_treats_atlas_only_overlap_as_non_blocking_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / "repo"
            stub_dir = root / "bin"
            repo.mkdir()
            stub_dir.mkdir()

            _git(repo, "init", "-b", "master")
            atlas = repo / "docs" / "architecture" / "atlas.md"
            atlas.parent.mkdir(parents=True)
            atlas.write_text("v1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")

            _git(repo, "checkout", "-b", "feat/b")
            atlas.write_text("v2\n", encoding="utf-8")
            worker = repo / "portals" / "worker" / "Foo.kt"
            worker.parent.mkdir(parents=True)
            worker.write_text("class Foo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat-b")
            adkw = _install_adkw(repo)

            gh_stub = _write_gh_stub(
                stub_dir,
                [
                    {
                        "number": 202,
                        "title": "Profiler change",
                        "isDraft": False,
                        "headRefName": "feat/profiler",
                        "url": "https://example.test/pull/202",
                        "files": [
                            {"path": "docs/architecture/atlas.md"},
                            {"path": "profiler/Bar.kt"},
                        ],
                    }
                ],
            )
            env = {**os.environ, "GH_BIN": str(gh_stub)}

            proc = subprocess.run([str(adkw), "pr-overlaps"], cwd=repo, env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("[INFO]", proc.stdout)
            self.assertIn("docs/architecture/atlas.md", proc.stdout)

    def test_pr_overlaps_clean_checkout_without_args_prints_guidance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / "repo"
            stub_dir = root / "bin"
            repo.mkdir()
            stub_dir.mkdir()

            _git(repo, "init", "-b", "master")
            (repo / "README.md").write_text("clean\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            adkw = _install_adkw(repo)

            gh_stub = _write_gh_stub(stub_dir, [])
            env = {**os.environ, "GH_BIN": str(gh_stub)}

            proc = subprocess.run([str(adkw), "pr-overlaps"], cwd=repo, env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("No local diff detected; pass target paths/directories", proc.stdout)

    def test_pr_overlaps_fails_closed_when_gh_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            repo = root / "repo"
            stub_dir = root / "bin"
            repo.mkdir()
            stub_dir.mkdir()

            _git(repo, "init", "-b", "master")
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            adkw = _install_adkw(repo)

            gh_stub = _write_gh_stub(stub_dir, [], exit_code=1, stderr="simulated gh failure\n")
            env = {**os.environ, "GH_BIN": str(gh_stub)}

            proc = subprocess.run([str(adkw), "pr-overlaps", "enforcer/src"], cwd=repo, env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("simulated gh failure", proc.stderr)


if __name__ == "__main__":
    unittest.main()
