#!/usr/bin/env python3
"""Focused controls for confined-helper CI input reuse and result validation."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path
import capture_confined_build_log as capture_log
import verify_confined_helper_results as results


class ImageCacheTest(unittest.TestCase):
    def test_prepare_uses_only_a_compatible_image_archive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            docker = work / "docker"
            docker.write_text("""#!/usr/bin/env bash
shift 2
printf '%s\n' "$*" >> "$DOCKER_CALLS"
case "$1 $2" in
    "image inspect") printf '%s\n' "$IMAGE_ID" ;;
    "image save") printf 'image archive' > "$4" ;;
esac
""")
            docker.chmod(0o755)
            calls = work / "calls"
            image = f"sha256:{'1' * 64}"
            base = f"eclipse-temurin:25-jdk@sha256:{'2' * 64}"
            env = {**os.environ, "PATH": f"{work}:{os.environ['PATH']}", "IMAGE_ID": image, "DOCKER_CALLS": str(calls)}
            script = Path(__file__).with_name("confined_ci_image.sh")
            cache = work / "archive"

            def run(operation: str, base_image: str, *args: str) -> str:
                result = subprocess.run(
                    ["bash", script, operation, base_image, cache, *args],
                    env=env, text=True, capture_output=True, check=True,
                )
                return result.stdout.strip()

            self.assertEqual(image, run("prepare", base))
            self.assertIn("build ", calls.read_text())
            run("export", base, image)
            calls.write_text("")
            self.assertEqual(image, run("prepare", base))
            self.assertIn("image load ", calls.read_text())
            self.assertNotIn("build ", calls.read_text())
            manifest = cache / "image.manifest"
            original = manifest.read_bytes()
            for malformed in (original + original, original + b"\n", original.rstrip() + b" extra\n"):
                manifest.write_bytes(malformed)
                calls.write_text("")
                self.assertEqual(image, run("prepare", base))
                self.assertIn("build ", calls.read_text())
                self.assertNotIn("image load ", calls.read_text())
            manifest.write_bytes(original)

            mismatched_id = f"sha256:{'4' * 64}"
            env["IMAGE_ID"] = mismatched_id
            calls.write_text("")
            self.assertEqual(mismatched_id, run("prepare", base))
            self.assertIn("image load ", calls.read_text())
            self.assertIn("build ", calls.read_text())
            env["IMAGE_ID"] = image
            for changed_base in (f"eclipse-temurin:25-jdk@sha256:{'3' * 64}", base):
                if changed_base == base:
                    (cache / "image.tar").write_bytes(b"corrupt archive")
                calls.write_text("")
                self.assertEqual(image, run("prepare", changed_base))
                self.assertIn("build ", calls.read_text())
                self.assertNotIn("image load ", calls.read_text())

    def test_image_key_changes_with_recipe_or_base(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "scripts/confined_ci_image.sh"
            script.parent.mkdir()
            script.write_bytes(Path(__file__).with_name(script.name).read_bytes())
            recipe = root / "infra/dev/Containerfile.confined"
            recipe.parent.mkdir(parents=True)
            recipe.write_text("first recipe\n")
            base = f"eclipse-temurin:25-jdk@sha256:{'1' * 64}"

            def key(base_image: str) -> str:
                return subprocess.check_output(["bash", script, "key", base_image], text=True).strip()

            first = key(base)
            self.assertRegex(first, r"^[a-f0-9]{64}$")
            self.assertNotEqual(first, key(f"eclipse-temurin:25-jdk@sha256:{'2' * 64}"))
            recipe.write_text("updated recipe\n")
            self.assertNotEqual(first, key(base))

    def test_base_subcommand_parses_pinned_arg_and_fails_on_unpinned(self) -> None:
        pinned = subprocess.check_output(
            ["bash", str(Path(__file__).with_name("confined_ci_image.sh")), "base"],
            text=True,
        ).strip()
        self.assertRegex(pinned, r"^eclipse-temurin:25-jdk@sha256:[0-9a-f]{64}$")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "scripts/confined_ci_image.sh"
            script.parent.mkdir()
            script.write_bytes(Path(__file__).with_name(script.name).read_bytes())
            recipe = root / "infra/dev/Containerfile.confined"
            recipe.parent.mkdir(parents=True)
            recipe.write_text("ARG MAZEWALL_BASE_IMAGE=eclipse-temurin:25-jdk\nFROM ${MAZEWALL_BASE_IMAGE}\n")
            proc = subprocess.run(["bash", str(script), "base"], text=True, capture_output=True, check=False)
            self.assertNotEqual(0, proc.returncode)


class BuildLogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.receipt = Path(temp.name)

    def test_log_is_observable_before_the_build_exits(self):
        release = self.receipt / "release"
        command = [
            sys.executable, capture_log.__file__, self.receipt, sys.executable, "-c",
            "import pathlib, sys, time; release = pathlib.Path(sys.argv[1]); "
            "print('build started', flush=True); "
            "deadline = time.monotonic() + 8\n"
            "while not release.exists() and time.monotonic() < deadline: time.sleep(0.01)",
            release,
        ]
        logfile = self.receipt / "build.log"
        with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as wrapper:
            try:
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline and (not logfile.exists() or logfile.stat().st_size == 0):
                    time.sleep(0.01)
                self.assertEqual("build started\n", logfile.read_text())
                self.assertIsNone(wrapper.poll())
            finally:
                release.touch()
            _, errors = wrapper.communicate(timeout=10)
        self.assertEqual(0, wrapper.returncode, errors)

    def test_log_open_failure_does_not_start_the_build(self):
        (self.receipt / "build.log").mkdir()
        marker = self.receipt / "child-started"
        command = [sys.executable, "-c", "from pathlib import Path; import sys; Path(sys.argv[1]).touch()", marker]
        with self.assertRaises(IsADirectoryError):
            capture_log.capture(self.receipt, command)
        self.assertFalse(marker.exists())

    def test_capture_keeps_the_exit_code_and_reports_overflow(self):
        for size in (8, 131072):
            with self.subTest(size=size):
                command = [sys.executable, "-c", f"import sys; sys.stdout.buffer.write(b'x' * {size}); sys.exit(23)"]
                overflow = size > 8
                self.assertEqual(97 if overflow else 23, capture_log.capture(self.receipt, command, limit=8))
                self.assertEqual(b"x" * 8, (self.receipt / "build.log").read_bytes())
                self.assertEqual("23\n", (self.receipt / "docker-start-exit.txt").read_text())
                self.assertEqual(f"{str(overflow).lower()}\n", (self.receipt / "log-overflow.txt").read_text())


class ResultsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)

    def suite(self, name, *, skipped=0, cases=1, filename=None):
        (self.path / (filename or f"TEST-{name}.xml")).write_text(
            f'<testsuite name="{name}" tests="{cases}" failures="0" errors="0" skipped="{skipped}">'
            + "".join(
                f'<testcase classname="{name}" name="case{i}">'
                + ("<skipped/>" if i < skipped else "")
                + "</testcase>"
                for i in range(cases)
            )
            + "</testsuite>"
        )

    def all_suites(self):
        for name in results.CLASSES:
            self.suite(name)

    def test_confined_accepts_complete_fresh_suites(self):
        self.all_suites()
        retained = self.path / "retained"
        results.verify("confined", self.path, 0, retained)
        self.assertEqual(len(results.CLASSES), len(list(retained.glob("TEST-*.xml"))))
        for copy in retained.glob("TEST-*.xml"):
            self.assertEqual((self.path / copy.name).read_bytes(), copy.read_bytes())

    def test_failed_confined_copy_cleans_only_its_created_destination(self):
        self.all_suites()
        retained = self.path / "retained"
        open_path = Path.open
        attempts = 0

        def open_report(path, mode, *args, **kwargs):
            nonlocal attempts
            if path.parent == retained and mode == "xb":
                attempts += 1
                if attempts == 2:
                    raise OSError("fixture copy failure")
            return open_path(path, mode, *args, **kwargs)

        with patch.object(Path, "open", open_report):
            with self.assertRaisesRegex(OSError, "fixture copy failure"):
                results.verify("confined", self.path, 0, retained)
        self.assertFalse(retained.exists(), "A failed XML copy kept its partial destination")
        results.verify("confined", self.path, 0, retained)
        original = {path.name: path.read_bytes() for path in retained.iterdir()}
        self.assertEqual(len(original), len(results.CLASSES))
        with self.assertRaises(FileExistsError):
            results.verify("confined", self.path, 0, retained)
        self.assertEqual({path.name: path.read_bytes() for path in retained.iterdir()}, original)

    def test_result_cli_requires_a_confined_timestamp_and_scopes_copy_to(self):
        self.suite("baseline")
        verifier = Path(results.__file__)

        def verify(*args):
            return subprocess.run(
                [sys.executable, verifier, *args, "--results", self.path],
                text=True, capture_output=True, check=False,
            )

        missing_timestamp = verify("confined")
        self.assertEqual(missing_timestamp.returncode, 2, "Missing confined timestamp lacked an argument error")
        self.assertIn("confined mode requires --since-ns", missing_timestamp.stderr)
        baseline_copy = verify("baseline", "--copy-to", self.path / "retained")
        self.assertEqual(baseline_copy.returncode, 2)
        self.assertIn("--copy-to is available only in confined mode", baseline_copy.stderr)
        self.assertEqual(verify("baseline").returncode, 0)
        self.assertEqual(verify("baseline", "--since-ns", "0").returncode, 0)

    def test_confined_requires_the_matching_suite_filename(self):
        self.all_suites()
        name = next(iter(results.CLASSES))
        (self.path / f"TEST-{name}.xml").rename(self.path / "TEST-renamed.xml")
        with self.assertRaisesRegex(ValueError, "confined suite name does not match"):
            results.verify("confined", self.path, 0)

    def test_rejects_missing_skipped_stale_foreign_and_duplicate(self):
        self.all_suites()
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 2**63 - 1)
        name = next(iter(results.CLASSES))
        self.suite(name, skipped=1)
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 0)
        self.suite(name)
        self.suite(name, filename="TEST-duplicate.xml")
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 0)
        (self.path / "TEST-duplicate.xml").unlink()
        self.suite("foreign")
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 0)
        (self.path / "TEST-foreign.xml").unlink()
        (self.path / f"TEST-{name}.xml").unlink()
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 0)

    def test_baseline_disjoint_and_missing(self):
        with self.assertRaises(ValueError):
            results.verify("baseline", self.path)
        self.suite("ordinary", skipped=1, cases=2)
        results.verify("baseline", self.path)
        target = self.path / "TEST-ordinary.xml"
        target.write_text(target.read_text().replace('failures="0"', 'failures="1"'))
        with self.assertRaises(ValueError):
            results.verify("baseline", self.path)
        self.suite("ordinary")
        self.suite(next(iter(results.CLASSES)))
        with self.assertRaises(ValueError):
            results.verify("baseline", self.path)

    def test_baseline_requires_named_suites_with_matching_filenames(self):
        self.suite("ordinary")
        results.verify("baseline", self.path)
        self.suite("ordinary", filename="TEST-copied.xml")
        with self.assertRaisesRegex(ValueError, "baseline suite name does not match"):
            results.verify("baseline", self.path)
        (self.path / "TEST-copied.xml").unlink()

        report = self.path / "TEST-ordinary.xml"
        report.write_text(report.read_text().replace(' name="ordinary"', '', 1))
        with self.assertRaisesRegex(ValueError, "baseline suite name does not match"):
            results.verify("baseline", self.path)

    def test_baseline_requires_accurate_skips_and_at_least_one_executed_case(self):
        self.suite("only-skips", skipped=1)
        with self.assertRaisesRegex(ValueError, "no executed baseline testcase"):
            results.verify("baseline", self.path)

        self.suite("ordinary", skipped=1, cases=2)
        results.verify("baseline", self.path)

        target = self.path / "TEST-ordinary.xml"
        original = target.read_text()
        for claimed in ('skipped="0"', 'skipped="2"'):
            with self.subTest(claimed=claimed):
                target.write_text(original.replace('skipped="1"', claimed))
                with self.assertRaisesRegex(ValueError, "inconsistent baseline skips"):
                    results.verify("baseline", self.path)

    def test_rejects_failure_error_empty_and_malformed(self):
        self.all_suites()
        name = next(iter(results.CLASSES))
        target = self.path / f"TEST-{name}.xml"
        original = target.read_text()
        for mutation in (
            original.replace('failures="0"', 'failures="1"'),
            original.replace('errors="0"', 'errors="1"'),
            original.replace('tests="1"', 'tests="0"'),
            original.replace('</testcase>', '<failure/></testcase>'),
            '<testsuite',
        ):
            target.write_text(mutation)
            with self.assertRaises((ValueError, results.ET.ParseError)):
                results.verify("confined", self.path, 0)

    def test_rejects_symlink_and_oversized_xml(self):
        self.all_suites()
        name = next(iter(results.CLASSES))
        target = self.path / f"TEST-{name}.xml"
        target.unlink()
        target.symlink_to("missing")
        with self.assertRaises(OSError):
            results.verify("confined", self.path, 0)
        target.unlink()
        target.write_bytes(b"x" * (results.MAX_XML + 1))
        with self.assertRaises(ValueError):
            results.verify("confined", self.path, 0)

    def test_runner_refuses_missing_or_invalid_image_before_docker(self):
        runner = Path(__file__).with_name("run_confined_helper_tests.sh")
        for args in ([], ["--image", "latest", "--gradle-home", str(self.path)]):
            process = subprocess.run(["bash", str(runner), *args], capture_output=True, check=False)
            self.assertEqual(2, process.returncode)
        process = subprocess.run(
            ["bash", runner, "--image", f"sha256:{'1' * 64}", "--gradle-home", self.path],
            env={**os.environ, "MAZEWALL_CONFINED_GRADLE_PROFILE": "invalid"},
            capture_output=True, check=False,
        )
        self.assertEqual(2, process.returncode)

    def test_runner_defaults_confined_cache_off_and_rejects_invalid_value(self) -> None:
        runner = Path(__file__).with_name("run_confined_helper_tests.sh")
        process = subprocess.run(
            ["bash", str(runner), "--image", f"sha256:{'1' * 64}", "--gradle-home", str(self.path)],
            env={**os.environ, "MAZEWALL_CONFINED_ALLOW_CACHE": "invalid"},
            capture_output=True, check=False,
        )
        self.assertEqual(2, process.returncode)

    def test_runner_behavioral_docker_cli_and_env_contract(self) -> None:
        if not Path("/var/run/docker.sock").is_socket():
            if os.environ.get("CI") == "true":
                self.fail("Expected /var/run/docker.sock to exist in CI")
            self.skipTest("Rootful /var/run/docker.sock absent on local host; full behavioral check runs in CI")

        repo_src = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            repo = work / "repo"
            gradle_home = work / "gradle-home"
            fake_bin = work / "bin"
            (repo / "scripts").mkdir(parents=True)
            (repo / "infra/dev").mkdir(parents=True)
            stale_dir = repo / "enforcer/build/test-results/confinedIntegrationTest"
            stale_dir.mkdir(parents=True)
            stale_xml = stale_dir / "TEST-stale.xml"
            stale_xml.write_text("<testsuite/>", encoding="utf-8")
            gradle_home.mkdir()
            fake_bin.mkdir()

            for script_name in (
                "run_confined_helper_tests.sh",
                "confined_build_lane.sh",
                "verify_confined_helper_results.py",
                "capture_confined_build_log.py",
            ):
                dst = repo / "scripts" / script_name
                dst.write_bytes((repo_src / "scripts" / script_name).read_bytes())
                dst.chmod(0o755)
            seccomp_src = repo_src / "infra/dev/confined-helper-seccomp.json"
            seccomp_dst = repo / "infra/dev/confined-helper-seccomp.json"
            seccomp_dst.write_bytes(seccomp_src.read_bytes())
            (repo / ".gitignore").write_text("build/\n", encoding="utf-8")

            subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Confined Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "confined@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "add", ".gitignore", "scripts", "infra/dev/confined-helper-seccomp.json"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "base"], check=True)

            create_argv_file = work / "create-argv.json"
            stale_existed_at_start = work / "stale-at-start.txt"
            container_id = "a" * 64
            image_id = f"sha256:{'1' * 64}"
            policy_json = seccomp_dst.read_text(encoding="utf-8").strip()

            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                f"""#!/usr/bin/env python3
import json, os, pathlib, sys

args = sys.argv[1:]
if args[:2] == ["--host", "unix:///var/run/docker.sock"]:
    args = args[2:]

uid = os.getuid()
gid = os.getgid()
repo = pathlib.Path({str(repo)!r})
gradle_home = pathlib.Path({str(gradle_home)!r})
cmd = args[0]

if cmd == "info":
    print(json.dumps(["name=seccomp,profile=builtin"]))
elif cmd == "image" and args[1] == "inspect":
    print({image_id!r})
elif cmd == "create":
    pathlib.Path({str(create_argv_file)!r}).write_text(json.dumps(args), encoding="utf-8")
    print({container_id!r})
elif cmd == "inspect":
    fmt = args[args.index("--format") + 1]
    if fmt == "{{{{json .Mounts}}}}":
        print(json.dumps([
            {{"Type": "bind", "Source": str(repo), "Destination": str(repo), "RW": True}},
            {{"Type": "bind", "Source": str(gradle_home), "Destination": "/container-gradle-home", "RW": True}},
        ]))
    elif fmt == "{{{{json .HostConfig}}}}":
        print(json.dumps({{
            "CapAdd": ["CAP_CHECKPOINT_RESTORE", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"],
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges", "seccomp=" + {policy_json!r}],
            "UsernsMode": "host",
            "NetworkMode": "bridge",
            "ReadonlyRootfs": True,
            "NanoCpus": 2000000000,
            "Memory": 8589934592,
            "PidsLimit": 1024,
            "Privileged": False,
            "Devices": [],
            "DeviceRequests": None,
            "PidMode": "",
            "IpcMode": "private",
            "LxcConf": None,
            "Init": True,
            "Tmpfs": {{"/tmp": "rw,nosuid,nodev,exec,size=1g", "/etc/mazewall/live": f"rw,nosuid,nodev,noexec,size=4m,mode=0755,uid={{uid}},gid={{gid}}"}},
            "Ulimits": [{{"Name": "core", "Hard": 0, "Soft": 0}}],
        }}))
    elif fmt == "{{{{json .Config.User}}}}":
        print(json.dumps("0:0"))
    elif fmt == "{{{{json .Config.WorkingDir}}}}":
        print(json.dumps(str(repo)))
    elif fmt == "{{{{json .Config.Entrypoint}}}}":
        print(json.dumps(["/usr/bin/timeout"]))
    elif fmt == "{{{{json .State}}}}":
        print(json.dumps({{
            "Status": "exited", "Running": False, "Pid": 0, "ExitCode": 0,
            "OOMKilled": False, "Dead": False, "Error": ""
        }}))
elif cmd == "start":
    pathlib.Path({str(stale_existed_at_start)!r}).write_text(str(pathlib.Path({str(stale_xml)!r}).exists()))
    argv = json.loads(pathlib.Path({str(create_argv_file)!r}).read_text(encoding="utf-8"))
    env_pairs = {{}}
    for idx, tok in enumerate(argv):
        if tok == "--env" and idx + 1 < len(argv) and "=" in argv[idx + 1]:
            k, v = argv[idx + 1].split("=", 1)
            env_pairs[k] = v
    receipt = pathlib.Path(argv[-1])
    receipt.joinpath("workload-userns.txt").write_text(os.readlink("/proc/self/ns/user") + "\\n", encoding="utf-8")
    receipt.joinpath("workload-uid-map.txt").write_text(pathlib.Path("/proc/self/uid_map").read_text(encoding="utf-8"), encoding="utf-8")
    status_lines = [
        f"Uid:\\t{{uid}}\\t{{uid}}\\t{{uid}}\\t{{uid}}",
        f"Gid:\\t{{gid}}\\t{{gid}}\\t{{gid}}\\t{{gid}}",
        "Groups:\\t",
        "NoNewPrivs:\\t1",
        "CapInh:\\t0000010000000000",
        "CapPrm:\\t0000010000000000",
        "CapEff:\\t0000010000000000",
        "CapBnd:\\t0000010000000000",
        "CapAmb:\\t0000010000000000",
    ]
    receipt.joinpath("workload-status.txt").write_text("\\n".join(status_lines) + "\\n", encoding="utf-8")
    out_dir = repo / "enforcer/build/test-results/confinedIntegrationTest"
    out_dir.mkdir(parents=True, exist_ok=True)
    for cls in {sorted(results.CLASSES)!r}:
        (out_dir / f"TEST-{{cls}}.xml").write_text(
            f'<testsuite name="{{cls}}" tests="1" failures="0" errors="0" skipped="0">'
            f'<testcase classname="{{cls}}" name="ok"/></testsuite>',
            encoding="utf-8",
        )
elif cmd == "rm":
    pass
else:
    sys.stderr.write(f"unexpected docker command: {{args}}\\n")
    sys.exit(99)
""",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)

            import json as _json
            runner_path = repo / "scripts/run_confined_helper_tests.sh"
            base_env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}

            # Case 1: default cache off + sanitized CI env
            env1 = {**base_env, "CI": "true", "GITHUB_ACTIONS": "not-true"}
            env1.pop("MAZEWALL_CONFINED_ALLOW_CACHE", None)
            proc1 = subprocess.run(
                ["bash", str(runner_path), "--image", image_id, "--gradle-home", str(gradle_home)],
                env=env1, text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, proc1.returncode, proc1.stdout + proc1.stderr)
            self.assertEqual("False", stale_existed_at_start.read_text(encoding="utf-8"))
            argv1 = _json.loads(create_argv_file.read_text(encoding="utf-8"))
            self.assertIn(f"MAZEWALL_CONTAINER_IMAGE_ID={image_id}", argv1)
            self.assertIn("MAZEWALL_CONFINED_ALLOW_CACHE=0", argv1)
            self.assertIn("CI=true", argv1)
            self.assertIn("GITHUB_ACTIONS=false", argv1)
            joined1 = " ".join(argv1)
            self.assertIn("--rerun -PmazewallKernelLane=CONFINED -Pmazewall.freshKernelEvidence=true", joined1)

            # Case 2: cache allowed in PR mode
            env2 = {**base_env, "CI": "false", "GITHUB_ACTIONS": "true", "MAZEWALL_CONFINED_ALLOW_CACHE": "1"}
            proc2 = subprocess.run(
                ["bash", str(runner_path), "--image", image_id, "--gradle-home", str(gradle_home)],
                env=env2, text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, proc2.returncode, proc2.stdout + proc2.stderr)
            argv2 = _json.loads(create_argv_file.read_text(encoding="utf-8"))
            self.assertIn("MAZEWALL_CONFINED_ALLOW_CACHE=1", argv2)
            self.assertIn("CI=false", argv2)
            self.assertIn("GITHUB_ACTIONS=true", argv2)
            self.assertIn(":enforcer:confinedIntegrationTest -PmazewallKernelLane=CONFINED", " ".join(argv2))

            # Case 3: default-branch seed mode forces fresh execution (--rerun) without doNotCacheIf
            env3 = {**base_env, "CI": "true", "GITHUB_ACTIONS": "true", "MAZEWALL_CONFINED_ALLOW_CACHE": "seed"}
            proc3 = subprocess.run(
                ["bash", str(runner_path), "--image", image_id, "--gradle-home", str(gradle_home)],
                env=env3, text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, proc3.returncode, proc3.stdout + proc3.stderr)
            argv3 = _json.loads(create_argv_file.read_text(encoding="utf-8"))
            self.assertIn("MAZEWALL_CONFINED_ALLOW_CACHE=seed", argv3)
            inner_script = argv3[argv3.index("-c") + 1]
            seed_branch = inner_script.split('elif [ "$MAZEWALL_CONFINED_ALLOW_CACHE" = seed ]; then', 1)[1].split("else", 1)[0]
            self.assertIn(":enforcer:confinedIntegrationTest --rerun -PmazewallKernelLane=CONFINED --build-cache --configuration-cache", seed_branch)
            self.assertNotIn("-Pmazewall.freshKernelEvidence=true", seed_branch)


class ContainerRetirementTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.receipt = Path(temp.name)
        self.docker = self.receipt / "docker"
        self.docker.write_text("""#!/usr/bin/env bash
if [[ ! -s "$RECEIPT/state-final.json" || ! -s "$RECEIPT/final-exit.txt" ]]; then
    exit 97
fi
printf '%s\n' "$@" > "$RECEIPT/docker-args"
if [[ $DOCKER_EXIT != 0 ]]; then
    echo fake-removal-failure >&2
fi
exit "$DOCKER_EXIT"
""")
        self.docker.chmod(0o755)
        self.state = self.receipt / "state-final.json"
        (self.receipt / "final-exit.txt").write_text("0\n")
        self.args = self.receipt / "docker-args"
        self.container_id = "1" * 64

    def retire(self, docker_exit=0):
        lane = Path(__file__).with_name("confined_build_lane.sh")
        return subprocess.run(
            ["bash", "-c", 'source "$1"; shift; retire_confined_container "$@"',
             "fixture", lane, self.receipt, self.container_id, self.docker],
            env={**os.environ, "RECEIPT": str(self.receipt), "DOCKER_EXIT": str(docker_exit)},
            text=True, capture_output=True, check=False,
        )

    def test_removal_waits_for_terminal_receipt_and_targets_owned_id(self):
        self.state.write_text('{"Running": false, "Pid": 0}')
        run = self.retire()
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual(["rm", self.container_id], self.args.read_text().splitlines())
        self.assertEqual("0\n", (self.receipt / "container-removal-exit.txt").read_text())

    def test_removal_is_skipped_when_terminal_receipt_cannot_be_verified(self):
        run = self.retire()
        self.assertIn("terminal state", run.stderr)
        self.assertFalse(self.args.exists())
        for state in ('bad json', '{}', '{"Running": true, "Pid": 0}',
                      '{"Running": false, "Pid": 123}', '{"Running": false, "Pid": false}'):
            with self.subTest(state=state):
                self.state.write_text(state)
                run = self.retire()
                self.assertNotEqual(0, run.returncode)
                self.assertFalse(self.args.exists())
                self.assertFalse((self.receipt / "container-removal-exit.txt").exists())

    def test_removal_error_is_visible_and_retained(self):
        self.state.write_text('{"Running": false, "Pid": 0}')
        run = self.retire(docker_exit=41)
        self.assertNotEqual(0, run.returncode)
        self.assertIn("fake-removal-failure", run.stderr)
        self.assertIn("fake-removal-failure", (self.receipt / "container-removal.log").read_text())
        self.assertEqual("41\n", (self.receipt / "container-removal-exit.txt").read_text())


class SecurityReceiptTest(unittest.TestCase):
    """Component tests of parsed receipts; these do not prove a real container."""

    def test_engine_and_namespace_fail_closed(self):
        results.check_engine(["name=seccomp"])
        with self.assertRaises(ValueError):
            results.check_engine(["name=rootless"])
        results.check_namespace("user:[1]", "user:[1]", "0 0 4294967295")
        for host, worker, mapping in (("user:[1]", "user:[2]", "0 0 4294967295"),
                                      ("user:[1]", "user:[1]", "0 1000 1")):
            with self.assertRaises(ValueError):
                results.check_namespace(host, worker, mapping)

    def test_identity_rejects_wrong_uid_gid_groups_caps_and_nnp(self):
        status = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\nNoNewPrivs:\t1\n"
        status += "".join(f"{field}:\t0000010000000000\n" for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
        results.check_identity(status, 1000, 1001)
        for bad in (status.replace("Uid:\t1000", "Uid:\t0"), status.replace("Gid:\t1001", "Gid:\t0"),
                    status.replace("Groups:\t\n", "Groups:\t10\n"), status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
                    status.replace("CapEff:\t0000010000000000", "CapEff:\t0000010000000001")):
            with self.assertRaises(ValueError):
                results.check_identity(bad, 1000, 1001)

    def test_identity_requires_exactly_one_of_each_required_field(self):
        fields = {"Uid": "1000 1000 1000 1000", "Gid": "1001 1001 1001 1001",
                  "Groups": "", "NoNewPrivs": "1"}
        fields.update((name, "0000010000000000") for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
        lines = [f"{name}:\t{value}\n" for name, value in fields.items()]
        results.check_identity("".join(lines), 1000, 1001)
        for index, field in enumerate(fields):
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, f"missing workload identity field: {field}"):
                    results.check_identity("".join(lines[:index] + lines[index + 1:]), 1000, 1001)
                with self.assertRaisesRegex(ValueError, f"duplicate workload identity field: {field}"):
                    results.check_identity("".join([lines[index], *lines]), 1000, 1001)

    def test_state_refuses_nonzero_and_forced_retirement(self):
        valid = {"Status": "exited", "Running": False, "Pid": 0, "ExitCode": 0,
                 "OOMKilled": False, "Dead": False, "Error": ""}
        results.check_state(valid)
        for field, value in (("ExitCode", 1), ("Running", True), ("Pid", 8),
                             ("Status", "running"), ("OOMKilled", True), ("Dead", True), ("Error", "failure")):
            with self.assertRaises(ValueError):
                results.check_state({**valid, field: value})

    def test_ownership_rejects_a_different_caller(self):
        import os
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "receipt").write_text("owned")
            results.check_ownership([path], os.getuid(), True)
            with self.assertRaises(ValueError):
                results.check_ownership([path], os.getuid() + 1, True)

    def test_policy_and_mounts_refuse_drift(self):
        import json
        policy = {"defaultAction": "SCMP_ACT_ERRNO"}
        config = {"CapAdd": ["CAP_CHECKPOINT_RESTORE", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"],
                  "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges", "seccomp=" + json.dumps(policy)],
                  "UsernsMode": "host", "NetworkMode": "bridge", "ReadonlyRootfs": True,
                  "NanoCpus": 2000000000, "Memory": 8589934592, "PidsLimit": 1024,
                  "Privileged": False, "Devices": [], "DeviceRequests": None, "PidMode": "", "IpcMode": "private", "LxcConf": None, "Init": True,
                  "Tmpfs": {"/tmp": "rw,nosuid,nodev,exec,size=1g", "/etc/mazewall/live": "rw,nosuid,nodev,noexec,size=4m,mode=0755,uid=1000,gid=1001"},
                  "Ulimits": [{"Name": "core", "Hard": 0, "Soft": 0}]}
        results.check_host(config, policy, 1000, 1001)
        results.check_host({**config, "NanoCpus": 4_000_000_000}, policy, 1000, 1001)
        for bad in ({**config, "CapAdd": config["CapAdd"] + ["CAP_SYS_ADMIN"]},
                    {**config, "SecurityOpt": ["no-new-privileges", "seccomp={}"]},
                    {**config, "ReadonlyRootfs": False}, {**config, "Privileged": True},
                    {**config, "Devices": ["unexpected"]}, {**config, "DeviceRequests": ["unexpected"]},
                    {**config, "PidMode": "host"}, {**config, "IpcMode": "host"},
                    {**config, "LxcConf": ["unexpected"]}, {**config, "Init": False},
                    {**config, "Tmpfs": {"/tmp": "rw,nosuid,nodev,exec,size=1g", "/etc/mazewall/live": "rw,nosuid,nodev,noexec,size=4m,mode=1777"}},
                    {**config, "Tmpfs": {"/tmp": "rw,nosuid,nodev,exec,size=1g", "/etc/mazewall/live": "rw,nosuid,nodev,noexec,size=4m,mode=0755,uid=0,gid=1001"}},
                    {**config, "Tmpfs": {"/tmp": "rw,nosuid,nodev,exec,size=1g", "/etc/mazewall/live": "rw,nosuid,nodev,noexec,size=4m,mode=0755,uid=1000,gid=0"}},
                    {**config, "NanoCpus": 0}, {**config, "NanoCpus": 5_000_000_000},
                    {**config, "NanoCpus": 1_500_000_000}, {**config, "NanoCpus": None},
                    {**config, "NanoCpus": True}):
            with self.assertRaises(ValueError):
                results.check_host(bad, policy, 1000, 1001)
        mounts = [{"Type": "bind", "Source": "/src", "Destination": "/src", "RW": True},
                  {"Type": "bind", "Source": "/cache", "Destination": "/container-gradle-home", "RW": True}]
        results.check_mounts(mounts, "/src", "/cache")
        with self.assertRaises(ValueError):
            results.check_mounts(mounts + [mounts[0]], "/src", "/cache")


if __name__ == "__main__":
    unittest.main()
