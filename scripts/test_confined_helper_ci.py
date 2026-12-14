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


class LocalBuildTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.script = scripts / "run_local_build.sh"
        self.script.write_bytes(Path(__file__).with_name(self.script.name).read_bytes())
        verifier = "verify_confined_helper_results.py"
        (scripts / verifier).write_bytes(Path(__file__).with_name(verifier).read_bytes())
        (self.root / "baseline.xml").write_text(
            '<testsuite name="fixture" tests="1" failures="0" errors="0" skipped="0">'
            '<testcase classname="fixture" name="executed"/></testsuite>'
        )
        (scripts / "confined_build_lane.sh").write_text("""
has_cap_checkpoint_restore() { return 1; }
confined_lane_blocker() {
    echo preflight >> calls
    [[ ${DOCKER_AVAILABLE:-no} == no ]] || return 1
    echo fake-docker-unavailable
}
run_confined_build_lane() { echo confined >> calls; }
""")
        (self.root / "settings.gradle.kts").write_text('include(":enforcer")\n')
        gradlew = self.root / "gradlew"
        gradlew.write_text("""#!/usr/bin/env bash
printf '<%s>\\n' "$@" >> calls
for argument in "$@"; do
    if [[ "$argument" == -PmazewallKernelLane=BASELINE ]]; then
        mkdir -p enforcer/build/test-results/integrationTest
        cp baseline.xml enforcer/build/test-results/integrationTest/TEST-fixture.xml
    fi
done
""")
        gradlew.chmod(0o755)
        self.calls = self.root / "calls"

    def run_build(self, *args, docker_available=False):
        self.calls.write_text("")
        return subprocess.run(
            ["bash", self.script, *args],
            env={**os.environ, "DOCKER_AVAILABLE": "yes" if docker_available else "no"},
            text=True, capture_output=True, check=False,
        )

    def test_inspection_passes_through_without_docker_preflight(self):
        for args in (
            ("--help",), ("-h",), ("-?",), ("--version",), ("-v",),
            ("--dry-run", "build", "-Pfixture=a value"), ("-m",),
            ("--offline", "build", "--dry-run"), ("--offline", "-m", "build"),
            ("--help", "build"), ("build", "--help"), ("--offline", "-h", "build"),
            ("--version", "build"), ("build", "--version"), ("--offline", "-v", "build"),
            ("build", "--dry-run", "--offline"), ("build", "-m"),
        ):
            with self.subTest(args=args):
                run = self.run_build(*args)
                self.assertEqual(0, run.returncode, run.stderr)
                self.assertEqual([f"<{arg}>" for arg in args], self.calls.read_text().splitlines())

    def test_executing_build_still_requires_both_lanes(self):
        run = self.run_build("build", "-Pfixture=--dry-run")
        self.assertEqual(1, run.returncode)
        self.assertIn("fake-docker-unavailable", run.stderr)
        self.assertEqual(["preflight"], self.calls.read_text().splitlines())

        run = self.run_build(docker_available=True)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual(
            ["preflight", "<build>", "<-PmazewallKernelLane=BASELINE>", "<--no-parallel>", "<:enforcer:integrationTest>", "<--rerun>", "confined"],
            self.calls.read_text().splitlines(),
        )


    def test_invalid_baseline_results_stop_the_confined_lane(self):
        (self.root / "baseline.xml").write_text(
            '<testsuite name="fixture" tests="1" failures="0" errors="0" skipped="1">'
            '<testcase classname="fixture" name="skipped"><skipped/></testcase></testsuite>'
        )
        run = self.run_build("build", docker_available=True)
        self.assertNotEqual(0, run.returncode)
        self.assertIn("no executed baseline testcase", run.stderr)
        self.assertEqual(
            ["preflight", "<build>", "<-PmazewallKernelLane=BASELINE>", "<--no-parallel>", "<:enforcer:integrationTest>", "<--rerun>"],
            self.calls.read_text().splitlines(),
        )


    def test_old_baseline_xml_cannot_start_the_confined_lane(self):
        report = self.root / "enforcer/build/test-results/integrationTest/TEST-fixture.xml"
        report.parent.mkdir(parents=True)
        report.write_bytes((self.root / "baseline.xml").read_bytes())
        os.utime(report, ns=(1, 1))
        gradlew = self.root / "gradlew"
        gradlew.write_text("#!/usr/bin/env bash\nexit 0\n")

        run = self.run_build("build", docker_available=True)
        self.assertNotEqual(0, run.returncode)
        self.assertIn("stale test result", run.stderr)
        self.assertEqual(["preflight"], self.calls.read_text().splitlines())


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
        self.assertEqual(3, len(list(retained.glob("TEST-*.xml"))))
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
        self.assertEqual(len(original), 3)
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
                  "Tmpfs": {"/tmp": "rw,nosuid,nodev,exec,size=1g"},
                  "Ulimits": [{"Name": "core", "Hard": 0, "Soft": 0}]}
        results.check_host(config, policy)
        for bad in ({**config, "CapAdd": config["CapAdd"] + ["CAP_SYS_ADMIN"]},
                    {**config, "SecurityOpt": ["no-new-privileges", "seccomp={}"]},
                    {**config, "ReadonlyRootfs": False}, {**config, "Privileged": True},
                    {**config, "Devices": ["unexpected"]}, {**config, "DeviceRequests": ["unexpected"]},
                    {**config, "PidMode": "host"}, {**config, "IpcMode": "host"},
                    {**config, "LxcConf": ["unexpected"]}, {**config, "Init": False}):
            with self.assertRaises(ValueError):
                results.check_host(bad, policy)
        mounts = [{"Type": "bind", "Source": "/src", "Destination": "/src", "RW": True},
                  {"Type": "bind", "Source": "/cache", "Destination": "/container-gradle-home", "RW": True}]
        results.check_mounts(mounts, "/src", "/cache")
        with self.assertRaises(ValueError):
            results.check_mounts(mounts + [mounts[0]], "/src", "/cache")


if __name__ == "__main__":
    unittest.main()
