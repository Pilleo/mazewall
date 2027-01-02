#!/usr/bin/env python3
"""Unit tests for scripts/publish_central_portal.py using an in-process HTTP stub."""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import os
import socketserver
import tempfile
import threading
import unittest
import urllib.parse
import zipfile
from pathlib import Path
from unittest.mock import patch

import publish_central_portal as mod


class _CentralPortalStubHandler(http.server.BaseHTTPRequestHandler):
    upload_requests: list[tuple[str, str | None, str | None, bytes]] = []
    status_requests: list[tuple[str, str | None]] = []
    upload_status_code: int = 201
    upload_response_body: bytes = b"dep-12345"
    status_sequence: list[tuple[int, dict[str, object]]] = []
    status_index: int = 0

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if parsed.path == "/api/v1/publisher/upload":
            self.upload_requests.append(
                (
                    self.path,
                    self.headers.get("Authorization"),
                    self.headers.get("Content-Type"),
                    body,
                )
            )
            self.send_response(self.upload_status_code)
            self.end_headers()
            self.wfile.write(self.upload_response_body)
            return
        if parsed.path == "/api/v1/publisher/status":
            self.status_requests.append((self.path, self.headers.get("Authorization")))
            idx = min(self.status_index, len(self.status_sequence) - 1)
            self.__class__.status_index += 1
            code, payload = self.status_sequence[idx]
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


class _ThreadingHttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def _make_jar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(entries.items()):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            zf.writestr(info, data)
    return buf.getvalue()


def _extract_multipart_zip(content_type: str, body: bytes) -> bytes:
    marker = "boundary="
    self_boundary = content_type.split(marker, 1)[1].strip()
    sep = f"--{self_boundary}".encode("ascii")
    for part in body.split(sep):
        if b'name="bundle"' in part:
            return part.split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
    raise AssertionError("Multipart payload missing 'bundle' field")


def _write_staged_tree(
    root: Path,
    version: str = "0.1.0-alpha.1",
    *,
    signed: bool = True,
    include_html: bool = True,
    artifact_coords: tuple[tuple[str, str], ...] = mod.ARTIFACT_COORDS,
) -> set[str]:
    expected_entries: set[str] = set()
    for group_path, artifact in artifact_coords:
        ver_dir = root / group_path / artifact / version
        ver_dir.mkdir(parents=True)
        (ver_dir / "maven-metadata.xml").write_text("<metadata/>", encoding="utf-8")
        (ver_dir / "maven-metadata.xml.sha1").write_text("0" * 40 + "\n", encoding="utf-8")

        pom_path = ver_dir / f"{artifact}-{version}.pom"
        primaries: list[tuple[Path, bytes]] = [
            (pom_path, f"<project><artifactId>{artifact}</artifactId></project>".encode("utf-8"))
        ]

        if artifact != mod.MARKER_ARTIFACT:
            primaries.append(
                (
                    ver_dir / f"{artifact}-{version}.jar",
                    _make_jar_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n"}),
                )
            )
            primaries.append(
                (
                    ver_dir / f"{artifact}-{version}-sources.jar",
                    _make_jar_bytes({"README.txt": b"source"}),
                )
            )
            javadoc_entries = {"index.html": b"<html></html>"} if include_html else {"README.txt": b"empty"}
            primaries.append(
                (
                    ver_dir / f"{artifact}-{version}-javadoc.jar",
                    _make_jar_bytes(javadoc_entries),
                )
            )

        if artifact == "sbob-agent":
            primaries.append(
                (
                    ver_dir / f"{artifact}-{version}-agent.jar",
                    _make_jar_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n"}),
                )
            )

        for primary, payload in primaries:
            primary.write_bytes(payload)
            expected_entries.add(primary.relative_to(root).as_posix())
            for ext, algo in ((".md5", "md5"), (".sha1", "sha1"), (".sha256", "sha256")):
                sidecar = primary.with_name(primary.name + ext)
                sidecar.write_text(hashlib.new(algo, payload).hexdigest() + "\n", encoding="utf-8")
                expected_entries.add(sidecar.relative_to(root).as_posix())
            if signed:
                asc_path = primary.with_name(primary.name + ".asc")
                asc_bytes = (
                    b"-----BEGIN PGP SIGNATURE-----\n"
                    b"fake-signature\n"
                    b"-----END PGP SIGNATURE-----\n"
                )
                asc_path.write_bytes(asc_bytes)
                expected_entries.add(asc_path.relative_to(root).as_posix())
                asc_sha1 = asc_path.with_name(asc_path.name + ".sha1")
                asc_sha1.write_text(hashlib.sha1(asc_bytes).hexdigest() + "\n", encoding="utf-8")
                expected_entries.add(asc_sha1.relative_to(root).as_posix())
    return expected_entries


class PublishCentralPortalTest(unittest.TestCase):
    def _reset_handler(self) -> None:
        _CentralPortalStubHandler.upload_requests = []
        _CentralPortalStubHandler.status_requests = []
        _CentralPortalStubHandler.upload_status_code = 201
        _CentralPortalStubHandler.upload_response_body = b"dep-12345"
        _CentralPortalStubHandler.status_sequence = []
        _CentralPortalStubHandler.status_index = 0

    def test_user_managed_happy_path_builds_uploads_and_polls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "bundle.zip"
            expected_entries = _write_staged_tree(staging)
            self._reset_handler()
            _CentralPortalStubHandler.status_sequence = [
                (200, {"deploymentState": "PENDING"}),
                (200, {"deploymentState": "VALIDATING"}),
                (200, {"deploymentState": "VALIDATED"}),
            ]

            with _ThreadingHttpServer(("127.0.0.1", 0), _CentralPortalStubHandler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base_url = f"http://127.0.0.1:{server.server_address[1]}"
                    env = {
                        "CENTRAL_USERNAME": "central-user",
                        "CENTRAL_PASSWORD": "central-password",
                    }
                    with patch.dict(os.environ, env, clear=True):
                        rc = mod.main(
                            [
                                "--staging-dir",
                                str(staging),
                                "--version",
                                "0.1.0-alpha.1",
                                "--bundle-out",
                                str(bundle_out),
                                "--api-base-url",
                                base_url,
                                "--poll-interval",
                                "0.01",
                                "--poll-timeout",
                                "5",
                            ]
                        )
                    self.assertEqual(0, rc)
                finally:
                    server.shutdown()

            expected_auth = "Bearer " + base64.b64encode(b"central-user:central-password").decode("ascii")
            self.assertEqual(1, len(_CentralPortalStubHandler.upload_requests))
            upload_path, upload_auth, upload_ctype, upload_body = _CentralPortalStubHandler.upload_requests[0]
            self.assertIn("publishingType=USER_MANAGED", upload_path)
            self.assertIn("name=mazewall-0.1.0-alpha.1", upload_path)
            self.assertEqual(expected_auth, upload_auth)
            self.assertIsNotNone(upload_ctype)
            assert upload_ctype is not None
            zip_bytes = _extract_multipart_zip(upload_ctype, upload_body)
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                names = set(zf.namelist())
                self.assertEqual(expected_entries, names)
                self.assertFalse(any("maven-metadata.xml" in name for name in names))
                self.assertTrue(all(info.date_time == mod.FIXED_ZIP_DATE for info in zf.infolist()))

            self.assertEqual(3, len(_CentralPortalStubHandler.status_requests))
            for status_path, status_auth in _CentralPortalStubHandler.status_requests:
                self.assertEqual("/api/v1/publisher/status?id=dep-12345", status_path)
                self.assertEqual(expected_auth, status_auth)

    def test_automatic_mode_waits_for_published(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            _write_staged_tree(staging)
            self._reset_handler()
            _CentralPortalStubHandler.status_sequence = [
                (200, {"deploymentState": "VALIDATING"}),
                (200, {"deploymentState": "VALIDATED"}),
                (200, {"deploymentState": "PUBLISHED"}),
            ]

            with _ThreadingHttpServer(("127.0.0.1", 0), _CentralPortalStubHandler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base_url = f"http://127.0.0.1:{server.server_address[1]}"
                    env = {
                        "CENTRAL_USERNAME": "u",
                        "CENTRAL_PASSWORD": "p",
                    }
                    with patch.dict(os.environ, env, clear=True):
                        rc = mod.main(
                            [
                                "--staging-dir",
                                str(staging),
                                "--version",
                                "0.1.0-alpha.1",
                                "--api-base-url",
                                base_url,
                                "--publishing-type",
                                "AUTOMATIC",
                                "--poll-interval",
                                "0.01",
                                "--poll-timeout",
                                "5",
                            ]
                        )
                    self.assertEqual(0, rc)
                finally:
                    server.shutdown()

            self.assertIn("publishingType=AUTOMATIC", _CentralPortalStubHandler.upload_requests[0][0])
            self.assertEqual(3, len(_CentralPortalStubHandler.status_requests))

    def test_dry_run_allow_unsigned_succeeds_without_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "bundle.zip"
            expected_entries = _write_staged_tree(staging, signed=False)
            with patch.dict(os.environ, {}, clear=True):
                rc = mod.main(
                    [
                        "--staging-dir",
                        str(staging),
                        "--version",
                        "0.1.0-alpha.1",
                        "--bundle-out",
                        str(bundle_out),
                        "--dry-run-bundle",
                        "--allow-unsigned",
                    ]
                )
            self.assertEqual(0, rc)
            self.assertTrue(bundle_out.is_file())
            with zipfile.ZipFile(bundle_out, "r") as zf:
                self.assertEqual(expected_entries, set(zf.namelist()))

    def test_rejects_allow_unsigned_without_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            _write_staged_tree(staging, signed=False)
            with patch.dict(
                os.environ,
                {"CENTRAL_USERNAME": "u", "CENTRAL_PASSWORD": "p"},
                clear=True,
            ):
                rc = mod.main(
                    [
                        "--staging-dir",
                        str(staging),
                        "--version",
                        "0.1.0-alpha.1",
                        "--allow-unsigned",
                    ]
                )
            self.assertEqual(1, rc)

    def test_fail_closed_bundle_validations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "bundle.zip"
            _write_staged_tree(staging)

            with self.assertRaisesRegex(ValueError, "SNAPSHOT"):
                mod.build_bundle_zip(staging, "0.1.0-SNAPSHOT", bundle_out)

            with self.assertRaisesRegex(ValueError, "Invalid version"):
                mod.build_bundle_zip(staging, "../1.0.0", bundle_out)

            # Missing -javadoc.jar
            javadoc_jar = staging / "dev/mazewall/platform/0.1.0-alpha.1/platform-0.1.0-alpha.1-javadoc.jar"
            javadoc_bytes = javadoc_jar.read_bytes()
            javadoc_md5 = javadoc_jar.with_name(javadoc_jar.name + ".md5")
            javadoc_sha1 = javadoc_jar.with_name(javadoc_jar.name + ".sha1")
            javadoc_sha256 = javadoc_jar.with_name(javadoc_jar.name + ".sha256")
            javadoc_asc = javadoc_jar.with_name(javadoc_jar.name + ".asc")
            javadoc_asc_sha1 = javadoc_asc.with_name(javadoc_asc.name + ".sha1")
            orig_md5 = javadoc_md5.read_text(encoding="utf-8")
            orig_sha1 = javadoc_sha1.read_text(encoding="utf-8")
            orig_sha256 = javadoc_sha256.read_text(encoding="utf-8")
            orig_asc = javadoc_asc.read_bytes()
            orig_asc_sha1 = javadoc_asc_sha1.read_text(encoding="utf-8")

            javadoc_jar.unlink()
            javadoc_md5.unlink()
            javadoc_sha1.unlink()
            javadoc_sha256.unlink()
            javadoc_asc.unlink()
            javadoc_asc_sha1.unlink()
            with self.assertRaisesRegex(FileNotFoundError, "Missing required staged artifact file"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)

            # Restore and make -javadoc.jar contain no HTML
            empty_javadoc = _make_jar_bytes({"README.txt": b"no html"})
            javadoc_jar.write_bytes(empty_javadoc)
            javadoc_md5.write_text(hashlib.md5(empty_javadoc).hexdigest() + "\n", encoding="utf-8")
            javadoc_sha1.write_text(hashlib.sha1(empty_javadoc).hexdigest() + "\n", encoding="utf-8")
            javadoc_sha256.write_text(hashlib.sha256(empty_javadoc).hexdigest() + "\n", encoding="utf-8")
            javadoc_asc.write_bytes(orig_asc)
            javadoc_asc_sha1.write_text(orig_asc_sha1, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "no .html files"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)

            # Restore valid javadoc.jar
            javadoc_jar.write_bytes(javadoc_bytes)
            javadoc_md5.write_text(orig_md5, encoding="utf-8")
            javadoc_sha1.write_text(orig_sha1, encoding="utf-8")
            javadoc_sha256.write_text(orig_sha256, encoding="utf-8")

            # Missing .asc when signatures required
            javadoc_asc.unlink()
            javadoc_asc_sha1.unlink()
            with self.assertRaisesRegex(ValueError, "Missing required PGP signature"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out, require_signatures=True)
            javadoc_asc.write_bytes(orig_asc)
            javadoc_asc_sha1.write_text(orig_asc_sha1, encoding="utf-8")

            # Missing .md5
            javadoc_md5.unlink()
            with self.assertRaisesRegex(ValueError, r"Missing required \.md5"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)
            javadoc_md5.write_text(orig_md5, encoding="utf-8")

            # Missing .sha1
            javadoc_sha1.unlink()
            with self.assertRaisesRegex(ValueError, r"Missing required \.sha1"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)
            javadoc_sha1.write_text(orig_sha1, encoding="utf-8")

            # Checksum mismatch
            javadoc_sha256.write_text("0" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)
            javadoc_sha256.write_text(orig_sha256, encoding="utf-8")

            # Orphan .sha1
            orphan_sha1 = staging / "dev/mazewall/platform/0.1.0-alpha.1/ghost.jar.sha1"
            orphan_sha1.write_text("0" * 40 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Orphan checksum sidecar"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)
            orphan_sha1.unlink()

            # Orphan .asc
            orphan_asc = staging / "dev/mazewall/platform/0.1.0-alpha.1/ghost.jar.asc"
            orphan_asc.write_text("-----BEGIN PGP SIGNATURE-----\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Orphan signature file"):
                mod.build_bundle_zip(staging, "0.1.0-alpha.1", bundle_out)
            orphan_asc.unlink()

    def test_rejects_missing_credentials_bad_url_http_errors_and_failed_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            _write_staged_tree(staging)

            # Missing credentials
            with patch.dict(os.environ, {}, clear=True):
                self.assertEqual(
                    1,
                    mod.main(["--staging-dir", str(staging), "--version", "0.1.0-alpha.1"]),
                )

            # Invalid URL scheme
            with patch.dict(
                os.environ,
                {"CENTRAL_USERNAME": "fake-user", "CENTRAL_PASSWORD": "fake-password"},
                clear=True,
            ):
                self.assertEqual(
                    1,
                    mod.main(
                        [
                            "--staging-dir",
                            str(staging),
                            "--version",
                            "0.1.0-alpha.1",
                            "--api-base-url",
                            "file:///tmp/central",
                        ]
                    ),
                )

            # HTTP 401/400 upload failure
            for code in (401, 400):
                self._reset_handler()
                _CentralPortalStubHandler.upload_status_code = code
                _CentralPortalStubHandler.upload_response_body = b"rejected"
                with _ThreadingHttpServer(("127.0.0.1", 0), _CentralPortalStubHandler) as server:
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    try:
                        base_url = f"http://127.0.0.1:{server.server_address[1]}"
                        with patch.dict(
                            os.environ,
                            {"CENTRAL_USERNAME": "fake-user", "CENTRAL_PASSWORD": "fake-password"},
                            clear=True,
                        ):
                            rc = mod.main(
                                [
                                    "--staging-dir",
                                    str(staging),
                                    "--version",
                                    "0.1.0-alpha.1",
                                    "--api-base-url",
                                    base_url,
                                ]
                            )
                        self.assertEqual(1, rc)
                    finally:
                        server.shutdown()

            # FAILED deployment status
            self._reset_handler()
            _CentralPortalStubHandler.status_sequence = [
                (
                    200,
                    {
                        "deploymentState": "FAILED",
                        "errors": {"pkg": ["invalid signature secret-pass"]},
                    },
                )
            ]
            with _ThreadingHttpServer(("127.0.0.1", 0), _CentralPortalStubHandler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    base_url = f"http://127.0.0.1:{server.server_address[1]}"
                    with patch.dict(
                        os.environ,
                        {"CENTRAL_USERNAME": "fake-user", "CENTRAL_PASSWORD": "secret-pass"},
                        clear=True,
                    ):
                        rc = mod.main(
                            [
                                "--staging-dir",
                                str(staging),
                                "--version",
                                "0.1.0-alpha.1",
                                "--api-base-url",
                                base_url,
                                "--poll-interval",
                                "0.01",
                                "--poll-timeout",
                                "5",
                            ]
                        )
                    self.assertEqual(1, rc)
                finally:
                    server.shutdown()

    def test_release_profile_kernelhound_chain_bundles_only_core_three(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "kh-bundle.zip"
            expected_entries = _write_staged_tree(
                staging,
                signed=False,
                artifact_coords=mod.KERNELHOUND_CHAIN_COORDS,
            )
            self.assertEqual(
                [
                    ("dev/mazewall", "platform"),
                    ("dev/mazewall", "enforcer"),
                    ("dev/mazewall", "kernelhound"),
                ],
                list(mod.resolve_artifact_coords(mod.ReleaseProfile.KERNELHOUND_CHAIN)),
            )
            self.assertEqual(
                list(mod.ARTIFACT_COORDS),
                list(mod.resolve_artifact_coords("all")),
            )
            rc = mod.main(
                [
                    "--staging-dir",
                    str(staging),
                    "--version",
                    "0.1.0-alpha.1",
                    "--profile",
                    "kernelhound-chain",
                    "--bundle-out",
                    str(bundle_out),
                    "--dry-run-bundle",
                    "--allow-unsigned",
                ]
            )
            self.assertEqual(0, rc)
            with zipfile.ZipFile(bundle_out, "r") as zf:
                names = set(zf.namelist())
                self.assertEqual(expected_entries, names)
                self.assertFalse(any("sbob-" in name for name in names))
                self.assertFalse(any("/profiler/" in name for name in names))
                self.assertFalse(any("/schema/" in name for name in names))

    def test_release_profile_all_fails_closed_when_only_kernelhound_chain_staged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "all-bundle.zip"
            _write_staged_tree(
                staging,
                signed=False,
                artifact_coords=mod.KERNELHOUND_CHAIN_COORDS,
            )
            rc = mod.main(
                [
                    "--staging-dir",
                    str(staging),
                    "--version",
                    "0.1.0-alpha.1",
                    "--profile",
                    "all",
                    "--bundle-out",
                    str(bundle_out),
                    "--dry-run-bundle",
                    "--allow-unsigned",
                ]
            )
            self.assertEqual(1, rc)
            self.assertFalse(bundle_out.exists())

    def test_release_profile_kernelhound_chain_missing_artifact_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td) / "staging"
            bundle_out = Path(td) / "kh-bundle.zip"
            _write_staged_tree(
                staging,
                signed=False,
                artifact_coords=(("dev/mazewall", "platform"), ("dev/mazewall", "enforcer")),
            )
            with self.assertRaisesRegex(FileNotFoundError, "Missing staged artifact directory"):
                mod.build_bundle_zip(
                    staging,
                    "0.1.0-alpha.1",
                    bundle_out,
                    require_signatures=False,
                    artifact_coords=mod.resolve_artifact_coords("kernelhound-chain"),
                )

    def test_release_profile_unknown_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unknown release profile"):
            mod.resolve_artifact_coords("bogus-profile")
        with self.assertRaises(SystemExit) as ctx:
            mod.parse_args(
                [
                    "--staging-dir",
                    "/tmp/staging",
                    "--version",
                    "0.1.0-alpha.1",
                    "--profile",
                    "bogus-profile",
                ]
            )
        self.assertEqual(2, ctx.exception.code)


if __name__ == "__main__":
    unittest.main()
