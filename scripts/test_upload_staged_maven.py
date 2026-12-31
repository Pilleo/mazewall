#!/usr/bin/env python3
"""Unit tests for scripts/upload_staged_maven.py using an in-process HTTP stub."""

from __future__ import annotations

import base64
import hashlib
import http.server
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import upload_staged_maven as mod


class _PutRecorderHandler(http.server.BaseHTTPRequestHandler):
    requests_log: list[tuple[str, str | None, str | None, bytes]] = []
    status_code: int = 200

    def do_PUT(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.requests_log.append(
            (
                self.path,
                self.headers.get("Authorization"),
                self.headers.get("Content-Type"),
                body,
            )
        )
        self.send_response(self.status_code)
        self.end_headers()
        if self.status_code >= 400:
            self.wfile.write(b"rejected")

    def log_message(self, format: str, *args: object) -> None:
        return


class _ThreadingHttpServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class UploadStagedMavenTest(unittest.TestCase):
    def _write_staged_tree(self, root: Path, version: str = "0.1.0-alpha.1") -> dict[str, bytes]:
        expected_uploads: dict[str, bytes] = {}
        for group_path, artifact in mod.ARTIFACT_COORDS:
            ver_dir = root / group_path / artifact / version
            ver_dir.mkdir(parents=True)
            meta_path = ver_dir / "maven-metadata.xml"
            meta_path.write_text("<metadata/>", encoding="utf-8")

            pom_path = ver_dir / f"{artifact}-{version}.pom"
            pom_bytes = f"<project><artifactId>{artifact}</artifactId></project>".encode("utf-8")
            pom_path.write_bytes(pom_bytes)
            primaries = [(pom_path, pom_bytes)]

            if artifact != "dev.mazewall.sbob.gradle.plugin":
                jar_path = ver_dir / f"{artifact}-{version}.jar"
                jar_bytes = f"jar:{artifact}:{version}".encode("utf-8")
                jar_path.write_bytes(jar_bytes)
                primaries.append((jar_path, jar_bytes))
            if artifact == "sbob-agent":
                agent_jar = ver_dir / f"{artifact}-{version}-agent.jar"
                agent_bytes = f"agent:{artifact}:{version}".encode("utf-8")
                agent_jar.write_bytes(agent_bytes)
                primaries.append((agent_jar, agent_bytes))

            for primary, payload in primaries:
                expected_uploads[f"/{primary.relative_to(root).as_posix()}"] = payload
                sha256_sidecar = primary.with_name(primary.name + ".sha256")
                sha256_text = hashlib.sha256(payload).hexdigest() + "\n"
                sha256_sidecar.write_text(sha256_text, encoding="utf-8")
                expected_uploads[f"/{sha256_sidecar.relative_to(root).as_posix()}"] = sha256_text.encode("utf-8")
        return expected_uploads

    def test_uploads_verified_artifacts_and_sidecars_skipping_maven_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td)
            expected_uploads = self._write_staged_tree(staging)
            _PutRecorderHandler.requests_log = []
            _PutRecorderHandler.status_code = 201
            with _ThreadingHttpServer(("127.0.0.1", 0), _PutRecorderHandler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f"http://127.0.0.1:{server.server_address[1]}/repo"
                    env = {
                        **os.environ,
                        "MAZEWALL_PACKAGE_PUBLISHER": "octocat",
                        "MAZEWALL_PACKAGE_WRITE_KEY": "secret-token",
                    }
                    with patch.dict(os.environ, env, clear=True):
                        rc = mod.main(
                            [
                                "--staging-dir",
                                str(staging),
                                "--repository-url",
                                url,
                                "--version",
                                "0.1.0-alpha.1",
                            ]
                        )
                    self.assertEqual(0, rc)
                finally:
                    server.shutdown()

            expected_auth = "Basic " + base64.b64encode(b"octocat:secret-token").decode("ascii")
            recorded = {}
            for req_path, auth, ctype, body in _PutRecorderHandler.requests_log:
                self.assertEqual(expected_auth, auth)
                self.assertEqual("application/octet-stream", ctype)
                self.assertFalse(req_path.endswith("maven-metadata.xml"))
                rel = req_path.removeprefix("/repo")
                recorded[rel] = body
            self.assertEqual(expected_uploads, recorded)

    def test_rejects_verification_failures_and_http_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            staging = Path(td)
            self._write_staged_tree(staging)

            # Invalid version path traversal
            with self.assertRaises(ValueError):
                mod.verify_and_collect(staging, "../1.0")

            # Missing artifact directory
            missing_root = staging / "empty"
            missing_root.mkdir()
            with self.assertRaises(FileNotFoundError):
                mod.verify_and_collect(missing_root, "0.1.0-alpha.1")

            # Orphan checksum sidecar
            orphan = staging / "dev/mazewall/platform/0.1.0-alpha.1/ghost.jar.sha256"
            orphan.write_text("0" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Orphan checksum sidecar"):
                mod.verify_and_collect(staging, "0.1.0-alpha.1")
            orphan.unlink()

            # Checksum mismatch
            bad_sidecar = staging / "dev/mazewall/platform/0.1.0-alpha.1/platform-0.1.0-alpha.1.jar.sha256"
            orig_checksum = bad_sidecar.read_text(encoding="utf-8")
            bad_sidecar.write_text("f" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                mod.verify_and_collect(staging, "0.1.0-alpha.1")

            # Missing sidecar altogether
            bad_sidecar.unlink()
            with self.assertRaisesRegex(ValueError, "Missing checksum sidecar"):
                mod.verify_and_collect(staging, "0.1.0-alpha.1")
            bad_sidecar.write_text(orig_checksum, encoding="utf-8")

            # Missing credentials
            with patch.dict(os.environ, {}, clear=True):
                self.assertEqual(
                    1,
                    mod.main(
                        [
                            "--staging-dir",
                            str(staging),
                            "--repository-url",
                            "https://example.invalid/repo",
                            "--version",
                            "0.1.0-alpha.1",
                        ]
                    ),
                )

            # Invalid URL scheme
            with patch.dict(
                os.environ,
                {"MAZEWALL_PACKAGE_PUBLISHER": "a", "MAZEWALL_PACKAGE_WRITE_KEY": "b"},
                clear=True,
            ):
                self.assertEqual(
                    1,
                    mod.main(
                        [
                            "--staging-dir",
                            str(staging),
                            "--repository-url",
                            "file:///tmp/repo",
                            "--version",
                            "0.1.0-alpha.1",
                        ]
                    ),
                )

            # Non-2xx server response fails closed
            _PutRecorderHandler.requests_log = []
            _PutRecorderHandler.status_code = 409
            with _ThreadingHttpServer(("127.0.0.1", 0), _PutRecorderHandler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f"http://127.0.0.1:{server.server_address[1]}/repo"
                    with patch.dict(
                        os.environ,
                        {"MAZEWALL_PACKAGE_PUBLISHER": "a", "MAZEWALL_PACKAGE_WRITE_KEY": "b"},
                        clear=True,
                    ):
                        rc = mod.main(
                            [
                                "--staging-dir",
                                str(staging),
                                "--repository-url",
                                url,
                                "--version",
                                "0.1.0-alpha.1",
                            ]
                        )
                    self.assertEqual(1, rc)
                finally:
                    server.shutdown()


if __name__ == "__main__":
    unittest.main()
