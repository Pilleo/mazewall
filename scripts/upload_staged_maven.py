#!/usr/bin/env python3
"""Verify checksum sidecars and upload staged Maven artifacts via HTTP PUT."""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ARTIFACT_COORDS: tuple[tuple[str, str], ...] = (
    ("dev/mazewall", "platform"),
    ("dev/mazewall", "schema"),
    ("dev/mazewall", "enforcer"),
    ("dev/mazewall", "profiler"),
    ("dev/mazewall", "kernelhound"),
    ("dev/mazewall", "kernelhound-sbob"),
    ("dev/mazewall", "kernelhound-portals"),
    ("dev/mazewall", "sbob-annotations"),
    ("dev/mazewall", "sbob-core"),
    ("dev/mazewall", "sbob-graalvm-feature"),
    ("dev/mazewall", "sbob-cli"),
    ("dev/mazewall", "sbob-gradle-plugin"),
    ("dev/mazewall/sbob", "dev.mazewall.sbob.gradle.plugin"),
    ("dev/mazewall/sbob", "sbob-maven-plugin"),
    ("dev/mazewall", "sbob-runtime"),
    ("dev/mazewall", "sbob-agent"),
    ("dev/mazewall", "sbob-spring-boot"),
    ("dev/mazewall", "sbob-adapters"),
    ("dev/mazewall", "sbob-micronaut"),
)
ARTIFACTS = tuple(artifact for _, artifact in ARTIFACT_COORDS)
CHECKSUM_ALGORITHMS = {
    ".sha256": "sha256",
    ".sha512": "sha512",
    ".md5": "md5",
    ".sha1": "sha1",
}


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify staged Maven artifacts and upload them via HTTP PUT."
    )
    parser.add_argument("--staging-dir", required=True, type=Path)
    parser.add_argument("--repository-url", required=True)
    parser.add_argument("--version", required=True)
    return parser.parse_args(argv)


def verify_and_collect(staging_dir: Path, version: str) -> list[Path]:
    if not version or "/" in version or "\\" in version or ".." in version:
        raise ValueError(f"Invalid version: {version!r}")

    to_upload: list[Path] = []
    for group_path, artifact in ARTIFACT_COORDS:
        artifact_dir = staging_dir / group_path / artifact / version
        if not artifact_dir.is_dir():
            raise FileNotFoundError(f"Missing staged artifact directory: {artifact_dir}")

        files = sorted(
            p
            for p in artifact_dir.rglob("*")
            if p.is_file() and not p.name.startswith("maven-metadata.xml")
        )
        primary_files = [
            p for p in files if p.suffix not in CHECKSUM_ALGORITHMS
        ]
        if not primary_files:
            raise ValueError(f"No staged artifact files found under {artifact_dir}")

        primary_set = set(primary_files)
        for path in files:
            if path.suffix in CHECKSUM_ALGORITHMS:
                parent_artifact = path.with_name(path.name[: -len(path.suffix)])
                if parent_artifact not in primary_set:
                    raise ValueError(f"Orphan checksum sidecar without primary file: {path}")

        for primary in primary_files:
            payload = primary.read_bytes()
            verified_sidecars: list[Path] = []
            for ext, algorithm in CHECKSUM_ALGORITHMS.items():
                sidecar = primary.with_name(primary.name + ext)
                if not sidecar.is_file():
                    continue
                expected = sidecar.read_text(encoding="utf-8").strip().split()[0].lower()
                actual = hashlib.new(algorithm, payload).hexdigest().lower()
                if actual != expected:
                    raise ValueError(
                        f"Checksum mismatch for {sidecar}: expected {expected}, got {actual}"
                    )
                verified_sidecars.append(sidecar)

            if not verified_sidecars:
                raise ValueError(f"Missing checksum sidecar(s) for {primary}")

            to_upload.append(primary)
            to_upload.extend(verified_sidecars)

    return to_upload


def upload_file(url: str, path: Path, auth_header: str) -> None:
    payload = path.read_bytes()
    request = urllib.request.Request(
        url=url,
        data=payload,
        method="PUT",
        headers={
            "Authorization": auth_header,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(payload)),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            status = response.getcode()
            if status < 200 or status >= 300:
                raise RuntimeError(f"Upload failed for {url}: HTTP {status}")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Upload failed for {url}: HTTP {error.code} {body}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Upload failed for {url}: {error.reason}") from error


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    publisher = os.environ.get("MAZEWALL_PACKAGE_PUBLISHER", "").strip()
    write_key = os.environ.get("MAZEWALL_PACKAGE_WRITE_KEY", "").strip()
    if not publisher or not write_key:
        print(
            "MAZEWALL_PACKAGE_PUBLISHER and MAZEWALL_PACKAGE_WRITE_KEY must be set",
            file=sys.stderr,
        )
        return 1

    repo_url = args.repository_url.rstrip("/")
    if not (repo_url.startswith("https://") or repo_url.startswith("http://")):
        print(f"Invalid repository URL: {args.repository_url}", file=sys.stderr)
        return 1

    staging_dir = args.staging_dir.resolve()
    try:
        files = verify_and_collect(staging_dir, args.version)
    except (OSError, ValueError) as error:
        print(f"Staging verification failed: {error}", file=sys.stderr)
        return 1

    credentials = base64.b64encode(f"{publisher}:{write_key}".encode("utf-8")).decode("ascii")
    auth_header = f"Basic {credentials}"

    for path in files:
        rel_path = path.relative_to(staging_dir).as_posix()
        target_url = f"{repo_url}/{rel_path}"
        try:
            upload_file(target_url, path, auth_header)
        except RuntimeError as error:
            print(str(error), file=sys.stderr)
            return 1
        print(f"Uploaded {rel_path}")

    print(f"Uploaded {len(files)} staged files for version {args.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
