#!/usr/bin/env python3
"""Build a deterministic Sonatype Central Portal bundle ZIP and optionally upload it."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

try:
    from upload_staged_maven import ARTIFACT_COORDS, CHECKSUM_ALGORITHMS
except ImportError:  # pragma: no cover - fallback when imported as scripts.publish_central_portal
    from scripts.upload_staged_maven import ARTIFACT_COORDS, CHECKSUM_ALGORITHMS

KERNELHOUND_CHAIN_COORDS: tuple[tuple[str, str], ...] = (
    ("dev/mazewall", "platform"),
    ("dev/mazewall", "enforcer"),
    ("dev/mazewall", "kernelhound"),
)


class ReleaseProfile(str, Enum):
    """Closed set of Central Portal release profiles."""

    KERNELHOUND_CHAIN = "kernelhound-chain"
    ALL = "all"


RELEASE_PROFILE_COORDS: dict[ReleaseProfile, tuple[tuple[str, str], ...]] = {
    ReleaseProfile.KERNELHOUND_CHAIN: KERNELHOUND_CHAIN_COORDS,
    ReleaseProfile.ALL: ARTIFACT_COORDS,
}
RELEASE_PROFILE_NAMES: tuple[str, ...] = tuple(profile.value for profile in ReleaseProfile)


def resolve_artifact_coords(profile: str | ReleaseProfile) -> tuple[tuple[str, str], ...]:
    """Return the exact staged Maven coordinates for a closed release profile."""
    if isinstance(profile, ReleaseProfile):
        return RELEASE_PROFILE_COORDS[profile]
    try:
        parsed = ReleaseProfile(profile)
    except ValueError as error:
        allowed = ", ".join(RELEASE_PROFILE_NAMES)
        raise ValueError(f"Unknown release profile {profile!r}; expected one of: {allowed}") from error
    return RELEASE_PROFILE_COORDS[parsed]

DEFAULT_API_BASE_URL = "https://central.sonatype.com"
PUBLISHING_TYPES = ("USER_MANAGED", "AUTOMATIC")
MARKER_ARTIFACT = "dev.mazewall.sbob.gradle.plugin"
SIGNATURE_SUFFIX = ".asc"
PGP_SIGNATURE_HEADER = "-----BEGIN PGP SIGNATURE-----"
REQUIRED_CHECKSUMS = (".md5", ".sha1")
FIXED_ZIP_DATE = (2020, 1, 1, 0, 0, 0)
REGULAR_FILE_ATTR = 0o100644 << 16


@dataclass(frozen=True)
class BundleSummary:
    version: str
    output_zip: Path
    artifact_count: int
    file_count: int
    primary_file_count: int
    total_bytes: int


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify staged Maven artifacts, build a Central Portal bundle ZIP, and optionally upload it."
    )
    parser.add_argument("--staging-dir", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--bundle-out", type=Path)
    parser.add_argument("--dry-run-bundle", action="store_true")
    parser.add_argument("--allow-unsigned", action="store_true")
    parser.add_argument("--api-base-url", default=DEFAULT_API_BASE_URL)
    parser.add_argument("--publishing-type", default="USER_MANAGED", choices=PUBLISHING_TYPES)
    parser.add_argument(
        "--profile",
        default=ReleaseProfile.ALL.value,
        choices=RELEASE_PROFILE_NAMES,
        help="Closed release profile selecting which artifacts to validate and bundle.",
    )
    parser.add_argument("--deployment-name")
    parser.add_argument("--no-wait", action="store_true")
    parser.add_argument("--poll-interval", type=float, default=10.0)
    parser.add_argument("--poll-timeout", type=float, default=900.0)
    return parser.parse_args(argv)


def _validate_version(version: str) -> None:
    if (
        not version
        or version.strip() != version
        or "/" in version
        or "\\" in version
        or ".." in version
    ):
        raise ValueError(f"Invalid version: {version!r}")
    if "-SNAPSHOT" in version:
        raise ValueError(f"SNAPSHOT versions are not allowed for Central Portal bundles: {version!r}")


def _verify_checksum_file(payload: bytes, sidecar: Path, algorithm: str) -> None:
    parts = sidecar.read_text(encoding="utf-8").strip().split()
    if not parts:
        raise ValueError(f"Empty checksum sidecar: {sidecar}")
    expected = parts[0].lower()
    actual = hashlib.new(algorithm, payload).hexdigest().lower()
    if actual != expected:
        raise ValueError(
            f"Checksum mismatch for {sidecar}: expected {expected}, got {actual}"
        )


def _verify_javadoc_jar(path: Path) -> None:
    try:
        with zipfile.ZipFile(path, "r") as jar:
            has_html = any(
                not info.is_dir() and info.filename.lower().endswith(".html")
                for info in jar.infolist()
            )
    except zipfile.BadZipFile as error:
        raise ValueError(f"Invalid javadoc JAR {path}: {error}") from error
    if not has_html:
        raise ValueError(f"Javadoc JAR contains no .html files: {path}")


def _verify_required_files(artifact_dir: Path, artifact: str, version: str, primary_set: set[Path]) -> None:
    required = [artifact_dir / f"{artifact}-{version}.pom"]
    if artifact != MARKER_ARTIFACT:
        required.extend(
            [
                artifact_dir / f"{artifact}-{version}.jar",
                artifact_dir / f"{artifact}-{version}-sources.jar",
                artifact_dir / f"{artifact}-{version}-javadoc.jar",
            ]
        )
    if artifact == "sbob-agent":
        required.append(artifact_dir / f"{artifact}-{version}-agent.jar")

    for req in required:
        if req not in primary_set:
            raise FileNotFoundError(f"Missing required staged artifact file: {req}")

    if artifact != MARKER_ARTIFACT:
        _verify_javadoc_jar(artifact_dir / f"{artifact}-{version}-javadoc.jar")


def build_bundle_zip(
    staging_dir: Path,
    version: str,
    output_zip: Path,
    *,
    require_signatures: bool = True,
    artifact_coords: tuple[tuple[str, str], ...] = ARTIFACT_COORDS,
) -> BundleSummary:
    _validate_version(version)
    resolved_staging = staging_dir.resolve()
    resolved_output = output_zip.resolve()

    bundle_files: dict[str, Path] = {}
    primary_file_count = 0

    for group_path, artifact in artifact_coords:
        artifact_dir = resolved_staging / group_path / artifact / version
        if not artifact_dir.is_dir():
            raise FileNotFoundError(f"Missing staged artifact directory: {artifact_dir}")

        files = sorted(
            p
            for p in artifact_dir.rglob("*")
            if p.is_file() and not p.name.startswith("maven-metadata.xml")
        )
        checksum_files = [p for p in files if p.suffix in CHECKSUM_ALGORITHMS]
        asc_files = [p for p in files if p.suffix == SIGNATURE_SUFFIX]
        primary_files = [
            p
            for p in files
            if p.suffix not in CHECKSUM_ALGORITHMS and p.suffix != SIGNATURE_SUFFIX
        ]
        if not primary_files:
            raise ValueError(f"No staged artifact files found under {artifact_dir}")

        primary_set = set(primary_files)
        asc_set = set(asc_files)

        _verify_required_files(artifact_dir, artifact, version, primary_set)

        for asc_path in asc_files:
            parent_primary = asc_path.with_name(asc_path.name[: -len(SIGNATURE_SUFFIX)])
            if parent_primary not in primary_set:
                raise ValueError(f"Orphan signature file without primary file: {asc_path}")

        for checksum_path in checksum_files:
            parent_file = checksum_path.with_name(checksum_path.name[: -len(checksum_path.suffix)])
            if parent_file not in primary_set and parent_file not in asc_set:
                raise ValueError(f"Orphan checksum sidecar without primary file: {checksum_path}")

        for primary in primary_files:
            payload = primary.read_bytes()
            for req_ext in REQUIRED_CHECKSUMS:
                req_sidecar = primary.with_name(primary.name + req_ext)
                if not req_sidecar.is_file():
                    raise ValueError(f"Missing required {req_ext} checksum sidecar for {primary}")

            rel_primary = primary.relative_to(resolved_staging).as_posix()
            bundle_files[rel_primary] = primary
            primary_file_count += 1

            for ext, algorithm in CHECKSUM_ALGORITHMS.items():
                sidecar = primary.with_name(primary.name + ext)
                if not sidecar.is_file():
                    continue
                _verify_checksum_file(payload, sidecar, algorithm)
                bundle_files[sidecar.relative_to(resolved_staging).as_posix()] = sidecar

            asc_path = primary.with_name(primary.name + SIGNATURE_SUFFIX)
            if require_signatures and not asc_path.is_file():
                raise ValueError(f"Missing required PGP signature sidecar for {primary}")
            if asc_path.is_file():
                asc_text = asc_path.read_text(encoding="utf-8")
                if PGP_SIGNATURE_HEADER not in asc_text:
                    raise ValueError(f"Invalid PGP signature sidecar (missing header): {asc_path}")
                asc_bytes = asc_path.read_bytes()
                bundle_files[asc_path.relative_to(resolved_staging).as_posix()] = asc_path
                for ext, algorithm in CHECKSUM_ALGORITHMS.items():
                    asc_sidecar = asc_path.with_name(asc_path.name + ext)
                    if not asc_sidecar.is_file():
                        continue
                    _verify_checksum_file(asc_bytes, asc_sidecar, algorithm)
                    bundle_files[asc_sidecar.relative_to(resolved_staging).as_posix()] = asc_sidecar

    sorted_rel_paths = sorted(bundle_files)
    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".central-bundle-", suffix=".zip", dir=resolved_output.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    total_bytes = 0
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel_path in sorted_rel_paths:
                data = bundle_files[rel_path].read_bytes()
                info = zipfile.ZipInfo(filename=rel_path, date_time=FIXED_ZIP_DATE)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = REGULAR_FILE_ATTR
                zf.writestr(info, data)
                total_bytes += len(data)
        tmp_path.replace(resolved_output)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return BundleSummary(
        version=version,
        output_zip=resolved_output,
        artifact_count=len(artifact_coords),
        file_count=len(sorted_rel_paths),
        primary_file_count=primary_file_count,
        total_bytes=total_bytes,
    )


def _encode_multipart_bundle(field_name: str, filename: str, payload: bytes) -> tuple[bytes, str]:
    boundary = f"mazewall-{uuid.uuid4().hex}"
    safe_name = filename.replace('"', "").replace("\r", "").replace("\n", "")
    parts = [
        f"--{boundary}\r\n".encode("ascii"),
        (
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'
            "Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8"),
        payload,
        f"\r\n--{boundary}--\r\n".encode("ascii"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _sanitize_text(text: str, secrets: tuple[str, ...]) -> str:
    sanitized = text
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def _format_errors(errors: object, secrets: tuple[str, ...]) -> str:
    if errors is None:
        return "no error details provided"
    rendered = json.dumps(errors, sort_keys=True)
    return _sanitize_text(rendered, secrets)


def upload_bundle(
    api_base_url: str,
    bundle_path: Path,
    deployment_name: str,
    publishing_type: str,
    auth_header: str,
    secrets: tuple[str, ...],
) -> str:
    payload = bundle_path.read_bytes()
    body, content_type = _encode_multipart_bundle("bundle", bundle_path.name, payload)
    query = urllib.parse.urlencode(
        {"name": deployment_name, "publishingType": publishing_type}
    )
    url = f"{api_base_url}/api/v1/publisher/upload?{query}"
    request = urllib.request.Request(
        url=url,
        data=body,
        method="POST",
        headers={
            "Authorization": auth_header,
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            status = response.getcode()
            resp_body = response.read().decode("utf-8", errors="replace").strip()
            if status < 200 or status >= 300:
                raise RuntimeError(f"Central Portal upload failed: HTTP {status}")
    except urllib.error.HTTPError as error:
        resp_body = _sanitize_text(
            error.read().decode("utf-8", errors="replace").strip(),
            secrets,
        )
        raise RuntimeError(f"Central Portal upload failed: HTTP {error.code} {resp_body}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Central Portal upload failed: {_sanitize_text(str(error.reason), secrets)}"
        ) from error

    deployment_id = resp_body.strip()
    if not deployment_id:
        raise RuntimeError("Central Portal upload succeeded without returning a deploymentId")
    return deployment_id


def poll_deployment_status(
    api_base_url: str,
    deployment_id: str,
    publishing_type: str,
    auth_header: str,
    poll_interval: float,
    poll_timeout: float,
    secrets: tuple[str, ...],
) -> str:
    success_states = {"VALIDATED", "PUBLISHED"} if publishing_type == "USER_MANAGED" else {"PUBLISHED"}
    query = urllib.parse.urlencode({"id": deployment_id})
    url = f"{api_base_url}/api/v1/publisher/status?{query}"
    deadline = time.monotonic() + poll_timeout

    while True:
        request = urllib.request.Request(
            url=url,
            data=b"",
            method="POST",
            headers={
                "Authorization": auth_header,
                "Accept": "application/json",
                "Content-Length": "0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                status = response.getcode()
                raw = response.read().decode("utf-8", errors="replace")
                if status < 200 or status >= 300:
                    raise RuntimeError(f"Central Portal status check failed: HTTP {status}")
        except urllib.error.HTTPError as error:
            body = _sanitize_text(
                error.read().decode("utf-8", errors="replace").strip(),
                secrets,
            )
            raise RuntimeError(
                f"Central Portal status check failed: HTTP {error.code} {body}"
            ) from error
        except urllib.error.URLError as error:
            raise RuntimeError(
                f"Central Portal status check failed: {_sanitize_text(str(error.reason), secrets)}"
            ) from error

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as error:
            raise RuntimeError(
                f"Central Portal status response was not valid JSON: {error}"
            ) from error

        if not isinstance(parsed, dict):
            raise RuntimeError("Central Portal status response was not a JSON object")

        state = parsed.get("deploymentState")
        if not isinstance(state, str) or not state:
            raise RuntimeError("Central Portal status response missing deploymentState")

        print(f"Deployment {deployment_id} state: {state}")
        if state in success_states:
            return state
        if state == "FAILED":
            detail = _format_errors(parsed.get("errors"), secrets)
            raise RuntimeError(f"Central Portal deployment {deployment_id} FAILED: {detail}")

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"Timed out waiting for Central Portal deployment {deployment_id} (last state: {state})"
            )
        time.sleep(min(poll_interval, remaining))


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.allow_unsigned and not args.dry_run_bundle:
        print("--allow-unsigned is only permitted together with --dry-run-bundle", file=sys.stderr)
        return 1
    if args.poll_interval <= 0:
        print("--poll-interval must be positive", file=sys.stderr)
        return 1
    if args.poll_timeout < 0:
        print("--poll-timeout must be non-negative", file=sys.stderr)
        return 1

    api_base_url = args.api_base_url.rstrip("/")
    username = ""
    password = ""
    auth_header = ""
    secrets: tuple[str, ...] = ()

    if not args.dry_run_bundle:
        if not (api_base_url.startswith("https://") or api_base_url.startswith("http://")):
            print(f"Invalid API base URL: {args.api_base_url}", file=sys.stderr)
            return 1
        username = os.environ.get("CENTRAL_USERNAME", "").strip()
        password = os.environ.get("CENTRAL_PASSWORD", "").strip()
        if not username or not password:
            print("CENTRAL_USERNAME and CENTRAL_PASSWORD must be set", file=sys.stderr)
            return 1
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        auth_header = f"Bearer {token}"
        secrets = (username, password, token)

    deployment_name = args.deployment_name or f"mazewall-{args.version}"
    require_signatures = not args.allow_unsigned

    try:
        artifact_coords = resolve_artifact_coords(args.profile)
        if args.bundle_out is not None:
            summary = build_bundle_zip(
                args.staging_dir,
                args.version,
                args.bundle_out,
                require_signatures=require_signatures,
                artifact_coords=artifact_coords,
            )
            print(
                f"Built Central Portal bundle {summary.output_zip} "
                f"(profile={args.profile}, {summary.artifact_count} artifacts, {summary.primary_file_count} primary files, "
                f"{summary.file_count} total entries, {summary.total_bytes} uncompressed bytes)"
            )
            if args.dry_run_bundle:
                return 0
            deployment_id = upload_bundle(
                api_base_url,
                summary.output_zip,
                deployment_name,
                args.publishing_type,
                auth_header,
                secrets,
            )
        elif args.dry_run_bundle:
            with tempfile.TemporaryDirectory(prefix="mazewall-central-") as td:
                tmp_zip = Path(td) / f"mazewall-{args.version}-central-bundle.zip"
                summary = build_bundle_zip(
                    args.staging_dir,
                    args.version,
                    tmp_zip,
                    require_signatures=require_signatures,
                    artifact_coords=artifact_coords,
                )
                print(
                    f"Validated Central Portal bundle (dry run) "
                    f"(profile={args.profile}, {summary.artifact_count} artifacts, {summary.primary_file_count} primary files, "
                    f"{summary.file_count} total entries, {summary.total_bytes} uncompressed bytes)"
                )
            return 0
        else:
            with tempfile.TemporaryDirectory(prefix="mazewall-central-") as td:
                tmp_zip = Path(td) / f"mazewall-{args.version}-central-bundle.zip"
                summary = build_bundle_zip(
                    args.staging_dir,
                    args.version,
                    tmp_zip,
                    require_signatures=require_signatures,
                    artifact_coords=artifact_coords,
                )
                print(
                    f"Built Central Portal bundle {summary.output_zip.name} "
                    f"(profile={args.profile}, {summary.artifact_count} artifacts, {summary.primary_file_count} primary files, "
                    f"{summary.file_count} total entries, {summary.total_bytes} uncompressed bytes)"
                )
                deployment_id = upload_bundle(
                    api_base_url,
                    summary.output_zip,
                    deployment_name,
                    args.publishing_type,
                    auth_header,
                    secrets,
                )

        print(f"Uploaded Central Portal deployment: {deployment_id}")
        if args.no_wait:
            return 0
        final_state = poll_deployment_status(
            api_base_url,
            deployment_id,
            args.publishing_type,
            auth_header,
            args.poll_interval,
            args.poll_timeout,
            secrets,
        )
        print(f"Central Portal deployment {deployment_id} reached terminal state {final_state}")
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Central Portal publish failed: {_sanitize_text(str(error), secrets)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
