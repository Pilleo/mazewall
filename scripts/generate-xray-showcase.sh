#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${SHOWCASE_OUT_DIR:-$repo_root/docs/showcase}"
java_home="${JAVA_HOME:-/usr/lib/jvm/java-25-openjdk-amd64}"
java_bin="$java_home/bin/java"

if [[ ! -x "$java_bin" ]]; then
  echo "ERROR: Expected JDK 25+ java binary at $java_bin (set JAVA_HOME)." >&2
  exit 1
fi

cd "$repo_root"

shopt -s nullglob
jars=(sbob/cli/build/libs/sbob-cli-*-all.jar)
if [[ "${SKIP_BUILD:-false}" != "true" || ${#jars[@]} -eq 0 ]]; then
  CI="${CI:-true}" JAVA_HOME="$java_home" ./gradlew :sbob:cli:cliBundleJar --console=plain
  jars=(sbob/cli/build/libs/sbob-cli-*-all.jar)
fi
if [[ ${#jars[@]} -ne 1 ]]; then
  echo "ERROR: Expected exactly 1 sbob-cli-*-all.jar under sbob/cli/build/libs/, found ${#jars[@]}" >&2
  exit 1
fi
cli_jar="${jars[0]}"

mkdir -p "$out_dir"

common_repo_args=()
if [[ -n "${MAVEN_REPO:-}" ]]; then
  common_repo_args+=(--maven-repo "$MAVEN_REPO")
fi
if [[ -n "${M2_CACHE_DIR:-}" ]]; then
  common_repo_args+=(--m2-cache "$M2_CACHE_DIR")
fi

echo "Generating SBoB X-Ray showcase artifacts in $out_dir using $cli_jar ..."

"$java_bin" -jar "$cli_jar" xray-compare \
  --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 \
  --gav com.google.code.gson:gson:2.11.0 \
  "${common_repo_args[@]}" \
  --html-out "$out_dir/json-parsers-compare.html" \
  --markdown-out "$out_dir/json-parsers-compare.md" \
  --format text >/dev/null

"$java_bin" -jar "$cli_jar" xray-compare \
  --gav com.squareup.okhttp3:okhttp:4.12.0 \
  --gav org.apache.httpcomponents.client5:httpclient5:5.4.1 \
  "${common_repo_args[@]}" \
  --html-out "$out_dir/http-clients-compare.html" \
  --markdown-out "$out_dir/http-clients-compare.md" \
  --format text >/dev/null

"$java_bin" -jar "$cli_jar" xray-compare \
  --gav ch.qos.logback:logback-classic:1.5.12 \
  --gav org.apache.logging.log4j:log4j-core:2.24.3 \
  "${common_repo_args[@]}" \
  --html-out "$out_dir/logging-compare.html" \
  --markdown-out "$out_dir/logging-compare.md" \
  --format text >/dev/null

"$java_bin" -jar "$cli_jar" xray "$cli_jar" \
  --entry-class io.mazewall.sbob.cli.SbobCli \
  --app-package io.mazewall.sbob \
  --html-out "$out_dir/sbob-cli-self-xray.html" \
  --markdown-out "$out_dir/sbob-cli-self-xray.md" \
  --format text >/dev/null

echo "Generated showcase artifacts:"
ls -lh "$out_dir"/*.html "$out_dir"/*.md
