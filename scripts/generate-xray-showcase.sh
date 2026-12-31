#!/usr/bin/env bash
set -euo pipefail

caller_pwd="$(pwd -P)"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
out_dir="${SHOWCASE_OUT_DIR:-$repo_root/docs/showcase}"
if [[ "$out_dir" != /* ]]; then
  out_dir="$caller_pwd/$out_dir"
fi
if [[ -L "$out_dir" ]]; then
  echo "ERROR: Refusing symlinked SHOWCASE_OUT_DIR: $out_dir" >&2
  exit 1
fi

m2_cache_dir="${M2_CACHE_DIR:-}"
if [[ -n "$m2_cache_dir" && "$m2_cache_dir" != /* ]]; then
  m2_cache_dir="$caller_pwd/$m2_cache_dir"
fi

maven_repo="${MAVEN_REPO:-}"
if [[ -n "$maven_repo" && "$maven_repo" != *"://"* && "$maven_repo" != /* ]]; then
  if [[ -d "$caller_pwd/$maven_repo" ]]; then
    maven_repo="$caller_pwd/$maven_repo"
  fi
fi

java_bin=""
if [[ -n "${JAVA_HOME:-}" ]]; then
  java_bin="$JAVA_HOME/bin/java"
else
  if command -v java >/dev/null 2>&1; then
    java_candidate="$(command -v java)"
    java_ver_out="$("$java_candidate" -version 2>&1 || true)"
    if [[ "$java_ver_out" =~ version[[:space:]]+\"([0-9]+) ]] && (( BASH_REMATCH[1] >= 25 )); then
      java_bin="$java_candidate"
    fi
  fi
  if [[ -z "$java_bin" ]]; then
    java_bin="/usr/lib/jvm/java-25-openjdk-amd64/bin/java"
  fi
fi

if [[ ! -x "$java_bin" ]]; then
  echo "ERROR: Expected JDK 25+ java binary (found '$java_bin'; set JAVA_HOME)." >&2
  exit 1
fi

cd "$repo_root"

shopt -s nullglob
jars=(sbob/cli/build/libs/sbob-cli-*-all.jar)
if [[ "${SKIP_BUILD:-false}" == "true" ]]; then
  if [[ ${#jars[@]} -eq 0 ]]; then
    echo "ERROR: SKIP_BUILD=true but no sbob-cli-*-all.jar found under sbob/cli/build/libs/" >&2
    exit 1
  fi
else
  CI="${CI:-true}" JAVA_HOME="$(cd "$(dirname "$java_bin")/.." && pwd -P)" ./gradlew :sbob:cli:cliBundleJar --console=plain
  jars=(sbob/cli/build/libs/sbob-cli-*-all.jar)
fi
if [[ ${#jars[@]} -ne 1 ]]; then
  echo "ERROR: Expected exactly 1 sbob-cli-*-all.jar under sbob/cli/build/libs/, found ${#jars[@]}" >&2
  exit 1
fi
cli_jar="${jars[0]}"

mkdir -p -- "$out_dir"

common_repo_args=()
if [[ -n "$maven_repo" ]]; then
  common_repo_args+=(--maven-repo "$maven_repo")
fi
if [[ -n "$m2_cache_dir" ]]; then
  common_repo_args+=(--m2-cache "$m2_cache_dir")
fi

java_flags=(
  --enable-native-access=ALL-UNNAMED
  -Dfile.encoding=UTF-8
  -Dsun.jnu.encoding=UTF-8
)

echo "Generating SBoB X-Ray showcase artifacts in $out_dir using $cli_jar ..."

"$java_bin" "${java_flags[@]}" -jar "$cli_jar" xray-compare \
  --gav com.fasterxml.jackson.core:jackson-databind:2.18.2 \
  --gav com.google.code.gson:gson:2.11.0 \
  ${common_repo_args[@]+"${common_repo_args[@]}"} \
  --html-out "$out_dir/json-parsers-compare.html" \
  --markdown-out "$out_dir/json-parsers-compare.md" \
  --format text >/dev/null

"$java_bin" "${java_flags[@]}" -jar "$cli_jar" xray-compare \
  --gav com.squareup.okhttp3:okhttp:4.12.0 \
  --gav org.apache.httpcomponents.client5:httpclient5:5.4.1 \
  ${common_repo_args[@]+"${common_repo_args[@]}"} \
  --html-out "$out_dir/http-clients-compare.html" \
  --markdown-out "$out_dir/http-clients-compare.md" \
  --format text >/dev/null

"$java_bin" "${java_flags[@]}" -jar "$cli_jar" xray-compare \
  --gav ch.qos.logback:logback-classic:1.5.12 \
  --gav org.apache.logging.log4j:log4j-core:2.24.3 \
  ${common_repo_args[@]+"${common_repo_args[@]}"} \
  --html-out "$out_dir/logging-compare.html" \
  --markdown-out "$out_dir/logging-compare.md" \
  --format text >/dev/null

"$java_bin" "${java_flags[@]}" -jar "$cli_jar" xray \
  --jar "$cli_jar" \
  --entry-class dev.mazewall.sbob.cli.SbobCli \
  --app-package dev.mazewall.sbob \
  --html-out "$out_dir/sbob-cli-self-xray.html" \
  --markdown-out "$out_dir/sbob-cli-self-xray.md" \
  --format text >/dev/null

echo "Generated showcase artifacts:"
ls -lh -- "$out_dir"/*.html "$out_dir"/*.md
