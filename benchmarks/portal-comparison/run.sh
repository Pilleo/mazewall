#!/usr/bin/env bash
set -euo pipefail
umask 0022

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$root"
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s NEW_EVIDENCE_DIRECTORY\n' "$0" >&2
    exit 2
fi
: "${JAVA_HOME:?Set JAVA_HOME to JDK 25}"
java_version=$("$JAVA_HOME/bin/java" -version 2>&1)
if [[ $java_version != *'version "25.'* ]]; then
    printf 'The Portal comparison requires JDK 25.\n' >&2
    exit 2
fi
export PATH="$JAVA_HOME/bin:$PATH"

mkdir -- "$1"
output=$(realpath -- "$1")
mkdir -m 0700 "$output/fixture" "$output/check" "$output/latency" "$output/memory" "$output/wave4"
cp -a tests/consumers/portal-plugin/{settings.gradle,build.gradle,src} "$output/fixture/"
source_sha=$(git rev-parse HEAD)
version="0.1.0-candidate.${source_sha:0:9}.portal-comparison"
printf '%s\n' "$source_sha" > "$output/source-sha.txt"
printf '%s\n' "$java_version" > "$output/java-version.txt"

checkout_key=$(printf '%s' "$root" | sha256sum | cut -c1-12)
hook_state_dir="${XDG_RUNTIME_DIR:-/tmp}/mazewall-hooks-$(id -u)/${checkout_key}"
mkdir -p "$hook_state_dir"
chmod 700 "$hook_state_dir"
exec 9>"$hook_state_dir/gradle.lock"
flock -w 900 9
repository=(-PconsumerVersion="$version" -PconsumerRepository="$output/repository")
fixture=(-p "$output/fixture" "${repository[@]}")
stage=(
    :platform:publishAllPublicationsToConsumerBaselineRepository
    :enforcer:publishAllPublicationsToConsumerBaselineRepository
    :profiler:publishAllPublicationsToConsumerBaselineRepository
    :portals:runtime:publishAllPublicationsToConsumerBaselineRepository
    :portals:worker:publishAllPublicationsToConsumerBaselineRepository
    :portals:codegen:publishAllPublicationsToConsumerBaselineRepository
)
gradle=(
    timeout --kill-after=15s 10m ./gradlew
    --no-configuration-cache
    --console=plain
    -Porg.gradle.java.installations.auto-detect=false
    -Porg.gradle.java.installations.paths="$JAVA_HOME"
)
if [[ ${MAZEWALL_BENCHMARK_OFFLINE:-0} == 1 ]]; then gradle+=(--offline); fi
native_arg=()
native_bin="$root/portals/worker/build/native/portal-native-worker"
if [[ -x $native_bin ]]; then native_arg+=(-PportalNativeWorkerBinary="$native_bin"); fi
pthread_entry="$root/portals/worker/src/nativeImage/c/portal_native_pthread_entry.c"
if [[ -f $pthread_entry ]]; then native_arg+=(-PportalPthreadEntryC="$pthread_entry"); fi
"${gradle[@]}" -I tests/consumers/stage.init.gradle "${repository[@]}" "${stage[@]}" < /dev/null > "$output/stage.log" 2>&1
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/check" portalComparisonSelfCheck --write-locks < /dev/null > "$output/check.log" 2>&1
sha256sum "$output/fixture/"*lockfile > "$output/locks.sha256"
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/latency" portalComparison < /dev/null > "$output/latency.log" 2>&1
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/memory" -PportalMemoryMatrix portalDigestMemory < /dev/null > "$output/memory.log" 2>&1
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output" "${native_arg[@]}" portalWave4Comparison < /dev/null > "$output/wave4.log" 2>&1
sha256sum -c "$output/locks.sha256"
bash benchmarks/portal-comparison/check.sh "$output"
python3 benchmarks/portal-comparison/summarize.py "$output" > "$output/summary.md"
printf 'Portal comparison evidence: %s\n' "$output"
