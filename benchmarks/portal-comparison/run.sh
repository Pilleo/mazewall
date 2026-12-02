#!/usr/bin/env bash
set -euo pipefail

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
mkdir "$output/fixture"
cp -a tests/consumers/portal-plugin/{settings.gradle,build.gradle,src} "$output/fixture/"
source_sha=$(git rev-parse HEAD)
version="0.1.0-candidate.${source_sha:0:9}.portal-comparison"
printf '%s\n' "$source_sha" > "$output/source-sha.txt"
printf '%s\n' "$java_version" > "$output/java-version.txt"

exec 9>/tmp/mazewall-precommit-test.lock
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
gradle=(timeout --kill-after=15s 5m ./gradlew --no-configuration-cache --console=plain)
if [[ ${MAZEWALL_BENCHMARK_OFFLINE:-0} == 1 ]]; then gradle+=(--offline); fi
"${gradle[@]}" -I tests/consumers/stage.init.gradle "${repository[@]}" "${stage[@]}" > "$output/stage.log" 2>&1
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/check" portalComparisonSelfCheck --write-locks > "$output/check.log" 2>&1
sha256sum "$output/fixture/"*lockfile > "$output/locks.sha256"
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/latency" portalComparison > "$output/latency.log" 2>&1
"${gradle[@]}" "${fixture[@]}" -PconsumerEvidence="$output/memory" -PportalMemoryMatrix portalDigestMemory > "$output/memory.log" 2>&1
sha256sum -c "$output/locks.sha256"
bash benchmarks/portal-comparison/check.sh "$output"
printf 'Portal comparison evidence: %s\n' "$output"
