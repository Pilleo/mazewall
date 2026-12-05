#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
source "$root/scripts/confined_build_lane.sh"

if [[ $# == 0 ]]; then
  set -- build
fi

# Nested Gradle fixtures may use Git in repositories other than this checkout.
local_git_names=$(git rev-parse --local-env-vars)
while IFS= read -r name; do
  unset "$name"
done <<< "$local_git_names"

if [[ $# == 1 ]]; then
  case "$1" in
    --help|-h|-\?|--version|-v) exec ./gradlew "$@" ;;
  esac
fi
case "$1" in
  --dry-run|-m) exec ./gradlew "$@" ;;
  build)
    case "${2-}" in
      --dry-run|-m) exec ./gradlew "$@" ;;
    esac
    ;;
esac

if has_cap_checkpoint_restore || ! grep -Eq '^[[:space:]]*include\(":enforcer"\)' settings.gradle.kts; then
  exec ./gradlew "$@" -PmazewallKernelLane=ALL
fi

if blocker=$(confined_lane_blocker "$root"); then
  printf 'Full build requires the CONFINED kernel lane, but it is unavailable: %s\n' "$blocker" >&2
  printf 'To run only the host portion explicitly: ./gradlew build -PmazewallKernelLane=BASELINE\n' >&2
  exit 1
fi

# Keep both phases together while they share the checkout's build outputs.
exec 9>/tmp/mazewall-precommit-test.lock
flock -w 900 9
baseline_started=$(date +%s%N)
echo '==> Running the BASELINE build on the host...'
./gradlew "$@" -PmazewallKernelLane=BASELINE --no-parallel
python3 scripts/verify_confined_helper_results.py baseline --results enforcer/build/test-results/integrationTest \
  --since-ns "$baseline_started"
echo '==> Running the CONFINED kernel lane in rootful Docker...'
run_confined_build_lane "$root"
