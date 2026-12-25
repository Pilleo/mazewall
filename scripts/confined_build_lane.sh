#!/usr/bin/env bash
# Shared by the local build and pre-commit gate.

has_cap_checkpoint_restore() {
  local cap_eff
  cap_eff=$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || true)
  [[ -n "$cap_eff" ]] && (( (16#$cap_eff & (1 << 40)) != 0 ))
}

confined_lane_blocker() {
  local root=$1 docker_security docker_sock="${MAZEWALL_DOCKER_SOCK:-/var/run/docker.sock}"
  if [[ ! -x "$root/scripts/run_confined_helper_tests.sh" ]]; then
    echo "scripts/run_confined_helper_tests.sh is missing or not executable"
    return 0
  fi
  if [[ ! -f "$root/infra/dev/Containerfile" ]]; then
    echo "infra/dev/Containerfile is missing"
    return 0
  fi
  if [[ ! -f "$root/.git/index" ]]; then
    echo "linked git worktree lacks .git/index required by run_confined_helper_tests.sh"
    return 0
  fi
  if [[ "$(id -u)" -eq 0 ]]; then
    echo "caller-owned non-root UID required by run_confined_helper_tests.sh"
    return 0
  fi
  if ! [[ "$(cat /proc/self/uid_map 2>/dev/null || true)" =~ ^[[:space:]]*0[[:space:]]+0[[:space:]]+4294967295[[:space:]]*$ ]]; then
    echo "initial user namespace is required"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "docker CLI not found"
    return 0
  fi
  if [[ ! -S "$docker_sock" ]]; then
    echo "rootful Docker socket $docker_sock not found"
    return 0
  fi
  if ! docker_security=$(docker --host "unix://$docker_sock" info --format '{{json .SecurityOptions}}' 2>/dev/null); then
    echo "cannot reach rootful Docker daemon at $docker_sock"
    return 0
  fi
  if printf '%s' "$docker_security" | grep -qi 'rootless'; then
    echo "Docker daemon at $docker_sock is rootless"
    return 0
  fi
  return 1
}

retire_confined_container() {
  local receipt=$1 id=$2 result=0
  shift 2
  [[ "$id" =~ ^[0-9a-f]{64}$ ]] || return 1
  if ! python3 - "$receipt/state-final.json" <<'PY'
import json
import sys

try:
    with open(sys.argv[1]) as source:
        state = json.load(source)
except (OSError, ValueError):
    sys.exit(1)
pid = state.get("Pid") if isinstance(state, dict) else None
sys.exit(0 if type(pid) is int and pid == 0 and state.get("Running") is False else 1)
PY
  then
    printf 'Cannot verify terminal state for confined container %s\n' "$id" >&2
    return 1
  fi
  timeout --kill-after=5s 15s "$@" rm "$id" > "$receipt/container-removal.log" 2>&1 || result=$?
  printf '%s\n' "$result" > "$receipt/container-removal-exit.txt" || return 1
  if (( result != 0 )); then
    printf 'Failed to remove retired confined container %s (exit %s)\n' "$id" "$result" >&2
    cat "$receipt/container-removal.log" >&2
  fi
  return "$result"
}

# The runner image has no checkout inputs.
build_runner_image() (
  local root=$1 containerfile_sha=$2 engine=$3 context
  shift 3
  local -a options=()
  if [[ "$engine" == podman ]]; then
    options+=(--pull=missing --cache-from=mazewall-test-runner)
  fi
  context=$(mktemp -d)
  trap 'rm -rf -- "$context"' EXIT
  cp -- "$root/infra/dev/Containerfile" "$context/Containerfile"
  # With Docker, an external Buildx selection can bypass the pinned daemon.
  BUILDX_BUILDER=default "$@" build "${options[@]}" \
    --label "io.mazewall.containerfile.sha256=$containerfile_sha" \
    -t mazewall-test-runner -f "$context/Containerfile" "$context"
)

# Fail-open LRU pruning for local container-Gradle caches keyed by 12-hex toolchain_key.
# Skips CI runs, symlinks, non-hex directories, and entries not owned by the caller.
prune_stale_container_gradle_caches() (
  local parent_dir=$1 active_key=$2 keep_count="${3:-${MAZEWALL_CONTAINER_CACHE_KEEP:-1}}"
  if [[ -n "${CI:-}" || -n "${GITHUB_ACTIONS:-}" ]]; then
    return 0
  fi
  if [[ ! "$keep_count" =~ ^[1-9][0-9]*$ ]]; then
    keep_count=1
  fi
  if [[ ! -d "$parent_dir" || -L "$parent_dir" || ! -O "$parent_dir" ]]; then
    return 0
  fi
  if [[ ! "$active_key" =~ ^[0-9a-f]{12}$ ]]; then
    return 0
  fi
  local max_siblings=$((keep_count - 1))
  local entry base mtime name idx=0
  local -a entries=()
  shopt -s nullglob
  for entry in "$parent_dir"/*; do
    base=${entry##*/}
    if [[ "$base" == "$active_key" || ! "$base" =~ ^[0-9a-f]{12}$ ]]; then
      continue
    fi
    if [[ ! -d "$entry" || -L "$entry" || ! -O "$entry" ]]; then
      continue
    fi
    mtime=$(stat -c '%Y' "$entry" 2>/dev/null || true)
    if [[ "$mtime" =~ ^[0-9]+$ ]]; then
      entries+=("${mtime} ${base}")
    fi
  done
  if (( ${#entries[@]} <= max_siblings )); then
    return 0
  fi
  while IFS=' ' read -r _ name; do
    idx=$((idx + 1))
    if (( idx > max_siblings )) && [[ "$name" =~ ^[0-9a-f]{12}$ ]]; then
      rm -rf -- "${parent_dir:?}/${name:?}" 2>/dev/null || true
    fi
  done < <(printf '%s\n' "${entries[@]}" | sort -rn -k1,1 -k2,2)
)

install_container_cache_retention() {
  local root=$1 cache_home=$2
  local src="$root/gradle/ci-cache-retention.init.gradle.kts"
  if [[ -f "$src" && -d "$cache_home" && ! -L "$cache_home" && -O "$cache_home" ]]; then
    if [[ ! -L "$cache_home/init.d" ]]; then
      mkdir -p -- "$cache_home/init.d"
      cp -- "$src" "$cache_home/init.d/mazewall-ci-cache-retention.init.gradle.kts"
    fi
  fi
}

run_confined_build_lane() {
  local canonical_root containerfile_sha image_sha image_id project_key toolchain_key confined_gradle_home
  local docker_sock="${MAZEWALL_DOCKER_SOCK:-/var/run/docker.sock}"
  local -a docker_cmd=(docker --host "unix://$docker_sock")
  canonical_root=$(cd "$1" && pwd -P)
  containerfile_sha=$(sha256sum "$canonical_root/infra/dev/Containerfile" | cut -d' ' -f1)
  image_sha=$("${docker_cmd[@]}" image inspect mazewall-test-runner --format '{{index .Config.Labels "io.mazewall.containerfile.sha256"}}' 2>/dev/null || true)
  if [[ "$image_sha" != "$containerfile_sha" ]]; then
    echo "==> Building mazewall-test-runner image for CONFINED kernel lane..."
    build_runner_image "$canonical_root" "$containerfile_sha" docker "${docker_cmd[@]}"
  fi
  image_id=$("${docker_cmd[@]}" image inspect --format '{{.Id}}' mazewall-test-runner)
  project_key=$(printf '%s' "$canonical_root" | sha256sum | cut -c1-12)
  toolchain_key=$(sha256sum "$canonical_root/gradle/wrapper/gradle-wrapper.properties" "$canonical_root/infra/dev/Containerfile" | sha256sum | cut -c1-12)
  confined_gradle_home="${XDG_CACHE_HOME:-$HOME/.cache}/mazewall/container-gradle/docker/$(id -u)/${project_key}/${toolchain_key}"
  mkdir -p "$confined_gradle_home"
  if [[ -O "$confined_gradle_home" ]]; then
    prune_stale_container_gradle_caches "${confined_gradle_home%/*}" "$toolchain_key"
  fi
  install_container_cache_retention "$canonical_root" "$confined_gradle_home"
  "$canonical_root/scripts/run_confined_helper_tests.sh" --image "$image_id" --gradle-home "$confined_gradle_home"
}
