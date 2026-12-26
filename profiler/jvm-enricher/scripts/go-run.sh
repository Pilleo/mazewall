#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MODULE_NAME="$(basename "${MODULE_DIR}")"
PROFILER_DIR="$(cd "${MODULE_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PROFILER_DIR}/.." && pwd)"
GO_IMAGE="${GO_IMAGE:-golang@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb}"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"

EXEC_MODE="go"
if [[ "${1:-}" == "--exec" ]]; then
  EXEC_MODE="exec"
  shift
fi

CACHE_ROOT="${REPO_ROOT}/build/jvm-enricher-cache"
mkdir -p "${CACHE_ROOT}/home" "${CACHE_ROOT}/gocache" "${CACHE_ROOT}/gomod" "${CACHE_ROOT}/gobin"

if [[ "${EXEC_MODE}" == "go" ]] && [[ " ${GOFLAGS:-} " != *" -modcacherw "* ]]; then
  export GOFLAGS="${GOFLAGS:+${GOFLAGS} }-modcacherw"
fi

if command -v go >/dev/null 2>&1 && [[ -z "${FORCE_DOCKER_GO:-}" ]]; then
  export GOBIN="${GOBIN:-${CACHE_ROOT}/gobin}"
  export PATH="${GOBIN}:${PATH}"
  if [[ "${EXEC_MODE}" == "exec" ]]; then
    exec "$@"
  fi
  exec go "$@"
fi

DOCKER_ARGS=(
  --host "${DOCKER_HOST_SOCK}"
  run --rm
  --user "$(id -u):$(id -g)"
  -v "${PROFILER_DIR}:/profiler"
  -v "${CACHE_ROOT}:/go-cache"
  -w "/profiler/${MODULE_NAME}"
  -e HOME=/go-cache/home
  -e GOCACHE=/go-cache/gocache
  -e GOMODCACHE=/go-cache/gomod
  -e GOBIN=/go-cache/gobin
  -e PATH=/go-cache/gobin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
)

for var in CGO_ENABLED GOOS GOARCH GOFLAGS; do
  if [[ -n "${!var:-}" ]]; then
    DOCKER_ARGS+=(-e "${var}=${!var}")
  fi
done

if [[ "${EXEC_MODE}" == "exec" ]]; then
  exec "${DOCKER_BIN}" "${DOCKER_ARGS[@]}" "${GO_IMAGE}" "$@"
fi

exec "${DOCKER_BIN}" "${DOCKER_ARGS[@]}" "${GO_IMAGE}" go "$@"
