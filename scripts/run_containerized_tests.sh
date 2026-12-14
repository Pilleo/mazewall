#!/usr/bin/env bash
set -euo pipefail

# This script replaces the ContainerizedTestRunner.kt for CI environments
# where Testcontainers might be unstable or resource-constrained. Podman is
# preferred, but Docker is supported when it is the available container
# engine.

# Preserve a trailing newline in the actual path so validation can reject it.
PROJECT_ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && printf '%s.' "$PWD")
PROJECT_ROOT=${PROJECT_ROOT%.}
SECCOMP_PROFILE="${PROJECT_ROOT}/infra/dev/podman-seccomp.json"
CONTAINER_NAME="mazewall-integration-tests-$$-$(date +%s)"
CALLER_UID=$(id -u)
CALLER_GID=$(id -g)
PRINT_CACHE_HOME=false
QUERY_COUNT=0
for argument in "$@"; do
    if [[ "${argument}" == "--print-cache-home" ]]; then
        QUERY_COUNT=$((QUERY_COUNT + 1))
    fi
done
if [[ "${QUERY_COUNT}" -gt 0 ]]; then
    [[ "${QUERY_COUNT}" == 1 && "$#" == 1 ]] || { echo '--print-cache-home must be the only argument' >&2; exit 2; }
    PRINT_CACHE_HOME=true
fi

validate_bind_path() {
    local label=$1 path=$2
    if [[ "$path" != /* || "$path" == *:* || "$path" == *$'\n'* || "$path" == *$'\r'* ]]; then
        printf 'Invalid bind-mount path for %s: %q\n' "$label" "$path" >&2
        exit 2
    fi
}

CACHE_BASE="${XDG_CACHE_HOME:-${HOME}/.cache}"
validate_bind_path checkout "$PROJECT_ROOT"
validate_bind_path XDG_CACHE_HOME "$CACHE_BASE"
if [[ "$PRINT_CACHE_HOME" == false ]]; then
    validate_bind_path TMPDIR "${TMPDIR:-/tmp}"
    if [[ "${GITHUB_ACTIONS:-false}" == true && -n "${RUNNER_TEMP:-}" ]]; then
        validate_bind_path RUNNER_TEMP "$RUNNER_TEMP"
    fi
fi

# A previous interrupted root build can poison host compilation before the
# current container even starts. Report the exact owned-output blocker rather
# than allowing Gradle to fail later with an opaque cache exception.
for output_dir in "${PROJECT_ROOT}/build" "${PROJECT_ROOT}/build-logic/build" \
    "${PROJECT_ROOT}/enforcer/build" "${PROJECT_ROOT}/platform/build" \
    "${PROJECT_ROOT}/profiler/build" "${PROJECT_ROOT}/profiler/native/build" \
    "${PROJECT_ROOT}/portals/build" "${PROJECT_ROOT}/portals/runtime/build" \
    "${PROJECT_ROOT}/portals/codegen/build" "${PROJECT_ROOT}/portals/worker/build"; do
    if [[ -d "${output_dir}" ]]; then
        foreign=$(find "${output_dir}" -xdev ! -user "${CALLER_UID}" -print -quit)
        if [[ -n "${foreign}" ]]; then
            echo "Non-caller-owned generated build output blocks safe tests: ${foreign}" >&2
            exit 1
        fi
    fi
done

source "${PROJECT_ROOT}/scripts/confined_build_lane.sh"

configure_engine() {
    local endpoint connection
    case "$1" in
        docker)
            if [[ -n "${MAZEWALL_DOCKER_HOST:-}" ]]; then
                endpoint=$MAZEWALL_DOCKER_HOST
            elif [[ -n "${DOCKER_CONTEXT:-}" ]]; then
                endpoint=$(docker context inspect "$DOCKER_CONTEXT" --format '{{.Endpoints.docker.Host}}') || return 1
            elif [[ -n "${DOCKER_HOST:-}" ]]; then
                endpoint=$DOCKER_HOST
            else
                endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}') || return 1
            fi
            require_local_endpoint "$endpoint" || return "$?"
            ENGINE_COMMAND=(env -u DOCKER_CONTEXT -u DOCKER_HOST docker --host "$endpoint")
            ;;
        podman)
            if [[ -n "${CONTAINER_HOST:-}" ]]; then
                endpoint=$CONTAINER_HOST
            elif [[ -n "${CONTAINER_CONNECTION:-}" ]]; then
                connection=$(podman system connection list --format '{{.Name}} {{.URI}}') || return 1
                endpoint=$(awk -v name="$CONTAINER_CONNECTION" '$1 == name { print $2 }' <<< "$connection")
            else
                ENGINE_COMMAND=(podman --remote=false)
                return 0
            fi
            require_local_endpoint "$endpoint" || return "$?"
            ENGINE_COMMAND=(env -u CONTAINER_HOST -u CONTAINER_CONNECTION podman --url "$endpoint")
            ;;
    esac
}

require_local_endpoint() {
    if [[ "$1" != unix:///?* || "$1" == *$'\n'* ]]; then
        echo 'Remote or unresolved container endpoint requires an isolated staged workspace' >&2
        return 2
    fi
}

select_engine() {
    local requested="${MAZEWALL_CONTAINER_ENGINE:-}" candidate result
    case "$requested" in
        podman|docker)
            configure_engine "$requested"
            CONTAINER_ENGINE=$requested
            return 0
            ;;
        '') ;;
        *) echo "Unsupported MAZEWALL_CONTAINER_ENGINE: $requested (expected podman or docker)" >&2; return 1 ;;
    esac

    for candidate in podman docker; do
        command -v "$candidate" >/dev/null 2>&1 || continue
        result=0
        configure_engine "$candidate" || result=$?
        if [[ "$result" == 2 ]]; then return 2; fi
        if [[ "$result" == 0 ]] && "${ENGINE_COMMAND[@]}" info >/dev/null 2>&1; then
            CONTAINER_ENGINE=$candidate
            return 0
        fi
    done
    echo "No usable local Podman or Docker engine was found." >&2
    return 1
}

CONTAINER_ENGINE=""
ENGINE_COMMAND=()
select_engine
if [[ "${PRINT_CACHE_HOME}" == false ]]; then
    echo "Using ${CONTAINER_ENGINE} for containerized integration tests."
fi

# This cache is dedicated to caller-owned container builds. Never mount the
# developer's ordinary ~/.gradle in a container (especially a privileged one).
PROJECT_KEY=$(printf '%s' "${PROJECT_ROOT}" | sha256sum | cut -c1-12)
TOOLCHAIN_KEY=$(sha256sum "${PROJECT_ROOT}/gradle/wrapper/gradle-wrapper.properties" \
    "${PROJECT_ROOT}/infra/dev/Containerfile" | sha256sum | cut -c1-12)
CACHE_HOME="${CACHE_BASE}/mazewall/container-gradle/${CONTAINER_ENGINE}/${CALLER_UID}/${PROJECT_KEY}/${TOOLCHAIN_KEY}"
NVD_CACHE="${CACHE_BASE}/mazewall/nvd-db"
if [[ "${PRINT_CACHE_HOME}" == true ]]; then
    printf '%s\n' "${CACHE_HOME}"
    exit 0
fi
mkdir -p "${CACHE_HOME}/dependency-check-data" "${NVD_CACHE}"
[[ -O "${CACHE_HOME}" && -O "${CACHE_HOME}/dependency-check-data" && -O "${NVD_CACHE}" ]] || {
    echo 'container-specific cache must be caller-owned' >&2; exit 1;
}
foreign=$(find "${CACHE_HOME}" -xdev ! -user "${CALLER_UID}" -print -quit)
[[ -z "${foreign}" ]] || { echo "Non-caller-owned container cache entry: ${foreign}" >&2; exit 1; }

USER_NAMESPACE=host
if [[ "${CONTAINER_ENGINE}" == podman ]]; then
    USER_NAMESPACE=keep-id
fi

CONTAINERFILE_SHA=$(sha256sum "${PROJECT_ROOT}/infra/dev/Containerfile" | cut -d' ' -f1)
image_sha=$("${ENGINE_COMMAND[@]}" image inspect mazewall-test-runner --format '{{index .Config.Labels "io.mazewall.containerfile.sha256"}}' 2>/dev/null || true)
if [[ "$image_sha" != "$CONTAINERFILE_SHA" ]]; then
    echo "Building test runner image..."
    build_runner_image "$PROJECT_ROOT" "$CONTAINERFILE_SHA" "$CONTAINER_ENGINE" "${ENGINE_COMMAND[@]}"
else
    echo "Using cached test runner image."
fi

echo "Starting integration tests in ${CONTAINER_ENGINE}..."
PROBE_DIR=$(mktemp -d)
trap 'rm -rf "${PROBE_DIR}"' EXIT
# A successful daemon connection says nothing about bind-mount UID mapping.
# Reject the writable checkout mount unless the container creates this marker
# as the actual host caller. The probe never writes inside the project.
"${ENGINE_COMMAND[@]}" run --rm --userns "${USER_NAMESPACE}" --user "${CALLER_UID}:${CALLER_GID}" \
    -v "${PROBE_DIR}:/mazewall-ownership-probe" --entrypoint /bin/sh mazewall-test-runner \
    -c 'printf owned > /mazewall-ownership-probe/owned'
[[ -f "${PROBE_DIR}/owned" && "$(stat -c %u:%g "${PROBE_DIR}/owned")" == "${CALLER_UID}:${CALLER_GID}" ]] || {
    echo 'Container bind-mount identity does not map to the caller; refusing writable checkout mount' >&2
    exit 1
}
CONTAINER_ARGS=(
    --name "${CONTAINER_NAME}"
    --init
    --network host
    --userns "${USER_NAMESPACE}"
    --user "${CALLER_UID}:${CALLER_GID}"
    --security-opt "seccomp=${SECCOMP_PROFILE}"
    --cap-add SYS_ADMIN
    --cap-add SYS_PTRACE
    -v "${PROJECT_ROOT}:${PROJECT_ROOT}"
    -v "${CACHE_HOME}:/container-gradle-home"
    -v "${NVD_CACHE}:/container-gradle-home/dependency-check-data"
    -e GRADLE_USER_HOME=/container-gradle-home
    -e JAVA_TOOL_OPTIONS=-Djava.util.prefs.userRoot=/container-gradle-home/java-preferences
    -e HOME=/tmp
    -e IO_MAZEWALL_TEST=true
    -e MAZEWALL_IN_CONTAINER=true
    -e QEMU_CPU="${QEMU_CPU:-host}"
    -e CI="${CI:-false}"
    -e GITHUB_ACTIONS="${GITHUB_ACTIONS:-false}"
    -e LANG=C.UTF-8
    -e LC_ALL=C.UTF-8
    -e NVD_API_KEY
    -e GITHUB_TOKEN
    -e GITHUB_ACTOR
    -w "${PROJECT_ROOT}"
)

if command -v runc &> /dev/null; then
    if [[ "$CONTAINER_ENGINE" == podman ]]; then
        CONTAINER_ARGS+=(--runtime runc)
    fi
fi

if [ "${GITHUB_ACTIONS:-false}" == "true" ] && [ -n "${RUNNER_TEMP:-}" ]; then
    CONTAINER_ARGS+=(
        -v "${RUNNER_TEMP}:${RUNNER_TEMP}"
        -e RUNNER_TEMP
        -e GITHUB_STEP_SUMMARY
        -e GITHUB_STATE
        -e GITHUB_OUTPUT
        -e GITHUB_ENV
        -e GITHUB_WORKSPACE
    )
fi

# Pass caller arguments straight through to Gradle. Module-inclusion policy
# belongs to settings.gradle.kts: if a task targets an excluded project,
# Gradle must fail loudly — never silently skip (fail-closed posture).
if [[ "$CONTAINER_ENGINE" == podman ]]; then
    "${ENGINE_COMMAND[@]}" run --rm --replace "${CONTAINER_ARGS[@]}" mazewall-test-runner ./gradlew "$@" --no-daemon --stacktrace
else
    "${ENGINE_COMMAND[@]}" run --rm "${CONTAINER_ARGS[@]}" mazewall-test-runner ./gradlew "$@" --no-daemon --stacktrace
fi
