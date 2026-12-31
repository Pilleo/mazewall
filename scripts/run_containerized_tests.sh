#!/usr/bin/env bash
set -euo pipefail

# This script replaces the ContainerizedTestRunner.kt for CI environments
# where Testcontainers might be unstable or resource-constrained. Podman is
# preferred, but Docker is supported when it is the available container
# engine.

# Preserve a trailing newline in the actual path so validation can reject it.
PROJECT_ROOT=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && printf '%s.' "$PWD")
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
fi

OUTPUT_DIRS=(
    "${PROJECT_ROOT}/build"
    "${PROJECT_ROOT}/build-logic/build"
    "${PROJECT_ROOT}/detekt-rules/build"
    "${PROJECT_ROOT}/enforcer/build"
    "${PROJECT_ROOT}/platform/build"
    "${PROJECT_ROOT}/profiler/build"
    "${PROJECT_ROOT}/kernelhound/build"
    "${PROJECT_ROOT}/enforcer/native/build"
    "${PROJECT_ROOT}/profiler-jvmti-ebpf/native/build"
    "${PROJECT_ROOT}/profiler-jvmti-ebpf/build"
    "${PROJECT_ROOT}/portals/build"
    "${PROJECT_ROOT}/portals/runtime/build"
    "${PROJECT_ROOT}/portals/codegen/build"
    "${PROJECT_ROOT}/portals/worker/build"
    "${PROJECT_ROOT}/sbob/annotations/build"
    "${PROJECT_ROOT}/sbob/schema/build"
    "${PROJECT_ROOT}/sbob/core/build"
    "${PROJECT_ROOT}/sbob/graalvm-feature/build"
    "${PROJECT_ROOT}/sbob/cli/build"
    "${PROJECT_ROOT}/sbob/gradle-plugin/build"
    "${PROJECT_ROOT}/sbob/runtime/build"
    "${PROJECT_ROOT}/sbob/agent/build"
    "${PROJECT_ROOT}/sbob/spring-boot/build"
    "${PROJECT_ROOT}/sbob/adapters/build"
    "${PROJECT_ROOT}/sbob/micronaut/build"
    "${PROJECT_ROOT}/test-support/containers/build"
    "${PROJECT_ROOT}/test-support/shared/build"
    "${PROJECT_ROOT}/test-support/native-fixtures/build"
    "${PROJECT_ROOT}/test-support/enforcer-fixtures/build"
    "${PROJECT_ROOT}/demos/cli-demo/build"
    "${PROJECT_ROOT}/demos/sbob-demo/build"
    "${PROJECT_ROOT}/demos/vulnerable-web-app/build"
    "${PROJECT_ROOT}/demos/agent-sandbox-demo/build"
    "${PROJECT_ROOT}/integrations/spring/mazewall-spring-boot/build"
    "${PROJECT_ROOT}/integrations/spring/mazewall-spring-boot-starter/build"
    "${PROJECT_ROOT}/tools/ci/build"
    "${PROJECT_ROOT}/.gradle"
    "${PROJECT_ROOT}/build-logic/.gradle"
)

verify_caller_owned_outputs() {
    local phase=$1
    local output_dir foreign status=0
    for output_dir in "${OUTPUT_DIRS[@]}"; do
        if [[ -d "${output_dir}" ]]; then
            foreign=$(find "${output_dir}" -xdev ! -user "${CALLER_UID}" -print -quit)
            if [[ -n "${foreign}" ]]; then
                if [[ "${phase}" == preflight ]]; then
                    echo "Non-caller-owned generated build output blocks safe tests: ${foreign}" >&2
                    return 1
                fi
                echo "Post-run ownership verification failed: non-caller-owned generated build output: ${foreign}" >&2
                status=1
            fi
        fi
    done
    return "${status}"
}

verify_caller_owned_caches() {
    local phase=$1
    local cache_dir="${CACHE_HOME}" foreign status=0
    if [[ -d "${cache_dir}" ]]; then
        foreign=$(find "${cache_dir}" -xdev ! -user "${CALLER_UID}" -print -quit)
        if [[ -n "${foreign}" ]]; then
            if [[ "${phase}" == preflight ]]; then
                echo "Non-caller-owned container cache entry: ${foreign}" >&2
                return 1
            fi
            echo "Post-run ownership verification failed: non-caller-owned container cache entry: ${foreign}" >&2
            status=1
        fi
    fi
    return "${status}"
}

# A previous interrupted root build can poison host compilation before the
# current container even starts. Report the exact owned-output blocker rather
# than allowing Gradle to fail later with an opaque cache exception.
verify_caller_owned_outputs preflight || exit 1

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
if [[ "${PRINT_CACHE_HOME}" == true ]]; then
    printf '%s\n' "${CACHE_HOME}"
    exit 0
fi
mkdir -p "${CACHE_HOME}"
[[ -O "${CACHE_HOME}" ]] || {
    echo 'container-specific cache must be caller-owned' >&2; exit 1;
}
verify_caller_owned_caches preflight || exit 1
prune_stale_container_gradle_caches "${CACHE_HOME%/*}" "${TOOLCHAIN_KEY}"
install_container_cache_retention "${PROJECT_ROOT}" "${CACHE_HOME}"

USER_NAMESPACE=host
if [[ "${CONTAINER_ENGINE}" == podman ]]; then
    USER_NAMESPACE=keep-id
fi

CONTAINERFILE_SHA=$(sha256sum "${PROJECT_ROOT}/infra/dev/Containerfile" | cut -d' ' -f1)
image_sha=$("${ENGINE_COMMAND[@]}" image inspect mazewall-test-runner --format '{{index .Config.Labels "dev.mazewall.containerfile.sha256"}}' 2>/dev/null || true)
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
    --pids-limit=8192
    --network host
    --userns "${USER_NAMESPACE}"
    --user "${CALLER_UID}:${CALLER_GID}"
    --security-opt "seccomp=${SECCOMP_PROFILE}"
    --cap-add SYS_ADMIN
    --cap-add SYS_PTRACE
    -v "${PROJECT_ROOT}:${PROJECT_ROOT}"
    -v "${CACHE_HOME}:/container-gradle-home"
    -e GRADLE_USER_HOME=/container-gradle-home
    -e JAVA_TOOL_OPTIONS=-Djava.util.prefs.userRoot=/container-gradle-home/java-preferences
    -e HOME=/tmp
    -e IO_MAZEWALL_TEST=true
    -e MAZEWALL_IN_CONTAINER=true
    -e QEMU_CPU="${QEMU_CPU:-host}"
    -e CI="${CI:-false}"
    -e GITHUB_ACTIONS="${GITHUB_ACTIONS:-false}"
    -e MAZEWALL_FRESH_KERNEL_EVIDENCE
    -e LANG=C.UTF-8
    -e LC_ALL=C.UTF-8
    -e GITHUB_TOKEN
    -e GITHUB_ACTOR
    -w "${PROJECT_ROOT}"
)

if command -v runc &> /dev/null; then
    if [[ "$CONTAINER_ENGINE" == podman ]]; then
        CONTAINER_ARGS+=(--runtime runc)
    fi
fi

# Pass caller arguments straight through to Gradle. Module-inclusion policy
# belongs to settings.gradle.kts: if a task targets an excluded project,
# Gradle must fail loudly — never silently skip (fail-closed posture).
run_status=0
if [[ "$CONTAINER_ENGINE" == podman ]]; then
    "${ENGINE_COMMAND[@]}" run --rm --replace "${CONTAINER_ARGS[@]}" mazewall-test-runner ./gradlew "$@" --no-daemon --stacktrace || run_status=$?
else
    "${ENGINE_COMMAND[@]}" run --rm "${CONTAINER_ARGS[@]}" mazewall-test-runner ./gradlew "$@" --no-daemon --stacktrace || run_status=$?
fi

post_status=0
verify_caller_owned_outputs post-run || post_status=1
verify_caller_owned_caches post-run || post_status=1

if [[ "${run_status}" -ne 0 ]]; then
    exit "${run_status}"
fi
if [[ "${post_status}" -ne 0 ]]; then
    exit 1
fi
