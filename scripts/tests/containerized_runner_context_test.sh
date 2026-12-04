#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
mkdir "$fixture/bin"
export RUNNER_TRACE="$fixture/trace"
export XDG_CACHE_HOME="$fixture/cache"
export MAZEWALL_CONTAINER_ENGINE=docker
export PATH="$fixture/bin:$PATH"
unset DOCKER_HOST DOCKER_CONTEXT MAZEWALL_DOCKER_HOST CONTAINER_HOST CONTAINER_CONNECTION

cat > "$fixture/bin/docker" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$RUNNER_TRACE"
if [[ $1 == --host ]]; then shift 2; fi
if [[ $1 == --remote=false ]]; then shift; fi
if [[ $1 == --url ]]; then shift 2; fi
case "$1" in
    context) printf '%s\n' "$FIXTURE_ENDPOINT" ;;
    system) printf '%s %s\n' fixture "$FIXTURE_ENDPOINT" ;;
    info|image) ;;
    build)
        context=${!#}
        [[ ${BUILDX_BUILDER:-} == default ]]
        [[ -f "$context/Containerfile" && $(find "$context" -mindepth 1 | wc -l) == 1 ]]
        ;;
    run)
        for arg; do
            if [[ "$arg" == *:/mazewall-ownership-probe ]]; then
                printf owned > "${arg%:/mazewall-ownership-probe}/owned"
            fi
        done
        ;;
    *) exit 20 ;;
esac
STUB
chmod +x "$fixture/bin/docker"
ln -s docker "$fixture/bin/podman"
checkout="$fixture/checkout"
mkdir -p "$checkout/scripts" "$checkout/infra/dev" "$checkout/gradle/wrapper"
cp "$root/scripts/"{run_containerized_tests,confined_build_lane}.sh "$checkout/scripts/"
cp "$root/infra/dev/Containerfile" "$checkout/infra/dev/"
cp "$root/gradle/wrapper/gradle-wrapper.properties" "$checkout/gradle/wrapper/"
printf 'must stay out of build context\n' > "$checkout/unrelated-input"
runner="$checkout/scripts/run_containerized_tests.sh"

reject_remote() {
    : > "$RUNNER_TRACE"
    local status=0
    "$@" "$runner" :enforcer:test > "$fixture/rejected.log" 2>&1 || status=$?
    if [[ $status != 2 ]] || grep -Eq '(^| )(build|run) ' "$RUNNER_TRACE"; then
        cat "$fixture/rejected.log" "$RUNNER_TRACE" >&2
        return 1
    fi
}
reject_remote env FIXTURE_ENDPOINT=tcp://remote.invalid:2376
reject_remote env FIXTURE_ENDPOINT=
reject_remote env FIXTURE_ENDPOINT=unix:///var/run/docker.sock DOCKER_HOST=ssh://remote.invalid
reject_remote env FIXTURE_ENDPOINT=unix:///var/run/docker.sock MAZEWALL_DOCKER_HOST=tcp://remote.invalid:2376
reject_remote env FIXTURE_ENDPOINT=unix:///var/run/docker.sock MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_HOST=ssh://remote.invalid
reject_remote env FIXTURE_ENDPOINT=tcp://remote.invalid:2376 MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_CONNECTION=fixture

: > "$RUNNER_TRACE"
FIXTURE_ENDPOINT=unix:///var/run/docker.sock BUILDX_BUILDER=external "$runner" :enforcer:test > "$fixture/local.log" 2>&1
grep -q -- '^--host unix:///var/run/docker.sock build ' "$RUNNER_TRACE"
grep -q -- '^--host unix:///var/run/docker.sock run ' "$RUNNER_TRACE"
: > "$RUNNER_TRACE"
DOCKER_HOST=unix:///tmp/local-fixture.sock FIXTURE_ENDPOINT=tcp://remote.invalid:2376 \
    "$runner" :enforcer:test > "$fixture/explicit.log" 2>&1
grep -q -- '^--host unix:///tmp/local-fixture.sock build ' "$RUNNER_TRACE"
: > "$RUNNER_TRACE"
MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_CONNECTION=fixture FIXTURE_ENDPOINT=unix:///tmp/local-podman.sock \
    "$runner" :enforcer:test > "$fixture/podman.log" 2>&1
grep -q -- '^--url unix:///tmp/local-podman.sock build ' "$RUNNER_TRACE"
printf 'Container runner resolved local endpoints before sending a Containerfile-only context.\n'
