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
        if [[ -n ${RUNNER_EXPECT_MOUNT:-} && " $* " == *' ./gradlew '* ]]; then
            for arg; do
                if [[ "$arg" == "$RUNNER_EXPECT_MOUNT" ]]; then exit 0; fi
            done
            exit 21
        fi
        ;;
    *) exit 20 ;;
esac
STUB
chmod +x "$fixture/bin/docker"
ln -s docker "$fixture/bin/podman"
checkout="$fixture/checkout with spaces"
mkdir -p "$checkout/scripts" "$checkout/infra/dev" "$checkout/gradle/wrapper"
cp "$root/scripts/"{run_containerized_tests,confined_build_lane}.sh "$checkout/scripts/"
cp "$root/infra/dev/Containerfile" "$checkout/infra/dev/"
cp "$root/gradle/wrapper/gradle-wrapper.properties" "$checkout/gradle/wrapper/"
printf 'must stay out of build context\n' > "$checkout/unrelated-input"
runner="$checkout/scripts/run_containerized_tests.sh"

reject_before_launch() {
    : > "$RUNNER_TRACE"
    local status=0
    "$@" "$runner" :enforcer:test > "$fixture/rejected.log" 2>&1 || status=$?
    if [[ $status != 2 ]] || grep -Eq '(^| )(build|run) ' "$RUNNER_TRACE"; then
        cat "$fixture/rejected.log" "$RUNNER_TRACE" >&2
        return 1
    fi
}
reject_before_launch env FIXTURE_ENDPOINT=tcp://remote.invalid:2376
reject_before_launch env FIXTURE_ENDPOINT=
reject_before_launch env FIXTURE_ENDPOINT=unix:///var/run/docker.sock DOCKER_HOST=ssh://remote.invalid
reject_before_launch env FIXTURE_ENDPOINT=unix:///var/run/docker.sock MAZEWALL_DOCKER_HOST=tcp://remote.invalid:2376
reject_before_launch env FIXTURE_ENDPOINT=unix:///var/run/docker.sock MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_HOST=ssh://remote.invalid
reject_before_launch env FIXTURE_ENDPOINT=tcp://remote.invalid:2376 MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_CONNECTION=fixture

reject_bind_path() {
    reject_before_launch env FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock "$@"
    grep -q 'Invalid bind-mount path' "$fixture/rejected.log"
}
for engine in docker podman; do
    for separator in ':' $'\n' $'\r'; do
        bad_cache="$fixture/cache${separator}suffix"
        reject_bind_path "MAZEWALL_CONTAINER_ENGINE=$engine" "XDG_CACHE_HOME=$bad_cache"
        [[ ! -e "$bad_cache" ]]

        bad_checkout="$fixture/checkout${separator}"
        mv -- "$checkout" "$bad_checkout"
        runner="$bad_checkout/scripts/run_containerized_tests.sh"
        reject_bind_path "MAZEWALL_CONTAINER_ENGINE=$engine"
        mv -- "$bad_checkout" "$checkout"
        runner="$checkout/scripts/run_containerized_tests.sh"
    done
done
reject_bind_path 'XDG_CACHE_HOME=relative-cache'
reject_bind_path "TMPDIR=$fixture/temp:invalid"
reject_bind_path GITHUB_ACTIONS=true "RUNNER_TEMP=$fixture/runner:invalid"

: > "$RUNNER_TRACE"
FIXTURE_ENDPOINT=unix:///var/run/docker.sock BUILDX_BUILDER=external RUNNER_EXPECT_MOUNT="$checkout:$checkout" \
    "$runner" :enforcer:test > "$fixture/local.log" 2>&1
grep -q -- '^--host unix:///var/run/docker.sock build ' "$RUNNER_TRACE"
grep -q -- '^--host unix:///var/run/docker.sock run ' "$RUNNER_TRACE"
: > "$RUNNER_TRACE"
DOCKER_HOST=unix:///tmp/local-fixture.sock FIXTURE_ENDPOINT=tcp://remote.invalid:2376 \
    "$runner" :enforcer:test > "$fixture/explicit.log" 2>&1
grep -q -- '^--host unix:///tmp/local-fixture.sock build ' "$RUNNER_TRACE"
: > "$RUNNER_TRACE"
MAZEWALL_CONTAINER_ENGINE=podman CONTAINER_CONNECTION=fixture FIXTURE_ENDPOINT=unix:///tmp/local-podman.sock \
    RUNNER_EXPECT_MOUNT="$checkout:$checkout" \
    "$runner" :enforcer:test > "$fixture/podman.log" 2>&1
grep -q -- '^--url unix:///tmp/local-podman.sock build ' "$RUNNER_TRACE"
real_find=$(command -v find)
export real_find
cat > "$fixture/bin/find" <<'STUB'
#!/usr/bin/env bash
if [[ $1 == "${FIXTURE_FOREIGN_OUTPUT:-}" ]]; then
    printf '%s\n' "$1/foreign-artifact"
    exit 0
fi
exec "$real_find" "$@"
STUB
chmod +x "$fixture/bin/find"
for module in portals portals/runtime portals/codegen portals/worker; do
    foreign_output="$checkout/$module/build"
    mkdir -p "$foreign_output"
    : > "$RUNNER_TRACE"
    status=0
    FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock FIXTURE_FOREIGN_OUTPUT="$foreign_output" \
        "$runner" :portals:runtime:test > "$fixture/foreign-output.log" 2>&1 || status=$?
    if [[ $status != 1 || -s "$RUNNER_TRACE" ]] ||
        ! grep -Fq "Non-caller-owned generated build output blocks safe tests: $foreign_output/foreign-artifact" "$fixture/foreign-output.log"; then
        printf 'Runner did not block foreign-owned Portal output for %s\n' "$module" >&2
        cat "$fixture/foreign-output.log" >&2
        exit 1
    fi
done

printf 'Container runner validated bind paths and local endpoints before sending a Containerfile-only context.\n'
