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
        if [[ -n ${RUNNER_POST_CONTAMINATE_MARKER:-} && " $* " == *' ./gradlew '* ]]; then
            mkdir -p "$(dirname "$RUNNER_POST_CONTAMINATE_MARKER")"
            printf 'root\n' > "$RUNNER_POST_CONTAMINATE_MARKER"
            exit "${RUNNER_CONTAINER_EXIT:-0}"
        fi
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
printf '// cache retention init script fixture\n' > "$checkout/gradle/ci-cache-retention.init.gradle.kts"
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

: > "$RUNNER_TRACE"
FIXTURE_ENDPOINT=unix:///var/run/docker.sock BUILDX_BUILDER=external RUNNER_EXPECT_MOUNT="$checkout:$checkout" \
    "$runner" :enforcer:test > "$fixture/local.log" 2>&1
grep -q -- '^--host unix:///var/run/docker.sock build ' "$RUNNER_TRACE"
grep -q -- '^--host unix:///var/run/docker.sock run ' "$RUNNER_TRACE"
grep -q -- '--pids-limit=8192' "$RUNNER_TRACE"
grep -q -- '-e MAZEWALL_FRESH_KERNEL_EVIDENCE' "$RUNNER_TRACE"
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
if [[ -n ${FIXTURE_FOREIGN_MARKER:-} && -e "${FIXTURE_FOREIGN_MARKER}" && $1 == "${FIXTURE_FOREIGN_ROOT:-}" ]]; then
    printf '%s\n' "$1/post-run-foreign"
    exit 0
fi
exec "$real_find" "$@"
STUB
chmod +x "$fixture/bin/find"
for module in portals portals/runtime portals/codegen portals/worker sbob/agent sbob/spring-boot demos/sbob-demo demos/agent-sandbox-demo profiler-jvmti-ebpf .gradle build-logic/.gradle; do
    if [[ $module == *.gradle ]]; then
        foreign_output="$checkout/$module"
    else
        foreign_output="$checkout/$module/build"
    fi
    mkdir -p "$foreign_output"
    : > "$RUNNER_TRACE"
    status=0
    FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock FIXTURE_FOREIGN_OUTPUT="$foreign_output" \
        "$runner" :portals:runtime:test > "$fixture/foreign-output.log" 2>&1 || status=$?
    if [[ $status != 1 || -s "$RUNNER_TRACE" ]] ||
        ! grep -Fq "Non-caller-owned generated build output blocks safe tests: $foreign_output/foreign-artifact" "$fixture/foreign-output.log"; then
        printf 'Runner did not block foreign-owned output for %s\n' "$module" >&2
        cat "$fixture/foreign-output.log" >&2
        exit 1
    fi
done

mkdir -p "$checkout/enforcer/build"
post_marker="$checkout/enforcer/build/contaminated.marker"
rm -f "$post_marker"
status=0
FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock \
    RUNNER_POST_CONTAMINATE_MARKER="$post_marker" \
    FIXTURE_FOREIGN_MARKER="$post_marker" \
    FIXTURE_FOREIGN_ROOT="$checkout/enforcer/build" \
    "$runner" :enforcer:test > "$fixture/post-run-output.log" 2>&1 || status=$?
if [[ $status != 1 ]] ||
    ! grep -Fq "Post-run ownership verification failed: non-caller-owned generated build output: $checkout/enforcer/build/post-run-foreign" "$fixture/post-run-output.log"; then
    printf 'Runner did not fail on post-run foreign build output (status=%s)\n' "$status" >&2
    cat "$fixture/post-run-output.log" >&2
    exit 1
fi

rm -f "$post_marker"
status=0
FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock \
    RUNNER_POST_CONTAMINATE_MARKER="$post_marker" \
    RUNNER_CONTAINER_EXIT=17 \
    FIXTURE_FOREIGN_MARKER="$post_marker" \
    FIXTURE_FOREIGN_ROOT="$checkout/enforcer/build" \
    "$runner" :enforcer:test > "$fixture/post-run-fail-preserve.log" 2>&1 || status=$?
if [[ $status != 17 ]] ||
    ! grep -Fq "Post-run ownership verification failed: non-caller-owned generated build output: $checkout/enforcer/build/post-run-foreign" "$fixture/post-run-fail-preserve.log"; then
    printf 'Runner did not preserve container exit code 17 alongside post-run ownership evidence (status=%s)\n' "$status" >&2
    cat "$fixture/post-run-fail-preserve.log" >&2
    exit 1
fi
rm -f "$post_marker"

cache_home=$(FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock "$runner" --print-cache-home)
cache_marker="$cache_home/contaminated.marker"
rm -f "$cache_marker"
status=0
FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock \
    RUNNER_POST_CONTAMINATE_MARKER="$cache_marker" \
    FIXTURE_FOREIGN_MARKER="$cache_marker" \
    FIXTURE_FOREIGN_ROOT="$cache_home" \
    "$runner" :enforcer:test > "$fixture/post-run-cache.log" 2>&1 || status=$?
if [[ $status != 1 ]] ||
    ! grep -Fq "Post-run ownership verification failed: non-caller-owned container cache entry: $cache_home/post-run-foreign" "$fixture/post-run-cache.log"; then
    printf 'Runner did not fail on post-run foreign cache entry (status=%s)\n' "$status" >&2
    cat "$fixture/post-run-cache.log" >&2
    exit 1
fi

# Verify fail-open local LRU GC keeps only the active key (default keep_count=1) outside CI,
# installs ci-cache-retention.init.gradle.kts into init.d/, leaves non-hex directories and
# symlinks untouched, and skips pruning in CI.
parent_cache_dir="${cache_home%/*}"
mkdir -p \
    "$parent_cache_dir/000000000001" \
    "$parent_cache_dir/000000000002" \
    "$parent_cache_dir/000000000003" \
    "$parent_cache_dir/keep-me"
touch -d '3 days ago' "$parent_cache_dir/000000000001"
touch -d '2 days ago' "$parent_cache_dir/000000000002"
touch -d '1 day ago' "$parent_cache_dir/000000000003"
ln -s "$parent_cache_dir/keep-me" "$parent_cache_dir/000000000004"

env -u CI -u GITHUB_ACTIONS FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock \
    "$runner" :enforcer:test > "$fixture/cache-gc.log" 2>&1
[[ -d "$cache_home" ]] || { echo 'LRU GC removed active cache dir' >&2; exit 1; }
[[ ! -e "$parent_cache_dir/000000000001" && ! -e "$parent_cache_dir/000000000002" && ! -e "$parent_cache_dir/000000000003" ]] || {
    echo 'LRU GC failed to prune stale 12-hex sibling cache dirs with default keep_count=1' >&2
    exit 1
}
[[ -d "$parent_cache_dir/keep-me" && -L "$parent_cache_dir/000000000004" ]] || {
    echo 'LRU GC touched non-hex directory or symlink' >&2
    exit 1
}
diff -u "$checkout/gradle/ci-cache-retention.init.gradle.kts" "$cache_home/init.d/mazewall-ci-cache-retention.init.gradle.kts" || {
    echo 'install_container_cache_retention did not copy ci-cache-retention.init.gradle.kts into init.d/' >&2
    exit 1
}

mkdir -p "$parent_cache_dir/000000000005"
touch -d '5 days ago' "$parent_cache_dir/000000000005"
CI=true FIXTURE_ENDPOINT=unix:///tmp/local-fixture.sock \
    "$runner" :enforcer:test > "$fixture/cache-gc-ci.log" 2>&1
[[ -d "$parent_cache_dir/000000000005" ]] || { echo 'LRU GC must not prune in CI' >&2; exit 1; }

printf 'Container runner validated bind paths, local endpoints, LRU GC, and preflight/post-run ownership checks.\n'
