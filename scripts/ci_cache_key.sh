#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ $# -eq 1 && "$1" == "--host-kernel-id" ]]; then
    {
        for path in \
            /proc/sys/kernel/osrelease \
            /proc/sys/kernel/version \
            /proc/sys/kernel/yama/ptrace_scope \
            /sys/kernel/security/lsm \
            /sys/fs/cgroup/cgroup.controllers \
            /proc/sys/kernel/unprivileged_userns_clone \
            /proc/sys/kernel/apparmor_restrict_unprivileged_userns \
            /proc/sys/kernel/unprivileged_bpf_disabled \
            /proc/sys/kernel/perf_event_paranoid; do
            printf 'file:%s=' "$path"
            if [[ -r "$path" ]]; then
                tr -d '\r\n' < "$path"
            else
                printf '<absent>'
            fi
            printf '\n'
        done
        printf 'status:x86_Thread_features:='
        if [[ -r /proc/self/status ]]; then
            awk -F':\t?' '/^x86_Thread_features:/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; found=1; exit } END { if (!found) print "<absent>" }' /proc/self/status
        else
            printf '<absent>\n'
        fi
    } | sha256sum | cut -c1-16
    exit 0
elif [[ $# -ne 0 ]]; then
    echo 'usage: ci_cache_key.sh [--host-kernel-id]' >&2
    exit 2
fi

# Only the helper's checkout/default index supplies inputs, never inherited Git context.
git_local_names=$(git rev-parse --local-env-vars)
while IFS= read -r name; do
    unset "$name"
done <<< "$git_local_names"
export GIT_OPTIONAL_LOCKS=0
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
checkout=$(pwd -P)
top=$(git rev-parse --show-toplevel)
[[ "$top" == "$checkout" ]] || { echo 'Cache-key helper must belong to the checkout root' >&2; exit 1; }

temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
git ls-files --cached --deduplicate -z > "$temporary/tracked"
: > "$temporary/manifest"
while IFS= read -r -d '' path; do
    case "$path" in
        tools/ci/*) continue ;;
        *.gradle|*.gradle.kts|gradle.properties|*/gradle.properties|*.lockfile|\
        gradle/libs.versions.toml|gradle/verification-metadata.xml|*/gradle/verification-metadata.xml|\
        gradlew|gradlew.bat|build-logic/src/main/*|\
        gradle/wrapper/gradle-wrapper.jar|gradle/wrapper/gradle-wrapper.properties|\
        Containerfile|*/Containerfile|infra/dev/*.json|infra/dev/Containerfile*|.github/workflows/ci.yml|\
        profiler-jvmti-ebpf/src/main/c/btf/*|\
        scripts/ci_cache_key.sh|scripts/run_containerized_tests.sh|scripts/confined_build_lane.sh|scripts/setup_ci_podman.sh) ;;
        *) continue ;;
    esac
    realpath -ze -- "$path" > "$temporary/resolved"
    IFS= read -r -d '' resolved < "$temporary/resolved"
    [[ "$resolved" == "$checkout/"* && -f "$resolved" && -r "$resolved" ]] || {
        printf 'Invalid cache-key input: %q\n' "$path" >&2
        exit 1
    }
    digest=$(sha256sum < "$resolved")
    [[ "$digest" =~ ^[0-9a-f]{64}[[:space:]]+-$ ]] || { echo 'Invalid input digest' >&2; exit 1; }
    printf '%s\0%s\0' "$path" "${digest:0:64}" >> "$temporary/manifest"
done < "$temporary/tracked"
[[ -s "$temporary/manifest" ]] || { echo 'No tracked cache-key inputs' >&2; exit 1; }
digest=$(sha256sum < "$temporary/manifest")
[[ "$digest" =~ ^[0-9a-f]{64}[[:space:]]+-$ ]] || { echo 'Invalid cache-key digest' >&2; exit 1; }
# The checkout is immutable during computation; publish nothing until every input succeeds.
printf '%s\n' "${digest:0:64}"
