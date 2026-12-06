#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
input="$root/lockdown/build/lockdown-oci-fixtures"
image="${MAZEWALL_LOCKDOWN_OCI_IMAGE:-mazewall-test-runner}"
docker_cmd=(env -u DOCKER_CONTEXT -u DOCKER_HOST docker --host unix:///var/run/docker.sock)

[[ -r "$input/LockdownOciProbe.java" ]] || {
    echo 'Run ./gradlew :lockdown:prepareLockdownOciFixtures before the OCI matrix.' >&2
    exit 2
}
image_id=$("${docker_cmd[@]}" image inspect --format '{{.Id}}' "$image")
profiles=$(mktemp -d)
trap 'rm -rf -- "$profiles"' EXIT

write_profile() {
    local name=$1 syscall=$2 errno=$3 argument=$4 extra=''
    if [[ "$syscall" == seccomp ]]; then
        # Leave the null-program TSYNC capability probe on its real kernel path.
        extra=',{"index":2,"value":0,"op":"SCMP_CMP_NE"}'
    fi
    cat > "$profiles/$name.json" <<EOF
{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["$syscall"],"action":"SCMP_ACT_ERRNO","errnoRet":$errno,"args":[{"index":0,"value":$argument,"op":"SCMP_CMP_EQ"}$extra]}]}
EOF
}

run_case() {
    local name=$1 expected=$2 nnp=$3 output marker
    shift 3
    printf '%s\n' "Lockdown OCI case $name"
    output=$(timeout 60s "${docker_cmd[@]}" run --rm --network none \
        --user "$(id -u):$(id -g)" -v "$input:/fixture:ro" "$@" "$image_id" \
        java --enable-native-access=ALL-UNNAMED -cp '/fixture/*' /fixture/LockdownOciProbe.java "$expected" "$nnp")
    printf '%s\n' "$output"
    marker=LOCKDOWN_INSTALLED
    if [[ "$expected" != installed ]]; then marker="LOCKDOWN_REFUSED $expected "; fi
    grep -Fq "$marker" <<< "$output"
}

write_profile set-nnp prctl 1 38
write_profile seccomp-eperm seccomp 1 1
write_profile seccomp-eacces seccomp 13 1
write_profile seccomp-einval seccomp 22 1

run_case docker-default installed 0
run_case blocked-setter nnp-refused 0 --security-opt "seccomp=$profiles/set-nnp.json"
run_case prelocked installed 1 --security-opt no-new-privileges --security-opt "seccomp=$profiles/set-nnp.json"
run_case seccomp-eperm EPERM 0 --security-opt "seccomp=$profiles/seccomp-eperm.json"
run_case seccomp-eacces EACCES 0 --security-opt "seccomp=$profiles/seccomp-eacces.json"
run_case seccomp-einval EINVAL 0 --security-opt "seccomp=$profiles/seccomp-einval.json"
