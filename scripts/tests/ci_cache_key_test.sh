#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. --host-kernel-id determinism and CLI usage validation
id1=$(bash "$REPO_ROOT/scripts/ci_cache_key.sh" --host-kernel-id)
id2=$(bash "$REPO_ROOT/scripts/ci_cache_key.sh" --host-kernel-id)
[[ "$id1" =~ ^[0-9a-f]{16}$ ]] || fail "Expected 16 lowercase hex chars from --host-kernel-id, got: $id1"
[[ "$id1" == "$id2" ]] || fail "--host-kernel-id was not deterministic: $id1 != $id2"

set +e
bash "$REPO_ROOT/scripts/ci_cache_key.sh" --bogus >/dev/null 2>&1
bad_arg_status=$?
set -e
[[ "$bad_arg_status" -eq 2 ]] || fail "Expected exit 2 for bogus argument, got: $bad_arg_status"

# 2. Parity check between scripts/ci_cache_key.sh KERNEL_FILES and KernelEnvironmentFingerprint.java
python3 - "$REPO_ROOT/build-logic/src/main/java/dev/mazewall/build/KernelEnvironmentFingerprint.java" "$REPO_ROOT/scripts/ci_cache_key.sh" <<'PY'
import re
import sys
from pathlib import Path

java_src = Path(sys.argv[1]).read_text(encoding="utf-8")
sh_src = Path(sys.argv[2]).read_text(encoding="utf-8")

java_block = re.search(r"static final List<String> KERNEL_FILES = List\.of\((.*?)\);", java_src, re.DOTALL)
if not java_block:
    raise SystemExit("Unable to parse KERNEL_FILES in KernelEnvironmentFingerprint.java")
java_paths = re.findall(r'"(/[^"]+)"', java_block.group(1))

sh_block = re.search(r"for path in \\\n(.*?)do", sh_src, re.DOTALL)
if not sh_block:
    raise SystemExit("Unable to parse kernel path loop in ci_cache_key.sh")
sh_paths = re.findall(r"(/[A-Za-z0-9_./-]+)", sh_block.group(1))

if java_paths != sh_paths:
    raise SystemExit(f"Kernel path list drift:\n  Java: {java_paths}\n  Sh:   {sh_paths}")
PY

# 3. Cache-key inclusion / exclusion / fail-closed symlink contract
TMP_WORK=$(mktemp -d /tmp/mazewall-ci-cache-key-test.XXXXXX)
trap 'rm -rf -- "$TMP_WORK"' EXIT

repo="$TMP_WORK/repo"
mkdir -p "$repo/scripts" "$repo/profiler-jvmti-ebpf/src/main/c/btf" "$repo/tools/ci" "$repo/docs"
cp "$REPO_ROOT/scripts/ci_cache_key.sh" "$repo/scripts/ci_cache_key.sh"
chmod +x "$repo/scripts/ci_cache_key.sh"

printf 'rootBuild\n' > "$repo/settings.gradle.kts"
printf 'lock1\n' > "$repo/settings-gradle.lockfile"
printf 'int x = 1;\n' > "$repo/profiler-jvmti-ebpf/src/main/c/btf/invocation_state.c"
printf '#!/usr/bin/env bash\n' > "$repo/scripts/setup_ci_podman.sh"
printf 'class Ci {}\n' > "$repo/tools/ci/Ci.kt"
printf 'doc\n' > "$repo/docs/readme.md"

git -C "$repo" init -q -b main
git -C "$repo" config user.name "Cache Key Test"
git -C "$repo" config user.email "cache-key@example.invalid"
git -C "$repo" add .
git -C "$repo" commit -qm "base"

base_key=$(bash "$repo/scripts/ci_cache_key.sh")
[[ "$base_key" =~ ^[0-9a-f]{64}$ ]] || fail "Expected 64-char sha256 cache key, got: $base_key"

# Updating excluded files must keep key unchanged.
printf 'class CiV2 {}\n' > "$repo/tools/ci/Ci.kt"
printf 'doc v2\n' > "$repo/docs/readme.md"
git -C "$repo" add tools/ci/Ci.kt docs/readme.md
[[ "$(bash "$repo/scripts/ci_cache_key.sh")" == "$base_key" ]] || fail "Excluded tools/ci or docs file altered cache key"

# Updating each previously-drifted input must invalidate the key.
for rel_path in \
    settings-gradle.lockfile \
    profiler-jvmti-ebpf/src/main/c/btf/invocation_state.c \
    scripts/setup_ci_podman.sh; do
    before=$(bash "$repo/scripts/ci_cache_key.sh")
    printf '\n# changed %s\n' "$rel_path" >> "$repo/$rel_path"
    git -C "$repo" add "$rel_path"
    after=$(bash "$repo/scripts/ci_cache_key.sh")
    [[ "$before" != "$after" ]] || fail "Modifying $rel_path did not change cache key"
done

# Tracked symlink pointing outside checkout must fail closed with exit 1.
outside="$TMP_WORK/outside.gradle"
printf 'outside\n' > "$outside"
ln -s "$outside" "$repo/evil.gradle"
git -C "$repo" add evil.gradle
set +e
bash "$repo/scripts/ci_cache_key.sh" >/dev/null 2>&1
symlink_status=$?
set -e
[[ "$symlink_status" -eq 1 ]] || fail "Expected exit 1 for external symlink input, got: $symlink_status"

echo "PASS: ci_cache_key.sh contract, host-kernel parity, and fail-closed symlink checks"
