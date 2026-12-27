#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
POLITE="$SCRIPT_DIR/../gradlew-polite"
PRE_COMMIT="$SCRIPT_DIR/../hooks/pre-commit"
PRE_PUSH="$SCRIPT_DIR/../hooks/pre-push"
CONFINED_BUILD_LANE="$SCRIPT_DIR/../confined_build_lane.sh"

# Ensure tests never inherit Git-local hook env vars.
for name in $(git rev-parse --local-env-vars); do
  unset "$name"
done

FIXTURE="$(mktemp -d /tmp/mazewall-gradlew-polite-test.XXXXXX)"
BG_PIDS=()
cleanup() {
  local status=$?
  local pid
  if (( ${#BG_PIDS[@]} > 0 )); then
    for pid in "${BG_PIDS[@]}"; do
      kill "$pid" 2>/dev/null || true
    done
    for pid in "${BG_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
  fi
  if (( status == 0 )); then
    rm -rf -- "$FIXTURE"
  else
    echo "FAIL: disposable fixture retained at $FIXTURE" >&2
  fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

wait_for_lock_held() {
  local lock_file="$1"
  local attempts=0
  while (( attempts < 50 )); do
    if [[ -e "$lock_file" ]] && ! ( exec 7>>"$lock_file" && flock -n 7 ); then
      return 0
    fi
    sleep 0.1
    attempts=$(( attempts + 1 ))
  done
  fail "timed out waiting for background lock on $lock_file"
}

export MAZEWALL_DISABLE_SYSTEMD_SLICE=1

MOCK_GRADLEW="$FIXTURE/mock-gradlew"
cat > "$MOCK_GRADLEW" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$ARGS_OUT"
exit 0
MOCK
chmod +x "$MOCK_GRADLEW"

# 1. Solo run: no throttle flags injected.
SLOTS_1="$FIXTURE/slots-1"
ARGS_1="$FIXTURE/args-1"
ARGS_OUT="$ARGS_1" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_1" \
  "$POLITE" :platform:test
printf '%s\n' :platform:test > "$FIXTURE/expected-1"
diff -u "$FIXTURE/expected-1" "$ARGS_1" || fail "case 1 (solo): unexpected gradle args"
echo "PASS: case 1 — solo run injects no throttle flags"

# 2. Concurrent run: slot-1 held -> injects --max-workers=2 and 1-fork properties.
SLOTS_2="$FIXTURE/slots-2"
mkdir -p "$SLOTS_2"
flock "$SLOTS_2/slot-1.lock" sleep 30 &
BG_PIDS+=("$!")
wait_for_lock_held "$SLOTS_2/slot-1.lock"

ARGS_2="$FIXTURE/args-2"
ARGS_OUT="$ARGS_2" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_2" \
  "$POLITE" :enforcer:test 2>"$FIXTURE/err-2"
printf '%s\n' \
  --max-workers=2 \
  -Pmazewall.test.maxParallelForks=1 \
  -Pmazewall.freshJvm.maxParallelForks=1 \
  :enforcer:test > "$FIXTURE/expected-2"
diff -u "$FIXTURE/expected-2" "$ARGS_2" || fail "case 2 (concurrent): unexpected gradle args"
grep -Fq 'concurrent: 2 active' "$FIXTURE/err-2" || fail "case 2 (concurrent): missing status line"
echo "PASS: case 2 — concurrent run throttles workers and test forks"

# 3. Caller override preservation: keeps explicit --max-workers and unit fork override.
ARGS_3="$FIXTURE/args-3"
ARGS_OUT="$ARGS_3" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_2" \
  "$POLITE" --max-workers=4 -Pmazewall.test.maxParallelForks=3 :enforcer:test 2>/dev/null
printf '%s\n' \
  -Pmazewall.freshJvm.maxParallelForks=1 \
  --max-workers=4 \
  -Pmazewall.test.maxParallelForks=3 \
  :enforcer:test > "$FIXTURE/expected-3"
diff -u "$FIXTURE/expected-3" "$ARGS_3" || fail "case 3 (override): unexpected gradle args"
echo "PASS: case 3 — caller worker and fork overrides are preserved"

# 4. Sub-build (-p build-logic) skips root fork properties.
ARGS_4="$FIXTURE/args-4"
ARGS_OUT="$ARGS_4" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_2" \
  "$POLITE" -p build-logic check 2>/dev/null
printf '%s\n' \
  --max-workers=2 \
  -p \
  build-logic \
  check > "$FIXTURE/expected-4"
diff -u "$FIXTURE/expected-4" "$ARGS_4" || fail "case 4 (subbuild): unexpected gradle args"
echo "PASS: case 4 — sub-build injects --max-workers but skips root fork properties"

# 5. Slot queueing and timeout with MAX_SLOTS=1.
SLOTS_5="$FIXTURE/slots-5"
mkdir -p "$SLOTS_5"
flock "$SLOTS_5/slot-1.lock" sleep 2 &
hold_pid="$!"
BG_PIDS+=("$hold_pid")
wait_for_lock_held "$SLOTS_5/slot-1.lock"

set +e
ARGS_OUT="$FIXTURE/args-5-timeout" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_LOCAL_BUILD_SLOTS=1 \
  MAZEWALL_POLITE_WAIT_TIMEOUT_S=1 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_5" \
  "$POLITE" :platform:test 2>"$FIXTURE/err-5-timeout"
timeout_rc=$?
set -e
(( timeout_rc != 0 )) || fail "case 5 (timeout): expected non-zero exit on slot timeout"
grep -Fq 'Timed out' "$FIXTURE/err-5-timeout" || fail "case 5 (timeout): missing timeout message"

ARGS_5="$FIXTURE/args-5"
ARGS_OUT="$ARGS_5" \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_LOCAL_BUILD_SLOTS=1 \
  MAZEWALL_POLITE_WAIT_TIMEOUT_S=10 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_5" \
  "$POLITE" :platform:test 2>"$FIXTURE/err-5-wait"
grep -Fq 'all 1 local build slot(s) busy; waiting' "$FIXTURE/err-5-wait" || fail "case 5 (wait): missing wait notice"
wait "$hold_pid" || true
echo "PASS: case 5 — slot queueing waits for free slot and fails closed on timeout"

# 6. FD-leak prevention: detached background daemon does NOT inherit slot lock FD 8.
SLOTS_6="$FIXTURE/slots-6"
DAEMON_MOCK="$FIXTURE/daemon-mock-gradlew"
cat > "$DAEMON_MOCK" <<'DMOCK'
#!/usr/bin/env bash
set -euo pipefail
sleep 20 </dev/null >/dev/null 2>&1 &
printf '%s\n' "$!" > "$DAEMON_PID_FILE"
exit 0
DMOCK
chmod +x "$DAEMON_MOCK"

DAEMON_PID_FILE="$FIXTURE/daemon.pid" \
  MAZEWALL_POLITE_GRADLEW="$DAEMON_MOCK" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_6" \
  "$POLITE" :platform:test
daemon_pid="$(cat "$FIXTURE/daemon.pid")"
BG_PIDS+=("$daemon_pid")
kill -0 "$daemon_pid" 2>/dev/null || fail "case 6 (fd-leak): test daemon exited prematurely"
flock -n "$SLOTS_6/slot-1.lock" true || fail "case 6 (fd-leak): slot-1.lock remained held by detached daemon PID $daemon_pid"
echo "PASS: case 6 — detached daemon does not inherit slot lock FD 8"

# Global git config for hook fixture repos.
cat > "$FIXTURE/global.gitconfig" <<'CONFIG'
[user]
    name = Hook Fixture
    email = hook-fixture@example.invalid
[commit]
    gpgsign = false
[core]
    hooksPath = /dev/null
CONFIG
export GIT_CONFIG_GLOBAL="$FIXTURE/global.gitconfig"
export GIT_CONFIG_NOSYSTEM=1

# 7. pre-commit delegates unitCheck through gradlew-polite while keeping docs-only direct.
REPO_7="$FIXTURE/precommit-repo"
mkdir -p "$REPO_7/hooks" "$REPO_7/scripts" "$REPO_7/docs"
cp "$CONFINED_BUILD_LANE" "$REPO_7/scripts/"
cp "$PRE_COMMIT" "$REPO_7/hooks/pre-commit"
chmod +x "$REPO_7/hooks/pre-commit"
cat > "$REPO_7/scripts/gradlew-polite" <<'MARKER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$POLITE_MARKER"
exit 0
MARKER
chmod +x "$REPO_7/scripts/gradlew-polite"
cat > "$REPO_7/gradlew" <<'DIRECT'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$DIRECT_MARKER"
exit 0
DIRECT
chmod +x "$REPO_7/gradlew"
printf 'include(":enforcer")\n' > "$REPO_7/settings.gradle.kts"
printf 'val a = 1\n' > "$REPO_7/A.kt"
git -C "$REPO_7" init -q --initial-branch=master
git -C "$REPO_7" add .
git -C "$REPO_7" commit -qm baseline

export POLITE_MARKER="$FIXTURE/polite-marker"
export DIRECT_MARKER="$FIXTURE/direct-marker"
export MAZEWALL_PRECOMMIT_HISTORY_FILE="$FIXTURE/precommit-history.tsv"

# 7a. Code commit delegates through scripts/gradlew-polite.
rm -f "$POLITE_MARKER" "$DIRECT_MARKER"
printf 'val a = 2\n' > "$REPO_7/A.kt"
git -C "$REPO_7" add A.kt
git -C "$REPO_7" -c core.hooksPath="$REPO_7/hooks" commit -qm "code change" > "$FIXTURE/pc-code.log" 2>&1
[[ -s "$POLITE_MARKER" ]] || fail "case 7a (pre-commit code): scripts/gradlew-polite was not called"
[[ ! -e "$DIRECT_MARKER" ]] || fail "case 7a (pre-commit code): ./gradlew was called directly instead of gradlew-polite"

# 7b. Docs-only commit calls ./gradlew directly.
rm -f "$POLITE_MARKER" "$DIRECT_MARKER"
printf 'doc note\n' > "$REPO_7/docs/note.md"
git -C "$REPO_7" add docs/note.md
git -C "$REPO_7" -c core.hooksPath="$REPO_7/hooks" commit -qm "doc change" > "$FIXTURE/pc-doc.log" 2>&1
[[ ! -e "$POLITE_MARKER" ]] || fail "case 7b (pre-commit docs): docs-only fast path should bypass gradlew-polite"
[[ -s "$DIRECT_MARKER" ]] || fail "case 7b (pre-commit docs): ./gradlew was not called on docs-only commit"
echo "PASS: case 7 — pre-commit delegates code builds to gradlew-polite and keeps docs-only direct"

# 8. pre-push serializes kernelCheck across two checkouts via host-wide kernel-check.lock and defaults to --max-workers=2.
RUNTIME_8="$FIXTURE/runtime-8"
mkdir -p "$RUNTIME_8"
TRACE_8="$FIXTURE/trace-8"
touch "$TRACE_8"

make_push_repo() {
  local label="$1"
  local repo="$FIXTURE/push-repo-${label}"
  local remote="$FIXTURE/push-remote-${label}.git"
  mkdir -p "$repo/hooks" "$repo/scripts"
  cp "$CONFINED_BUILD_LANE" "$repo/scripts/"
  cp "$PRE_PUSH" "$repo/hooks/pre-push"
  chmod +x "$repo/hooks/pre-push"
  printf 'include(":enforcer")\n' > "$repo/settings.gradle.kts"
  cat > "$repo/gradlew" <<PUSHGRADLE
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$@" > "$FIXTURE/push-args-${label}"
printf 'START ${label}\n' >> "$TRACE_8"
sleep 1
printf 'END ${label}\n' >> "$TRACE_8"
exit 0
PUSHGRADLE
  chmod +x "$repo/gradlew"
  printf 'val init = 1\n' > "$repo/App.kt"
  git -C "$repo" init -q --initial-branch=master
  git -C "$repo" add .
  git -C "$repo" commit -qm baseline
  git init -q --bare "$remote"
  git -C "$repo" remote add origin "$remote"
  git -C "$repo" push -q origin master
  printf 'val init = 2\n' > "$repo/App.kt"
  git -C "$repo" add App.kt
  git -C "$repo" commit -qm "change ${label}"
}

make_push_repo A
make_push_repo B

XDG_RUNTIME_DIR="$RUNTIME_8" \
  MAZEWALL_PREPUSH_HISTORY_FILE="$FIXTURE/prepush-history-A.tsv" \
  git -C "$FIXTURE/push-repo-A" -c core.hooksPath="$FIXTURE/push-repo-A/hooks" push origin master > "$FIXTURE/push-A.log" 2>&1 &
pid_a="$!"
XDG_RUNTIME_DIR="$RUNTIME_8" \
  MAZEWALL_PREPUSH_HISTORY_FILE="$FIXTURE/prepush-history-B.tsv" \
  git -C "$FIXTURE/push-repo-B" -c core.hooksPath="$FIXTURE/push-repo-B/hooks" push origin master > "$FIXTURE/push-B.log" 2>&1 &
pid_b="$!"
wait "$pid_a" || fail "case 8 (pre-push A): push failed"
wait "$pid_b" || fail "case 8 (pre-push B): push failed"

grep -qx -- '--max-workers=2' "$FIXTURE/push-args-A" || fail "case 8 (pre-push A): missing default --max-workers=2"
grep -qx -- '--max-workers=2' "$FIXTURE/push-args-B" || fail "case 8 (pre-push B): missing default --max-workers=2"

trace_joined="$(paste -sd ',' "$TRACE_8")"
if [[ "$trace_joined" != "START A,END A,START B,END B" && "$trace_joined" != "START B,END B,START A,END A" ]]; then
  fail "case 8 (kernel-check.lock): overlapping kernelCheck execution detected: $trace_joined"
fi
echo "PASS: case 8 — pre-push defaults to --max-workers=2 and serializes kernelCheck ($trace_joined)"

# 9. MAZEWALL_POLITE_NO_PRIORITY=1 skips systemd-run/nice/ionice while holding slot FD 8 and throttling siblings.
BIN_9="$FIXTURE/bin-9"
WRAPPER_LOG_9="$FIXTURE/wrapper-9.log"
SLOTS_9="$FIXTURE/slots-9"
mkdir -p "$BIN_9" "$SLOTS_9"
: > "$WRAPPER_LOG_9"
for tool in systemd-run nice ionice; do
  cat > "$BIN_9/$tool" <<WRAP
#!/usr/bin/env bash
printf '%s\n' "$tool" >> "$WRAPPER_LOG_9"
exit 99
WRAP
  chmod +x "$BIN_9/$tool"
done

HOLD_READY_9="$FIXTURE/hold-9.ready"
HOLD_RELEASE_9="$FIXTURE/hold-9.release"
HOLD_GRADLEW_9="$FIXTURE/hold-gradlew-9"
cat > "$HOLD_GRADLEW_9" <<'HOLDMOCK'
#!/usr/bin/env bash
set -euo pipefail
: > "$HOLD_READY_9"
while [[ ! -e "$HOLD_RELEASE_9" ]]; do
  sleep 0.05
done
exit 0
HOLDMOCK
chmod +x "$HOLD_GRADLEW_9"

HOLD_READY_9="$HOLD_READY_9" \
  HOLD_RELEASE_9="$HOLD_RELEASE_9" \
  PATH="$BIN_9:$PATH" \
  MAZEWALL_DISABLE_SYSTEMD_SLICE=0 \
  MAZEWALL_POLITE_NO_PRIORITY=1 \
  MAZEWALL_POLITE_GRADLEW="$HOLD_GRADLEW_9" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_9" \
  "$POLITE" :platform:test > "$FIXTURE/hold-9.out" 2>"$FIXTURE/hold-9.err" &
hold_9_pid="$!"
BG_PIDS+=("$hold_9_pid")

wait_9_attempts=0
while [[ ! -e "$HOLD_READY_9" ]] && (( wait_9_attempts < 50 )); do
  sleep 0.1
  wait_9_attempts=$(( wait_9_attempts + 1 ))
done
[[ -e "$HOLD_READY_9" ]] || fail "case 9: timed out waiting for no-priority gradlew-polite child"
[[ ! -s "$WRAPPER_LOG_9" ]] || fail "case 9: priority wrapper invoked under MAZEWALL_POLITE_NO_PRIORITY=1: $(tr '\n' ' ' < "$WRAPPER_LOG_9")"

ARGS_9="$FIXTURE/args-9"
ARGS_OUT="$ARGS_9" \
  MAZEWALL_POLITE_NO_PRIORITY=1 \
  MAZEWALL_POLITE_GRADLEW="$MOCK_GRADLEW" \
  MAZEWALL_POLITE_CPUS=12 \
  MAZEWALL_BUILD_SLOTS_DIR="$SLOTS_9" \
  "$POLITE" :enforcer:test 2>"$FIXTURE/err-9"
printf '%s\n' \
  --max-workers=2 \
  -Pmazewall.test.maxParallelForks=1 \
  -Pmazewall.freshJvm.maxParallelForks=1 \
  :enforcer:test > "$FIXTURE/expected-9"
diff -u "$FIXTURE/expected-9" "$ARGS_9" || fail "case 9 (sibling throttle): unexpected gradle args"
grep -Fq 'concurrent: 2 active' "$FIXTURE/err-9" || fail "case 9 (sibling throttle): missing concurrent status line"

: > "$HOLD_RELEASE_9"
wait "$hold_9_pid" || fail "case 9: holder exited non-zero"
echo "PASS: case 9 — MAZEWALL_POLITE_NO_PRIORITY=1 skips priority wrappers while holding a build slot"

# 10. pre-push invokes gradlew-polite with MAZEWALL_POLITE_NO_PRIORITY=1 and --no-daemon.
REPO_10="$FIXTURE/push-repo-10"
REMOTE_10="$FIXTURE/push-remote-10.git"
mkdir -p "$REPO_10/hooks" "$REPO_10/scripts"
cp "$CONFINED_BUILD_LANE" "$REPO_10/scripts/"
cp "$PRE_PUSH" "$REPO_10/hooks/pre-push"
chmod +x "$REPO_10/hooks/pre-push"
printf 'include(":enforcer")\n' > "$REPO_10/settings.gradle.kts"
cat > "$REPO_10/scripts/gradlew-polite" <<'POLITEMARKER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${MAZEWALL_POLITE_NO_PRIORITY:-<unset>}" > "$NO_PRIORITY_OUT_10"
printf '%s\n' "$@" > "$ARGS_OUT_10"
exit 0
POLITEMARKER
chmod +x "$REPO_10/scripts/gradlew-polite"
printf 'val init = 1\n' > "$REPO_10/App.kt"
git -C "$REPO_10" init -q --initial-branch=master
git -C "$REPO_10" add .
git -C "$REPO_10" commit -qm baseline
git init -q --bare "$REMOTE_10"
git -C "$REPO_10" remote add origin "$REMOTE_10"
git -C "$REPO_10" push -q origin master
printf 'val init = 2\n' > "$REPO_10/App.kt"
git -C "$REPO_10" add App.kt
git -C "$REPO_10" commit -qm "change 10"

NO_PRIORITY_OUT_10="$FIXTURE/no-priority-10" \
  ARGS_OUT_10="$FIXTURE/push-args-10" \
  XDG_RUNTIME_DIR="$FIXTURE/runtime-10" \
  MAZEWALL_PREPUSH_HISTORY_FILE="$FIXTURE/prepush-history-10.tsv" \
  git -C "$REPO_10" -c core.hooksPath="$REPO_10/hooks" push origin master > "$FIXTURE/push-10.log" 2>&1 \
  || fail "case 10 (pre-push gradlew-polite): push failed"
[[ "$(cat "$FIXTURE/no-priority-10")" == "1" ]] || fail "case 10: pre-push did not pass MAZEWALL_POLITE_NO_PRIORITY=1"
grep -qx -- '--no-daemon' "$FIXTURE/push-args-10" || fail "case 10: pre-push did not pass --no-daemon"
echo "PASS: case 10 — pre-push invokes gradlew-polite with MAZEWALL_POLITE_NO_PRIORITY=1 and --no-daemon"
