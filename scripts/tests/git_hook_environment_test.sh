#!/usr/bin/env bash
# Run under the fleet verification.lock when used in a shared verification fleet.
# Removing the full build gate or Gradle isolation must fail this real-Git regression.
# Clearing Git-local context before audits must fail the alternate-index case.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
HOOK="$SCRIPT_DIR/../hooks/pre-commit"
PRE_PUSH_HOOK="$SCRIPT_DIR/../hooks/pre-push"
CONFINED_BUILD_LANE="$SCRIPT_DIR/../confined_build_lane.sh"
# The test itself may be invoked from a hook. Never let that context reach fixtures.
GIT_LOCAL_NAMES=$(git rev-parse --local-env-vars)
for name in $GIT_LOCAL_NAMES; do
  unset "$name"
done

FIXTURE=$(mktemp -d /tmp/mazewall-git-hook-environment.XXXXXX)
cleanup() {
  local status=$?
  if (( status == 0 )); then
    rm -rf -- "$FIXTURE"
  else
    echo "FAIL: disposable fixture retained at $FIXTURE" >&2
  fi
}
trap cleanup EXIT

# Per-command global identity/config; never write operator or real repo config.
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
export HOOK_ENV_SENTINEL=preserve-nonlocal-environment
export MAZEWALL_PRECOMMIT_HISTORY_FILE="$FIXTURE/default-precommit-history.tsv"

fail() { echo "FAIL: $*" >&2; exit 1; }

run_case() {
  local label=$1 portal=$2 gradle_status=$3 audit=$4
  local case_dir="$FIXTURE/$label" status
  local default_index alternate_index=''
  local -a commit_env=()
  mkdir -p "$case_dir/hooks"
  git init -q --initial-branch=main "$case_dir/original"
  printf 'baseline\n' > "$case_dir/original/baseline.txt"
  git -C "$case_dir/original" add baseline.txt
  git -C "$case_dir/original" commit -q -m baseline
  git -C "$case_dir/original" worktree add -q -b hook-task "$case_dir/worktree"
  mkdir -p "$case_dir/worktree/scripts"
  cp "$CONFINED_BUILD_LANE" "$case_dir/worktree/scripts/"
  git init -q --initial-branch=main "$case_dir/foreign"
  printf 'foreign baseline\n' > "$case_dir/foreign/baseline.txt"
  git -C "$case_dir/foreign" add baseline.txt
  git -C "$case_dir/foreign" commit -q -m baseline

  cp "$HOOK" "$case_dir/hooks/actual-pre-commit"
  chmod +x "$case_dir/hooks/actual-pre-commit"
  cat > "$case_dir/hooks/pre-commit" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
snapshot() {
  git rev-parse HEAD
  git for-each-ref --format='%(refname) %(objectname)'
  git ls-files --stage
  sha256sum "$(git rev-parse --git-path index)"
  git config --local --list
  if [[ -n $ALTERNATE_INDEX ]]; then
    test "$GIT_INDEX_FILE" = "$ALTERNATE_INDEX"
    GIT_INDEX_FILE="$DEFAULT_INDEX" git ls-files --stage
    sha256sum "$DEFAULT_INDEX"
  fi
}
# These are genuinely exported by Git for a linked-worktree commit, not simulated.
test -n "${GIT_DIR:-}" && test -n "${GIT_INDEX_FILE:-}"
git rev-parse --local-env-vars > "$CASE_DIR/local-names"
for name in $(cat "$CASE_DIR/local-names"); do
  if [[ -v $name ]]; then printf '%s\n' "$name"; fi
done > "$CASE_DIR/hook-exported-names"
snapshot > "$CASE_DIR/before"
set +e
"$CASE_DIR/hooks/actual-pre-commit" > "$CASE_DIR/hook.log" 2>&1
status=$?
set -e
printf '%s\n' "$status" > "$CASE_DIR/hook-status"
snapshot > "$CASE_DIR/after"
if ! diff -u "$CASE_DIR/before" "$CASE_DIR/after"; then
  echo 'FAIL: Gradle foreign Git operations mutated original HEAD/refs/index/config' >&2
  exit 92
fi
exit "$status"
WRAPPER
  chmod +x "$case_dir/hooks/pre-commit"

  cat > "$case_dir/worktree/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$CASE_DIR/gradle-args"
test "${HOOK_ENV_SENTINEL:-}" = preserve-nonlocal-environment
# Capture names only, never operator environment values.
for name in $(cat "$CASE_DIR/local-names"); do
  if [[ -v $name ]]; then printf '%s\n' "$name"; fi
done > "$CASE_DIR/gradle-local-names"
# Deliberately use ordinary foreign-repo Git operations without sanitizing here.
# An unfixed actual hook redirects these to the disposable original repository.
git -C "$FOREIGN_REPO" config --local user.name 'Foreign Fixture'
git -C "$FOREIGN_REPO" config --local user.email foreign-fixture@example.invalid
printf 'foreign payload\n' > "$FOREIGN_REPO/foreign.txt"
git -C "$FOREIGN_REPO" add foreign.txt
git -C "$FOREIGN_REPO" -c core.hooksPath=/dev/null commit -q -m foreign-operation
git -C "$FOREIGN_REPO" update-ref refs/fixture/foreign HEAD
git -C "$FOREIGN_REPO" config --local core.bare true
printf 'foreign operations completed\n' > "$CASE_DIR/foreign-done"
if (( GRADLE_STATUS != 0 )); then echo 'fixture verification FAILED requested Gradle failure'; fi
exit "$GRADLE_STATUS"
GRADLE
  chmod +x "$case_dir/worktree/gradlew"
  if [[ $portal == included ]]; then
    printf 'include(":portals:runtime")\n' > "$case_dir/worktree/settings.gradle.kts"
  else
    printf '// runtime intentionally excluded in fixture\n' > "$case_dir/worktree/settings.gradle.kts"
  fi
  if [[ $audit == reject ]]; then
    printf 'val unsafe = sun.misc.Unsafe\n' > "$case_dir/worktree/Rejected.kt"
  elif [[ $audit == alternate-reject ]]; then
    printf 'val safe = 1\n' > "$case_dir/worktree/Rejected.kt"
  else
    printf 'val safe = 1\n' > "$case_dir/worktree/Safe.kt"
  fi
  git -C "$case_dir/worktree" add .
  default_index=$(git -C "$case_dir/worktree" rev-parse --path-format=absolute --git-path index)
  if [[ $audit == alternate-reject ]]; then
    alternate_index="$case_dir/alternate.index"
    cp "$default_index" "$alternate_index"
    printf 'val unsafe = sun.misc.Unsafe\n' > "$case_dir/worktree/Rejected.kt"
    GIT_INDEX_FILE="$alternate_index" git -C "$case_dir/worktree" add Rejected.kt
    # Keep the worktree/default index safe; only the explicit index is forbidden.
    printf 'val safe = 1\n' > "$case_dir/worktree/Rejected.kt"
    [[ $(git -C "$case_dir/worktree" show :Rejected.kt) == 'val safe = 1' ]] || fail 'default index is not safe'
    [[ $(GIT_INDEX_FILE="$alternate_index" git -C "$case_dir/worktree" show :Rejected.kt) == 'val unsafe = sun.misc.Unsafe' ]] || fail 'alternate index lacks forbidden staged content'
    # Prime Git's cache-tree extension before the byte-preservation snapshot;
    # otherwise commit itself writes this metadata before invoking pre-commit.
    GIT_INDEX_FILE="$alternate_index" git -C "$case_dir/worktree" write-tree > /dev/null
    sha256sum "$default_index" "$alternate_index" > "$case_dir/indexes-before-commit"
    commit_env+=("GIT_INDEX_FILE=$alternate_index")
  fi
  git -C "$case_dir/worktree" rev-parse HEAD > "$case_dir/original-head"
  export CASE_DIR="$case_dir" FOREIGN_REPO="$case_dir/foreign" GRADLE_STATUS="$gradle_status"
  export DEFAULT_INDEX="$default_index" ALTERNATE_INDEX="$alternate_index"
  set +e
  env "${commit_env[@]}" git -C "$case_dir/worktree" -c core.hooksPath="$case_dir/hooks" commit -m "$label" > "$case_dir/commit.log" 2>&1
  status=$?
  set -e
  if ! cmp -s "$case_dir/before" "$case_dir/after"; then
    cat "$case_dir/commit.log" >&2
    fail "$label: original repository changed during hook"
  fi
  grep -qx GIT_DIR "$case_dir/hook-exported-names" || fail 'missing real Git worktree context'
  grep -qx GIT_INDEX_FILE "$case_dir/hook-exported-names" || fail 'missing real Git index context'

  if [[ $audit == reject || $audit == alternate-reject ]]; then
    [[ $status == 1 && $(cat "$case_dir/hook-status") == 1 ]] || fail 'audit rejection did not abort commit'
    grep -q 'ERROR: Security violation in Rejected.kt' "$case_dir/hook.log" || fail 'audit lost staged Git context'
    [[ ! -e $case_dir/gradle-args ]] || fail 'Gradle ran despite audit rejection'
    [[ $(git -C "$case_dir/worktree" rev-parse HEAD) == "$(cat "$case_dir/original-head")" ]] || fail 'audit rejection advanced original HEAD'
    if [[ $audit == alternate-reject ]]; then
      sha256sum "$default_index" "$alternate_index" > "$case_dir/indexes-after-commit"
      diff -u "$case_dir/indexes-before-commit" "$case_dir/indexes-after-commit" || fail 'audit rejection changed default or alternate index'
      echo "PASS: $label — explicit alternate-index audit rejects before Gradle; both indexes and original state intact"
      return
    fi
    echo "PASS: $label — staged audit rejects before Gradle; original state intact"
    return
  fi

  [[ -f $case_dir/foreign-done ]] || fail 'foreign operations did not complete'
  [[ ! -s $case_dir/gradle-local-names ]] || fail 'Git-local variables reached Gradle'
  [[ $(git --git-dir="$case_dir/foreign/.git" show HEAD:foreign.txt) == 'foreign payload' ]] || fail 'foreign commit missing'
  [[ $(git --git-dir="$case_dir/foreign/.git" rev-parse refs/fixture/foreign) == "$(git --git-dir="$case_dir/foreign/.git" rev-parse HEAD)" ]] || fail 'foreign ref missing'
  [[ $(git --git-dir="$case_dir/foreign/.git" config --local user.name) == 'Foreign Fixture' ]] || fail 'foreign identity not updated'
  [[ $(git --git-dir="$case_dir/foreign/.git" config --local core.bare) == true ]] || fail 'foreign config not updated'
  printf 'unitCheck\n' > "$case_dir/expected-args"
  if [[ $portal != included ]]; then
    grep -q 'GATE DEGRADED' "$case_dir/hook.log" || fail 'excluded portal gate was silent'
  fi
  printf '%s\n' --build-cache --configuration-cache >> "$case_dir/expected-args"
  diff -u "$case_dir/expected-args" "$case_dir/gradle-args" || fail 'gate argument selection changed'
  if (( gradle_status == 0 )); then
    [[ $status == 0 && $(cat "$case_dir/hook-status") == 0 ]] || fail 'successful gate aborted commit'
    [[ $(git -C "$case_dir/worktree" rev-parse HEAD^) == "$(cat "$case_dir/original-head")" ]] || fail 'original commit parent changed'
    [[ $(git -C "$case_dir/worktree" status --porcelain) == '' ]] || fail 'original commit index not clean'
  else
    [[ $status == 1 && $(cat "$case_dir/hook-status") == 1 ]] || fail 'Gradle failure did not abort commit with existing hook status 1'
    grep -q 'ERROR: Fast Gradle unitCheck failed. Commit aborted.' "$case_dir/hook.log" || fail 'Gradle verification failure diagnostic missing'
    [[ $(git -C "$case_dir/worktree" rev-parse HEAD) == "$(cat "$case_dir/original-head")" ]] || fail 'failed gate advanced original HEAD'
  fi
  echo "PASS: $label — real worktree exports isolated; foreign Git only; gate arguments/status preserved"
}

run_audit_v2_cases() {
  local case_dir="$FIXTURE/audit-v2"
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf 'val safe = 1\n' > "$case_dir/repo/Safe File.kt"
  printf '// placeholder\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
touch gradle-invoked
printf '%s\n' "$@" > gradle-args
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  git -C "$case_dir/repo" add -- 'Safe File.kt' settings.gradle.kts gradlew scripts/confined_build_lane.sh
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm baseline

  cp "$HOOK" "$case_dir/hooks/pre-commit"
  chmod +x "$case_dir/hooks/pre-commit"

  local_commit() {
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "$1" > "$case_dir/commit.log" 2>&1
  }

  # Staged safe content passes audit and invokes full build even when unstaged worktree has forbidden pattern.
  printf 'val safe = 2\n' > "$case_dir/repo/Safe File.kt"
  git -C "$case_dir/repo" add -- 'Safe File.kt'
  printf 'val forbidden = sun.misc.Unsafe\n' > "$case_dir/repo/Safe File.kt"
  local_commit 'safe staged source with spaces'
  test -e "$case_dir/repo/gradle-invoked"
  rm -f "$case_dir/repo/gradle-invoked" "$case_dir/repo/gradle-args"
  git -C "$case_dir/repo" checkout -- 'Safe File.kt'

  # Rename with equal occurrence count is permitted (no net-new forbidden usage).
  printf 'val existing = sun.misc.Unsafe\n' > "$case_dir/repo/Old Name.kt"
  for i in {1..20}; do printf '// stable line %s\n' "$i"; done >> "$case_dir/repo/Old Name.kt"
  git -C "$case_dir/repo" add -- 'Old Name.kt'
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm 'existing usage baseline'
  git -C "$case_dir/repo" mv -- 'Old Name.kt' 'New Name.kt'
  local_commit 'rename without new usage'
  test -e "$case_dir/repo/gradle-invoked"
  rm -f "$case_dir/repo/gradle-invoked" "$case_dir/repo/gradle-args"

  # Rename non-source into .java adds net-new forbidden usage and aborts before Gradle.
  printf 'val existing = sun.misc.Unsafe\n' > "$case_dir/repo/Notes.txt"
  git -C "$case_dir/repo" add -- 'Notes.txt'
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm 'non-source baseline'
  git -C "$case_dir/repo" mv -- 'Notes.txt' 'Notes.java'
  if local_commit 'rename non-source into source'; then
    fail 'Staged security violation accepted in a new source file'
  fi
  test ! -e "$case_dir/repo/gradle-invoked"
  grep -Fq 'Security violation in Notes.java' "$case_dir/commit.log"
  git -C "$case_dir/repo" mv -- 'Notes.java' 'Notes.txt'

  # Rename with net-new occurrence aborts before Gradle with exact count diagnostic.
  git -C "$case_dir/repo" mv -- 'New Name.kt' 'Other Name.kt'
  printf 'val additional = sun.misc.Unsafe\n' >> "$case_dir/repo/Other Name.kt"
  git -C "$case_dir/repo" add -- 'Other Name.kt'
  if local_commit 'rename with new usage'; then
    fail 'Staged security violation accepted during rename'
  fi
  test ! -e "$case_dir/repo/gradle-invoked"
  grep -Fq 'Security violation in Other Name.kt' "$case_dir/commit.log"
  grep -Fq 'Staged occurrences: 2, HEAD occurrences: 1' "$case_dir/commit.log"

  # Net-new forbidden SECCOMP_FILTER_FLAG_SPEC_ALLOW and combined TSYNC+NEW_LISTENER abort before Gradle.
  for bad_flag in "SECCOMP_FILTER_FLAG_SPEC_ALLOW" "SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_NEW_LISTENER"; do
    printf 'val f = %s\n' "$bad_flag" > "$case_dir/repo/BadFlag.kt"
    git -C "$case_dir/repo" add -- BadFlag.kt
    rm -f "$case_dir/repo/gradle-invoked"
    if local_commit "reject $bad_flag"; then
      fail "Staged forbidden seccomp flag accepted: $bad_flag"
    fi
    test ! -e "$case_dir/repo/gradle-invoked"
    grep -Fq 'Security violation in BadFlag.kt' "$case_dir/commit.log"
    git -C "$case_dir/repo" reset -q HEAD -- BadFlag.kt
    rm -f "$case_dir/repo/BadFlag.kt"
  done

  echo "PASS: audit-v2 — spaces in filenames, renames, seccomp flags, and net-new occurrence enforcement before Gradle"
}

run_fixture_identity_cases() {
  local case_dir="$FIXTURE/fixture-identity" status
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf '// baseline\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
touch "$CASE_DIR/gradle-invoked"
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  git -C "$case_dir/repo" add -- settings.gradle.kts gradlew scripts/confined_build_lane.sh
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm baseline

  cp "$HOOK" "$case_dir/hooks/pre-commit"
  chmod +x "$case_dir/hooks/pre-commit"
  export CASE_DIR="$case_dir"

  printf 'val safe = 1\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add -- Safe.kt

  for bad_env in "GIT_AUTHOR_NAME=Tier E Fixture" "GIT_AUTHOR_EMAIL=tier-e-test@example.invalid" "GIT_COMMITTER_NAME=Test User"; do
    rm -f "$case_dir/gradle-invoked"
    set +e
    env "$bad_env" git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "reject $bad_env" > "$case_dir/commit.log" 2>&1
    status=$?
    set -e
    [[ $status == 1 ]] || fail "fixture identity guard allowed $bad_env"
    [[ ! -e $case_dir/gradle-invoked ]] || fail "Gradle ran despite fixture identity ($bad_env)"
    grep -Fq 'Refusing commit with test fixture Git identity' "$case_dir/commit.log" || fail "missing fixture identity diagnostic for $bad_env"
  done

  rm -f "$case_dir/gradle-invoked"
  git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "allow normal identity" > "$case_dir/commit.log" 2>&1
  [[ -e $case_dir/gradle-invoked ]] || fail "Hook Fixture identity was rejected by fixture identity guard"
  echo "PASS: fixture-identity — Tier E Fixture / Test User rejected before Gradle; Hook Fixture permitted"
}

run_banned_path_cases() {
  local case_dir="$FIXTURE/banned-paths" status
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf '// baseline\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
touch "$CASE_DIR/gradle-invoked"
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  git -C "$case_dir/repo" add -- settings.gradle.kts gradlew scripts/confined_build_lane.sh
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm baseline

  cp "$HOOK" "$case_dir/hooks/pre-commit"
  chmod +x "$case_dir/hooks/pre-commit"
  export CASE_DIR="$case_dir"

  for bad_path in ".claude/session.json" ".codex/agents/sub.toml" "docs/internals/evidence/old.md" "presentation-output/slide.html"; do
    mkdir -p "$case_dir/repo/$(dirname "$bad_path")"
    printf 'banned\n' > "$case_dir/repo/$bad_path"
    git -C "$case_dir/repo" add -- "$bad_path"
    rm -f "$case_dir/gradle-invoked"
    set +e
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "reject $bad_path" > "$case_dir/commit.log" 2>&1
    status=$?
    set -e
    [[ $status == 1 ]] || fail "banned-path guard allowed $bad_path"
    [[ ! -e $case_dir/gradle-invoked ]] || fail "Gradle ran despite banned path ($bad_path)"
    grep -Fq 'Refusing commit with banned local/agent or retired artifact path' "$case_dir/commit.log" || fail "missing banned-path diagnostic for $bad_path"
    git -C "$case_dir/repo" reset -q HEAD -- "$bad_path"
  done

  mkdir -p "$case_dir/repo/.codex/rules"
  printf 'allow rule\n' > "$case_dir/repo/.codex/rules/jbcontext.rules"
  git -C "$case_dir/repo" add -- .codex/rules/jbcontext.rules
  rm -f "$case_dir/gradle-invoked"
  git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "allow .codex/rules" > "$case_dir/commit.log" 2>&1
  [[ -e $case_dir/gradle-invoked ]] || fail ".codex/rules/jbcontext.rules was rejected by banned-path guard"
  echo "PASS: banned-paths — .claude/.codex-agents/evidence/presentation-output rejected; .codex/rules permitted"
}

run_confined_case() {
  local label=$1 mode=$2 runner_status=$3
  local case_dir="$FIXTURE/$label" status
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts" "$case_dir/repo/infra/dev" "$case_dir/repo/gradle/wrapper" "$case_dir/bin"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf 'baseline\n' > "$case_dir/repo/baseline.txt"
  printf 'include(":enforcer")\ninclude(":portals:runtime")\n' > "$case_dir/repo/settings.gradle.kts"
  printf 'distributionUrl=https://example.invalid/gradle.zip\n' > "$case_dir/repo/gradle/wrapper/gradle-wrapper.properties"
  printf 'FROM scratch\n' > "$case_dir/repo/infra/dev/Containerfile"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$CASE_DIR/gradle-args"
mkdir -p enforcer/build/confined-lane
printf 'fp-1\n' > enforcer/build/confined-lane/fingerprint.txt
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"

  if [[ $mode == docker-skip || $mode == docker-force-fresh ]]; then
    mkdir -p "$case_dir/repo/enforcer/build/confined-lane"
    printf 'fp-1\n' > "$case_dir/repo/enforcer/build/confined-lane/last-success.txt"
  fi

  if [[ $mode == docker || $mode == docker-skip || $mode == docker-force-fresh ]]; then
    local csha
    csha=$(sha256sum "$case_dir/repo/infra/dev/Containerfile" | cut -d' ' -f1)
    cat > "$case_dir/bin/docker" <<DOCKER
#!/usr/bin/env bash
set -euo pipefail
case "\$*" in
  *" info "*) printf '["name=seccomp,profile=builtin"]\n' ;;
  *"dev.mazewall.containerfile.sha256"*) printf '%s\n' "$csha" ;;
  *"{{.Id}}"*) printf 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' ;;
  *) echo "unexpected docker invocation: \$*" >&2; exit 99 ;;
esac
DOCKER
    chmod +x "$case_dir/bin/docker"
    cat > "$case_dir/repo/scripts/run_confined_helper_tests.sh" <<'RUNNER'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$CASE_DIR/confined-args"
for name in $(git rev-parse --local-env-vars); do
  if [[ -v $name ]]; then printf '%s\n' "$name"; fi
done > "$CASE_DIR/confined-local-names"
if (( RUNNER_STATUS != 0 )); then echo 'mock confined runner failure'; fi
exit "$RUNNER_STATUS"
RUNNER
    chmod +x "$case_dir/repo/scripts/run_confined_helper_tests.sh"
  fi

  git -C "$case_dir/repo" add .
  git -C "$case_dir/repo" commit -q -m baseline
  git init -q --bare "$case_dir/remote.git"
  cp "$PRE_PUSH_HOOK" "$case_dir/hooks/pre-push"
  chmod +x "$case_dir/hooks/pre-push"
  git -C "$case_dir/repo" rev-parse HEAD > "$case_dir/original-head"

  export CASE_DIR="$case_dir" RUNNER_STATUS="$runner_status"
  local test_path="$PATH" sock_env=()
  if [[ $mode == docker || $mode == docker-skip || $mode == docker-force-fresh ]]; then
    test_path="$case_dir/bin:$PATH"
    python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(sys.argv[1])' "$case_dir/mock-docker.sock"
    sock_env=("MAZEWALL_DOCKER_SOCK=$case_dir/mock-docker.sock")
  fi
  set +e
  if [[ $mode == docker-force-fresh ]]; then
    env "${sock_env[@]}" PATH="$test_path" XDG_CACHE_HOME="$case_dir/cache" MAZEWALL_BUILD_SLOTS_DIR="$case_dir/slots" MAZEWALL_FRESH_KERNEL_EVIDENCE=true \
      git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" main > "$case_dir/commit.log" 2>&1
  else
    env "${sock_env[@]}" PATH="$test_path" XDG_CACHE_HOME="$case_dir/cache" MAZEWALL_BUILD_SLOTS_DIR="$case_dir/slots" \
      git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" main > "$case_dir/commit.log" 2>&1
  fi
  status=$?
  set -e

  printf '%s\n' kernelCheck verifyGradleReproducibility -PmazewallKernelLane=BASELINE :enforcer:confinedLaneFingerprint --max-workers=2 --build-cache --configuration-cache --no-daemon > "$case_dir/expected-args"
  diff -u "$case_dir/expected-args" "$case_dir/gradle-args" || fail "$label: expected BASELINE gradle args"

  if [[ $mode == unavailable ]]; then
    [[ $status == 0 ]] || fail "$label: push should succeed when confined lane is unavailable"
    grep -q 'GATE DEGRADED: Skipping CONFINED kernel lane' "$case_dir/commit.log" || fail "$label: missing explicit GATE DEGRADED notice"
    echo "PASS: $label — BASELINE kernelCheck + explicit GATE DEGRADED skip when confined lane unavailable"
    return
  fi

  if [[ $mode == docker-skip ]]; then
    [[ $status == 0 ]] || fail "$label: skipped confined lane aborted push"
    [[ ! -e $case_dir/confined-args ]] || fail "$label: confined runner ran despite matching fingerprint"
    grep -q 'CONFINED kernel lane up-to-date' "$case_dir/commit.log" || fail "$label: missing up-to-date skip message"
    echo "PASS: $label — BASELINE kernelCheck + unchanged CONFINED container lane skipped cleanly"
    return
  fi

  [[ -f $case_dir/confined-args ]] || fail "$label: confined runner was not invoked"
  [[ ! -s $case_dir/confined-local-names ]] || fail "$label: Git-local variables reached confined runner"
  grep -qx -- '--image' "$case_dir/confined-args" || fail "$label: missing --image flag"
  grep -qx -- '--gradle-home' "$case_dir/confined-args" || fail "$label: missing --gradle-home flag"
  if (( runner_status == 0 )); then
    [[ $status == 0 ]] || fail "$label: successful confined lane aborted push"
    diff -u "$case_dir/repo/enforcer/build/confined-lane/fingerprint.txt" "$case_dir/repo/enforcer/build/confined-lane/last-success.txt" \
      || fail "$label: last-success.txt did not record matching fingerprint"
    echo "PASS: $label — BASELINE kernelCheck + CONFINED container lane succeeded with sanitized Git env"
  else
    [[ $status == 1 ]] || fail "$label: failed confined lane did not abort push"
    [[ ! -e $case_dir/repo/enforcer/build/confined-lane/last-success.txt ]] || fail "$label: failed confined lane left last-success.txt behind"
    grep -Fq 'ERROR: CONFINED kernel lane failed. Push aborted.' "$case_dir/commit.log" || fail 'missing confined lane failure diagnostic'
    local checkout_key expected_fail_log
    checkout_key=$(printf '%s' "$case_dir/repo" | sha256sum | cut -c1-12)
    expected_fail_log="${XDG_RUNTIME_DIR:-/tmp}/mazewall-hooks-$(id -u)/${checkout_key}/prepush-confined-last-fail.log"
    grep -Fq "preserved at $expected_fail_log" "$case_dir/commit.log" || fail 'missing preserved confined failure log path'
    [[ -s "$expected_fail_log" ]] || fail 'preserved confined failure log missing or empty'
    grep -Fq 'mock confined runner failure' "$expected_fail_log" || fail 'preserved confined failure log missing failure output'
    echo "PASS: $label — failed CONFINED container lane aborted push cleanly"
  fi
}

run_conditional_build_ci_cases() {
  local case_dir="$FIXTURE/conditional-build-ci" status
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts" "$case_dir/repo/build-logic" "$case_dir/repo/tools/ci" "$case_dir/repo/.github/workflows"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf '// placeholder\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$CASE_DIR/gradlew-invocations"
if [[ "$*" == *"-p build-logic"* && "${FAIL_BUILD_LOGIC:-0}" == "1" ]]; then
  echo "mock build-logic failure" >&2
  exit 1
fi
if [[ "$*" == *"-p tools/ci"* && "${FAIL_TOOLS_CI:-0}" == "1" ]]; then
  echo "mock tools/ci failure" >&2
  exit 1
fi
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  printf 'val base = 1\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add -- settings.gradle.kts gradlew scripts/confined_build_lane.sh Safe.kt
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm baseline

  cp "$HOOK" "$case_dir/hooks/pre-commit"
  chmod +x "$case_dir/hooks/pre-commit"
  export CASE_DIR="$case_dir"

  # 1. Normal library change invokes only root gradlew (zero overhead).
  rm -f "$case_dir/gradlew-invocations"
  printf 'val base = 2\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add Safe.kt
  git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "lib change" > "$case_dir/commit.log" 2>&1
  [[ $(wc -l < "$case_dir/gradlew-invocations") == 1 ]] || fail "Expected 1 gradlew call for library change, got: $(cat "$case_dir/gradlew-invocations")"

  # 2. Staged build-logic/ change runs -p build-logic validatePlugins test and aborts on failure.
  rm -f "$case_dir/gradlew-invocations"
  printf 'class Helper\n' > "$case_dir/repo/build-logic/Helper.kt"
  git -C "$case_dir/repo" add build-logic/Helper.kt
  set +e
  FAIL_BUILD_LOGIC=1 git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "fail build-logic" > "$case_dir/commit.log" 2>&1
  status=$?
  set -e
  [[ $status == 1 ]] || fail "build-logic check failure did not abort commit"
  grep -Fq 'ERROR: build-logic validation/unit tests failed' "$case_dir/commit.log" || fail "missing build-logic failure message"

  rm -f "$case_dir/gradlew-invocations"
  git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "pass build-logic" > "$case_dir/commit.log" 2>&1
  grep -Fq -- '-p build-logic validatePlugins ktlintCheck test jacocoTestCoverageVerification --build-cache --configuration-cache' "$case_dir/gradlew-invocations" || fail "missing build-logic invocation"

  # 3. Staged .github/, tools/ci/, or scripts/ change runs -p tools/ci check and aborts on failure.
  for rel in ".github/workflows/ci.yml" "tools/ci/Router.kt" "scripts/helper.sh"; do
    printf 'v1\n' > "$case_dir/repo/$rel"
    git -C "$case_dir/repo" add "$rel"
    rm -f "$case_dir/gradlew-invocations"
    set +e
    FAIL_TOOLS_CI=1 git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "fail $rel" > "$case_dir/commit.log" 2>&1
    status=$?
    set -e
    [[ $status == 1 ]] || fail "tools/ci check failure did not abort commit for $rel"
    grep -Fq 'ERROR: tools/ci check failed' "$case_dir/commit.log" || fail "missing tools/ci failure message for $rel"

    rm -f "$case_dir/gradlew-invocations"
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "pass $rel" > "$case_dir/commit.log" 2>&1
    grep -Fq -- '-p tools/ci check --build-cache --configuration-cache' "$case_dir/gradlew-invocations" || fail "missing tools/ci invocation for $rel"
  done

  echo "PASS: conditional build-logic and tools/ci pre-commit gates"
}

run_timing_history_cases() {
  local case_dir="$FIXTURE/timing-history" status hist_file header expected_header last_row
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf '// placeholder\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${FAIL_MOCK_GRADLE:-0}" == "1" ]]; then
  echo "mock gradle failure" >&2
  exit 1
fi
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  printf 'val ok = 1\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add -- settings.gradle.kts gradlew scripts/confined_build_lane.sh Safe.kt
  git -C "$case_dir/repo" -c core.hooksPath=/dev/null commit -qm baseline

  cp "$HOOK" "$case_dir/hooks/pre-commit"
  chmod +x "$case_dir/hooks/pre-commit"

  hist_file="$case_dir/history.tsv"
  expected_header=$'timestamp_utc\tbranch\toutcome\tfailed_stage\tstaged_files\ttotal_s\tlock_wait_s\taudit_s\tgradle_s\tconfined_mode\tconfined_s\tbuild_logic_s\ttools_ci_s'

  # 1. Passing commit records header + 13-column pass row.
  printf 'val ok = 2\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add Safe.kt
  MAZEWALL_PRECOMMIT_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "pass commit" > "$case_dir/commit.log" 2>&1
  [[ -s "$hist_file" ]] || fail "timing history file not created"
  [[ "$(wc -l < "$hist_file")" == "2" ]] || fail "expected 2 lines after first commit, got $(wc -l < "$hist_file")"
  header="$(head -n 1 "$hist_file")"
  [[ "$header" == "$expected_header" ]] || fail "unexpected header: $header"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 13 && $2 == "main" && $3 == "pass" && $4 == "none" && $5 == "1" && $10 == "deferred" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected pass timing row: $last_row"

  # 2. Gradle failure records outcome=fail, failed_stage=gradle.
  printf 'val ok = 3\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add Safe.kt
  set +e
  FAIL_MOCK_GRADLE=1 MAZEWALL_PRECOMMIT_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "fail gradle" > "$case_dir/commit.log" 2>&1
  status=$?
  set -e
  [[ $status == 1 ]] || fail "expected gradle failure to exit 1, got $status"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 13 && $3 == "fail" && $4 == "gradle" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected gradle failure timing row: $last_row"

  # 3. Audit failure records outcome=fail, failed_stage=audit, gradle_s=0.
  printf 'import sun.misc.Unsafe\n' > "$case_dir/repo/Bad.kt"
  git -C "$case_dir/repo" add Bad.kt
  set +e
  MAZEWALL_PRECOMMIT_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "fail audit" > "$case_dir/commit.log" 2>&1
  status=$?
  set -e
  [[ $status == 1 ]] || fail "expected audit failure to exit 1, got $status"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 13 && $3 == "fail" && $4 == "audit" && $9 == "0" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected audit failure timing row: $last_row"
  git -C "$case_dir/repo" reset -q HEAD -- Bad.kt
  rm -f "$case_dir/repo/Bad.kt"

  # 4. Rotation keeps header + at most MAZEWALL_PRECOMMIT_HISTORY_MAX_ROWS rows.
  local rot_file="$case_dir/rotated.tsv" i
  for i in 1 2 3 4 5; do
    printf 'val ok = %s\n' "$((i + 10))" > "$case_dir/repo/Safe.kt"
    git -C "$case_dir/repo" add Safe.kt
    MAZEWALL_PRECOMMIT_HISTORY_FILE="$rot_file" MAZEWALL_PRECOMMIT_HISTORY_MAX_ROWS=3 \
      git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "rotate $i" > "$case_dir/commit.log" 2>&1
  done
  [[ "$(wc -l < "$rot_file")" == "4" ]] || fail "expected 4 lines (header + 3 rows) after rotation, got $(wc -l < "$rot_file")"
  [[ "$(head -n 1 "$rot_file")" == "$expected_header" ]] || fail "rotation dropped header"

  # 5. Unwritable history target is fail-open (commit still exits 0).
  printf 'val ok = 99\n' > "$case_dir/repo/Safe.kt"
  git -C "$case_dir/repo" add Safe.kt
  MAZEWALL_PRECOMMIT_HISTORY_FILE="/dev/null/no-dir/history.tsv" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" commit -qm "unwritable history" > "$case_dir/commit.log" 2>&1

  echo "PASS: pre-commit timing history telemetry and rotation"
}

run_prepush_skip_cases() {
  local case_dir="$FIXTURE/prepush-skip" hist_file expected_header last_row
  mkdir -p "$case_dir/hooks" "$case_dir/repo/scripts" "$case_dir/repo/docs" "$case_dir/repo/.agents" "$case_dir/repo/src"
  cp "$CONFINED_BUILD_LANE" "$case_dir/repo/scripts/"
  git init -q --initial-branch=main "$case_dir/repo"
  printf 'include(":enforcer")\ninclude(":portals:runtime")\n' > "$case_dir/repo/settings.gradle.kts"
  cat > "$case_dir/repo/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
touch "$CASE_DIR/gradle-invoked"
printf '%s\n' "$@" > "$CASE_DIR/gradle-args"
exit 0
GRADLE
  chmod +x "$case_dir/repo/gradlew"
  printf 'baseline\n' > "$case_dir/repo/README.md"
  git -C "$case_dir/repo" add -- settings.gradle.kts gradlew scripts/confined_build_lane.sh README.md
  git -C "$case_dir/repo" commit -qm baseline

  git init -q --bare "$case_dir/remote.git"
  git -C "$case_dir/repo" push -q "$case_dir/remote.git" main

  cp "$PRE_PUSH_HOOK" "$case_dir/hooks/pre-push"
  chmod +x "$case_dir/hooks/pre-push"
  hist_file="$case_dir/prepush-history.tsv"
  expected_header=$'timestamp_utc\tbranch\toutcome\tmode\ttotal_s'
  export CASE_DIR="$case_dir"

  # 1. Pure-doc push (docs/, .agents/, root *.md) skips kernelCheck/CONFINED and records docs-skip.
  printf 'guide v1\n' > "$case_dir/repo/docs/guide.md"
  printf 'note v1\n' > "$case_dir/repo/.agents/note.md"
  printf 'readme v2\n' > "$case_dir/repo/README.md"
  git -C "$case_dir/repo" add -- docs/guide.md .agents/note.md README.md
  git -C "$case_dir/repo" commit -qm "docs only"
  rm -f "$case_dir/gradle-invoked" "$case_dir/gradle-args"
  MAZEWALL_PREPUSH_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" main > "$case_dir/push.log" 2>&1
  [[ ! -e "$case_dir/gradle-invoked" ]] || fail "pre-push ran gradlew on pure-doc push"
  grep -Fq 'Pure-doc push' "$case_dir/push.log" || fail "missing pure-doc skip log"
  [[ "$(head -n 1 "$hist_file")" == "$expected_header" ]] || fail "unexpected pre-push history header"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 5 && $2 == "main" && $3 == "pass" && $4 == "docs-skip" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected docs-skip timing row: $last_row"

  # 2. Mixed push (doc + non-doc) fails closed and runs gradlew.
  printf 'guide v2\n' > "$case_dir/repo/docs/guide.md"
  printf 'fun main() {}\n' > "$case_dir/repo/src/App.kt"
  git -C "$case_dir/repo" add -- docs/guide.md src/App.kt
  git -C "$case_dir/repo" commit -qm "mixed change"
  rm -f "$case_dir/gradle-invoked" "$case_dir/gradle-args"
  MAZEWALL_PREPUSH_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" main > "$case_dir/push.log" 2>&1
  [[ -e "$case_dir/gradle-invoked" ]] || fail "pre-push skipped gradlew on mixed doc/code push"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 5 && $2 == "main" && $3 == "pass" && $4 == "full" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected full timing row: $last_row"

  # 3. New branch push (all-zero remote_sha) fails closed and runs gradlew.
  git -C "$case_dir/repo" checkout -qb docs-branch
  printf 'branch doc\n' > "$case_dir/repo/docs/branch.md"
  git -C "$case_dir/repo" add -- docs/branch.md
  git -C "$case_dir/repo" commit -qm "new branch doc"
  rm -f "$case_dir/gradle-invoked" "$case_dir/gradle-args"
  MAZEWALL_PREPUSH_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" docs-branch > "$case_dir/push.log" 2>&1
  [[ -e "$case_dir/gradle-invoked" ]] || fail "pre-push skipped gradlew on new branch push (zero remote_sha)"

  # 4. Branch deletion push (all-zero local_sha) exits 0 and skips gradlew.
  rm -f "$case_dir/gradle-invoked" "$case_dir/gradle-args"
  MAZEWALL_PREPUSH_HISTORY_FILE="$hist_file" \
    git -C "$case_dir/repo" -c core.hooksPath="$case_dir/hooks" push "$case_dir/remote.git" --delete docs-branch > "$case_dir/push.log" 2>&1
  [[ ! -e "$case_dir/gradle-invoked" ]] || fail "pre-push ran gradlew on branch deletion push"
  grep -Fq 'Only branch deletion(s) pushed' "$case_dir/push.log" || fail "missing branch-deletion skip log"
  last_row="$(tail -n 1 "$hist_file")"
  awk -F'\t' '{ exit (NF == 5 && $3 == "pass" && $4 == "delete-skip" ? 0 : 1) }' <<< "$last_row" \
    || fail "unexpected delete-skip timing row: $last_row"

  echo "PASS: pre-push docs-only skip, fail-closed mixed/new-branch, and branch-deletion skip"
}

run_case portal-success included 0 allow
run_case build-verification-failure included 23 allow
run_case excluded-portal excluded 0 allow
run_case staged-audit included 0 reject
run_case alternate-index-audit included 0 alternate-reject
run_audit_v2_cases
run_fixture_identity_cases
run_banned_path_cases
run_conditional_build_ci_cases
run_timing_history_cases
run_prepush_skip_cases
cap_eff=$(awk '/^CapEff:/ {print $2}' /proc/self/status 2>/dev/null || true)
if [[ -n "$cap_eff" ]] && (( (16#$cap_eff & (1 << 40)) == 0 )); then
  run_confined_case enforcer-confined-unavailable unavailable 0
  if [[ "$(id -u)" -ne 0 ]] && [[ "$(cat /proc/self/uid_map 2>/dev/null || true)" =~ ^[[:space:]]*0[[:space:]]+0[[:space:]]+4294967295[[:space:]]*$ ]]; then
    run_confined_case enforcer-confined-docker-pass docker 0
    run_confined_case enforcer-confined-docker-fail docker 1
    run_confined_case enforcer-confined-docker-skip docker-skip 0
    run_confined_case enforcer-confined-docker-force-fresh docker-force-fresh 0
  fi
fi
bash "$SCRIPT_DIR/git_hook_docs_only_test.sh"
bash "$SCRIPT_DIR/gradlew_polite_test.sh"
echo 'PASS: Git hook environment regression'
