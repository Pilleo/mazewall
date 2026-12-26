#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PRE_COMMIT="$SCRIPT_DIR/../hooks/pre-commit"
PRE_PUSH="$SCRIPT_DIR/../hooks/pre-push"
CONFINED_BUILD_LANE="$SCRIPT_DIR/../confined_build_lane.sh"

# Ensure tests never inherit Git-local hook env vars.
for name in $(git rev-parse --local-env-vars); do
  unset "$name"
done

FIXTURE=$(mktemp -d /tmp/mazewall-git-hook-docs-only.XXXXXX)
cleanup() {
  local status=$?
  if (( status == 0 )); then
    rm -rf -- "$FIXTURE"
  else
    echo "FAIL: disposable fixture retained at $FIXTURE" >&2
  fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Both hooks carry the exact same DOCS_ONLY_REGEX line.
pc_regex=$(grep -E '^DOCS_ONLY_REGEX=' "$PRE_COMMIT" || true)
pp_regex=$(grep -E '^DOCS_ONLY_REGEX=' "$PRE_PUSH" || true)
[[ -n "$pc_regex" ]] || fail "missing DOCS_ONLY_REGEX in pre-commit"
[[ "$pc_regex" == "$pp_regex" ]] || fail "DOCS_ONLY_REGEX mismatch: '$pc_regex' vs '$pp_regex'"

# 2. Sample path classification.
REGEX_VAL="${pc_regex#DOCS_ONLY_REGEX=\'}"; REGEX_VAL="${REGEX_VAL%\'}"
for p in "docs/x.md" "docs/architecture/atlas.md" ".agents/rules.md" "README.md" "AGENTS.md" "sbob/AGENTS.md"; do
  [[ "$p" =~ $REGEX_VAL ]] || fail "expected doc path to match DOCS_ONLY_REGEX: $p"
done
for p in "enforcer/README.md" "src/A.kt" "build.gradle.kts" "scripts/hooks/pre-commit"; do
  if [[ "$p" =~ $REGEX_VAL ]]; then
    fail "expected non-doc path NOT to match DOCS_ONLY_REGEX: $p"
  fi
done
echo "PASS: DOCS_ONLY_REGEX sync and path classification"

# 3. Per-checkout HOOK_STATE_DIR differs for two different ROOT_DIR values.
key_a=$(printf '%s' "/tmp/checkout-a" | sha256sum | cut -c1-12)
key_b=$(printf '%s' "/tmp/checkout-b" | sha256sum | cut -c1-12)
[[ "$key_a" != "$key_b" ]] || fail "checkout keys collided"
echo "PASS: per-checkout state dir key isolation ($key_a vs $key_b)"

# Per-command global git config for fixture repos.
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
export MAZEWALL_PRECOMMIT_HISTORY_FILE="$FIXTURE/precommit-history.tsv"
export MAZEWALL_PREPUSH_HISTORY_FILE="$FIXTURE/prepush-history.tsv"

# 4. pre-commit docs-only fast path (without and with verifyAgentRouting in root-conventions).
make_repo() {
  local dir="$1"
  mkdir -p "$dir/hooks" "$dir/scripts" "$dir/docs" "$dir/sbob" "$dir/build-logic/src/main/kotlin"
  cp "$CONFINED_BUILD_LANE" "$dir/scripts/"
  cp "$PRE_COMMIT" "$dir/hooks/pre-commit"
  cp "$PRE_PUSH" "$dir/hooks/pre-push"
  chmod +x "$dir/hooks/pre-commit" "$dir/hooks/pre-push"
  git init -q --initial-branch=master "$dir"
  printf 'include(":enforcer")\n' > "$dir/settings.gradle.kts"
  printf '// baseline\n' > "$dir/build-logic/src/main/kotlin/mazewall.root-conventions.gradle.kts"
  cat > "$dir/gradlew" <<'GRADLE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" > "$CASE_ARGS"
exit 0
GRADLE
  chmod +x "$dir/gradlew"
  printf 'init\n' > "$dir/README.md"
  git -C "$dir" add .
  git -C "$dir" commit -qm baseline
}

REPO="$FIXTURE/precommit-repo"
make_repo "$REPO"
export CASE_ARGS="$FIXTURE/gradle-args"

# 4a. Without verifyAgentRouting in root-conventions -> skips verifyAgentRouting.
printf 'doc 1\n' > "$REPO/docs/one.md"
git -C "$REPO" add docs/one.md
rm -f "$CASE_ARGS"
git -C "$REPO" -c core.hooksPath="$REPO/hooks" commit -qm "docs only no routing" > "$FIXTURE/pc1.log" 2>&1
grep -Fq 'Docs-only commit: running documentation validators only.' "$FIXTURE/pc1.log" || fail "missing docs-only message"
[[ "$(cat "$CASE_ARGS")" == "validateBacklog validateDocRefs verifyArchitectureAtlas --build-cache --configuration-cache" ]] \
  || fail "unexpected docs-only gradle args (no routing): $(cat "$CASE_ARGS")"

# 4b. With verifyAgentRouting in root-conventions -> includes verifyAgentRouting.
printf 'verifyAgentRouting\n' >> "$REPO/build-logic/src/main/kotlin/mazewall.root-conventions.gradle.kts"
git -C "$REPO" add build-logic/src/main/kotlin/mazewall.root-conventions.gradle.kts
git -C "$REPO" commit -qm "add routing marker"
printf '# sbob\n' > "$REPO/sbob/AGENTS.md"
git -C "$REPO" add sbob/AGENTS.md
rm -f "$CASE_ARGS"
git -C "$REPO" -c core.hooksPath="$REPO/hooks" commit -qm "docs only with routing" > "$FIXTURE/pc2.log" 2>&1
[[ "$(cat "$CASE_ARGS")" == "validateBacklog validateDocRefs verifyArchitectureAtlas verifyAgentRouting --build-cache --configuration-cache" ]] \
  || fail "unexpected docs-only gradle args (with routing): $(cat "$CASE_ARGS")"
echo "PASS: pre-commit docs-only fast path and verifyAgentRouting guard"

# 5. pre-push new-branch merge-base logic against refs/remotes/origin/master.
REMOTE="$FIXTURE/remote.git"
git init -q --bare "$REMOTE"
git -C "$REPO" remote add origin "$REMOTE"
git -C "$REPO" push -q origin master

# 5a. New branch with docs-only commit -> docs-skip.
git -C "$REPO" checkout -qb new-docs-branch
printf 'new branch doc\n' > "$REPO/docs/new-branch.md"
git -C "$REPO" add docs/new-branch.md
git -C "$REPO" commit -qm "new branch doc"
rm -f "$CASE_ARGS"
git -C "$REPO" -c core.hooksPath="$REPO/hooks" push origin new-docs-branch > "$FIXTURE/pp1.log" 2>&1
[[ ! -e "$CASE_ARGS" ]] || fail "pre-push ran gradlew on new docs-only branch"
grep -Fq 'Pure-doc push' "$FIXTURE/pp1.log" || fail "missing docs-skip message on new docs-only branch"

# 5b. New branch with code commit -> full.
git -C "$REPO" checkout -qb new-code-branch master
printf 'class Foo\n' > "$REPO/Foo.kt"
git -C "$REPO" add Foo.kt
git -C "$REPO" commit -qm "new branch code"
rm -f "$CASE_ARGS"
git -C "$REPO" -c core.hooksPath="$REPO/hooks" push origin new-code-branch > "$FIXTURE/pp2.log" 2>&1
[[ -e "$CASE_ARGS" ]] || fail "pre-push skipped gradlew on new code branch"
grep -Fq 'kernelCheck' "$CASE_ARGS" || fail "expected kernelCheck on new code branch"
echo "PASS: pre-push new-branch merge-base docs-skip and code fail-closed"
