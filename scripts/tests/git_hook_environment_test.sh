#!/usr/bin/env bash
# Exercises the tracked hook through an actual commit in a disposable repository.
set -euo pipefail

hook=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../hooks" && pwd -P)/pre-commit
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT

export GIT_CONFIG_GLOBAL="$fixture/gitconfig" GIT_CONFIG_NOSYSTEM=1
cat > "$GIT_CONFIG_GLOBAL" <<'CONFIG'
[user]
    name = Hook Fixture
    email = hook@example.invalid
[commit]
    gpgsign = false
CONFIG
git init -q "$fixture/repo"
cd "$fixture/repo"
printf 'val safe = 1\n' > 'Safe File.kt'
git add -- 'Safe File.kt'
git -c core.hooksPath=/dev/null commit -qm baseline

mkdir "$fixture/hooks"
cp "$hook" "$fixture/hooks/pre-commit"
cat > gradlew <<'GRADLE'
#!/usr/bin/env bash
touch gradle-invoked
exit 90
GRADLE
chmod +x gradlew

commit() {
    git -c core.hooksPath="$fixture/hooks" commit -qm "$1" > "$fixture/commit.log" 2>&1
}

printf 'val safe = 2\n' > 'Safe File.kt'
git add -- 'Safe File.kt'
printf 'val forbidden = sun.misc.Unsafe\n' > 'Safe File.kt'
commit 'safe staged source'
test ! -e gradle-invoked

# An alternate index is the source of truth inside a commit hook.
index=$(git rev-parse --path-format=absolute --git-path index)
cp "$index" "$fixture/alternate-index"
GIT_INDEX_FILE="$fixture/alternate-index" git add -- 'Safe File.kt'
sha=$(git rev-parse HEAD)
if GIT_INDEX_FILE="$fixture/alternate-index" commit 'forbidden alternate index'; then
    echo 'Staged security violation accepted' >&2
    exit 1
fi
test "$sha" = "$(git rev-parse HEAD)"
test ! -e gradle-invoked
grep -Fq 'Security violation in Safe File.kt' "$fixture/commit.log"
test "$(git show ':Safe File.kt')" = 'val safe = 2'

printf 'PASS: fast staged audit, alternate index, and filenames containing spaces\n'
