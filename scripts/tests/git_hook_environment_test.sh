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

printf 'val existing = sun.misc.Unsafe\n' > 'Old Name.kt'
for i in {1..20}; do printf '// stable line %s\n' "$i"; done >> 'Old Name.kt'
git add -- 'Old Name.kt'
git -c core.hooksPath=/dev/null commit -qm 'existing usage baseline'

git mv -- 'Old Name.kt' 'New Name.kt'
commit 'rename without new usage'

printf 'val existing = sun.misc.Unsafe\n' > 'Notes.txt'
git add -- 'Notes.txt'
commit 'non-source baseline'
git mv -- 'Notes.txt' 'Notes.java'
if commit 'rename non-source into source'; then
    echo 'Staged security violation accepted in a new source file' >&2
    exit 1
fi
grep -Fq 'Security violation in Notes.java' "$fixture/commit.log"
git mv -- 'Notes.java' 'Notes.txt'

git mv -- 'New Name.kt' 'Other Name.kt'
printf 'val additional = sun.misc.Unsafe\n' >> 'Other Name.kt'
git add -- 'Other Name.kt'
git diff --cached --name-status --find-renames > "$fixture/rename.log"
grep -q '^R[0-9]' "$fixture/rename.log"
if commit 'rename with new usage'; then
    echo 'Staged security violation accepted during rename' >&2
    exit 1
fi
grep -Fq 'Security violation in Other Name.kt' "$fixture/commit.log"
grep -Fq 'Staged occurrences: 2, HEAD occurrences: 1' "$fixture/commit.log"
test ! -e gradle-invoked

printf 'PASS: fast staged audit, alternate index, spaces in filenames, and renames\n'
