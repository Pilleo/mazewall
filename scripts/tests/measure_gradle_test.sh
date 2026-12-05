#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
mkdir -p "$fixture/checkout/scripts" "$fixture/outside"
cd "$fixture/checkout"
cp "$root/scripts/measure_gradle.sh" scripts/measure_gradle.sh
cat > gradlew <<'GRADLE'
#!/usr/bin/env bash
echo ran >> calls
echo '1 actionable task: 1 executed'
GRADLE
chmod +x gradlew
measure() {
    bash scripts/measure_gradle.sh --label "$1" > "$fixture/measure.log" 2>&1
}
expect_rejection() {
    if measure "$1"; then
        printf 'Expected measurement label to be refused: %q\n' "$1" >&2
        exit 1
    fi
}
expect_rejection '../outside'
expect_rejection 'nested/path'
expect_rejection '.'
expect_rejection '..'
expect_rejection ''
expect_rejection 'space separated'
[[ ! -e calls ]]
measure 'first.run-1'
test "$(wc -l < calls)" = 9
fixture_report=build/reports/gradle-baseline/first.run-1/summary.csv
cp "$fixture_report" first-run.csv
expect_rejection 'first.run-1'
test "$(wc -l < calls)" = 9
cmp "$fixture_report" first-run.csv
mv build/reports/gradle-baseline build/reports/original
ln -s "$fixture/outside" build/reports/gradle-baseline
expect_rejection 'elsewhere'
test "$(wc -l < calls)" = 9
[[ ! -e "$fixture/outside/elsewhere" ]]
