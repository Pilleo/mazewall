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
if [[ ${FAIL_TASK:-} == "$1" ]]; then
    echo 'Gradle fixture failed' >&2
    exit 42
fi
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
test "$(wc -l < "$fixture_report")" = 10
cp "$fixture_report" first-run.csv
expect_rejection 'first.run-1'
test "$(wc -l < calls)" = 9
cmp "$fixture_report" first-run.csv
if FAIL_TASK=unitCheck measure 'unfinished'; then
    echo 'Expected measurement run to fail' >&2
    exit 1
fi
failed_run=build/reports/gradle-baseline/unfinished
if [[ -e "$failed_run/summary.csv" ]]; then
    echo 'An incomplete run published summary.csv' >&2
    exit 1
fi
test -s "$failed_run/help-cold.rss"
rg -q 'Gradle fixture failed' "$failed_run/unitCheck-cold.log"
test "$(wc -l < calls)" = 13
mv build/reports/gradle-baseline build/reports/original
ln -s "$fixture/outside" build/reports/gradle-baseline
expect_rejection 'elsewhere'
test "$(wc -l < calls)" = 13
[[ ! -e "$fixture/outside/elsewhere" ]]
