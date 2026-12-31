#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mazewall-live-corridor-demo.XXXXXX")"
cleanup() {
    [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]] && rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

cd "$REPO_ROOT"

echo "=== [0/4] Building native agents and staging demo runtime ==="
./gradlew :profiler:distStackSlotNative :enforcer:distLiveCorridorNative :demos:live-corridor-demo:stageDemoRuntime --console=plain

STACK_SLOT_AGENT="$REPO_ROOT/profiler/build/distributions/stack-slot-native/libmazewall_stack_slot.so"
LIVE_AGENT="$REPO_ROOT/enforcer/build/distributions/live-corridor-native/libmazewall_live_stack.so"
PROBE_AGENT="$REPO_ROOT/enforcer/build/distributions/live-corridor-native/libmazewall_manifest_probe.so"
DIST_DIR="$REPO_ROOT/demos/live-corridor-demo/build/demo-dist"

REPORT_READER_JAR="$DIST_DIR/report-reader.jar"
DEMO_JAR="$(find "$DIST_DIR" -maxdepth 1 -name 'live-corridor-demo-*.jar' | head -n 1)"
PLATFORM_JAR="$(find "$DIST_DIR" -maxdepth 1 -name 'platform-*.jar' | head -n 1)"
ENFORCER_JAR="$(find "$DIST_DIR" -maxdepth 1 -name 'enforcer-*.jar' | head -n 1)"
KOTLIN_STDLIB_JAR="$(find "$DIST_DIR" -maxdepth 1 -regextype posix-extended -regex '.*/kotlin-stdlib-[0-9].*\.jar' | head -n 1)"

if [[ -z "$DEMO_JAR" || -z "$PLATFORM_JAR" || -z "$ENFORCER_JAR" || -z "$KOTLIN_STDLIB_JAR" ]]; then
    echo "ERROR: Missing expected JARs in $DIST_DIR" >&2
    exit 1
fi

JAVA_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}java"
CP="$(find "$DIST_DIR" -maxdepth 1 -name '*.jar' | paste -sd: -)"

REPORTS_DIR="$WORK_DIR/reports"
LIVE_DIR="$WORK_DIR/live"
SECRET_FILE="$WORK_DIR/secret.txt"
MANIFEST_JSON="$WORK_DIR/pinned-artifacts.json"
PROFILE_JSON="$WORK_DIR/profile.json"
PLAN_JSON="$WORK_DIR/live-corridors.json"

mkdir -p "$REPORTS_DIR" "$LIVE_DIR"
printf 'quarterly-report-ok' > "$REPORTS_DIR/report.txt"
printf 'top-secret-outside' > "$SECRET_FILE"
ln -s "$SECRET_FILE" "$REPORTS_DIR/escape-link.txt"

ENTRY_SPEC='demo.corridor.ReportReaderApp$EnrolledReportOperation#call()Ljava/lang/Object;'

run_cli() {
    "$JAVA_BIN" --enable-native-access=ALL-UNNAMED -cp "$CP" dev.mazewall.profiler.api.LiveCorridorCli "$@"
}

echo "=== [1/4] artifacts-lock (unprivileged) ==="
run_cli artifacts-lock \
    --entry "$ENTRY_SPEC" \
    --read-root "$REPORTS_DIR" \
    --live-dir "$LIVE_DIR" \
    --module-jar "platform=$PLATFORM_JAR" \
    --module-jar "enforcer=$ENFORCER_JAR" \
    --module-jar "kotlin_stdlib=$KOTLIN_STDLIB_JAR" \
    --class-jar "app=$REPORT_READER_JAR" \
    --class-jar "demo=$DEMO_JAR" \
    --out "$MANIFEST_JSON"

echo "=== [2/4] corridor-seed (libmazewall_stack_slot.so + USER_NOTIF, unprivileged) ==="
run_cli corridor-seed \
    --agent "$STACK_SLOT_AGENT" \
    --artifacts "$MANIFEST_JSON" \
    --working-dir "$REPORTS_DIR" \
    --out "$PROFILE_JSON" \
    -- "$JAVA_BIN" --enable-native-access=ALL-UNNAMED -cp "$REPORT_READER_JAR" \
    demo.corridor.ReportReaderApp seed "$REPORTS_DIR" "$SECRET_FILE"

echo "=== [3/4] corridor-plan + verify (unprivileged) ==="
PLAN_OUT="$(run_cli corridor-plan \
    --profile "$PROFILE_JSON" \
    --artifacts "$MANIFEST_JSON" \
    --out "$PLAN_JSON")"
printf '%s\n' "$PLAN_OUT"

REVIEW_SHA="$(printf '%s\n' "$PLAN_OUT" | sed -n 's/^review_sha256=//p' | head -n 1)"
if [[ -z "$REVIEW_SHA" ]]; then
    echo "ERROR: Missing review_sha256= in corridor-plan output" >&2
    exit 1
fi
APPROVE_PREFIX="${REVIEW_SHA:0:12}"

run_cli corridor-plan \
    --verify "$PLAN_JSON" \
    --artifacts "$MANIFEST_JSON" \
    --verify-review

if ls /proc/self/map_files >/dev/null 2>&1; then
    echo "=== [4/4] CAP_CHECKPOINT_RESTORE detected: sealing & running LiveCorridorEnforcedRunner ==="
    run_cli corridor-seal \
        --artifacts "$MANIFEST_JSON" \
        --plan "$PLAN_JSON" \
        --approve-review "$APPROVE_PREFIX" \
        --target-main demo.corridor.LiveCorridorEnforcedRunner \
        --target-agent "$LIVE_AGENT" \
        --probe-agent "$PROBE_AGENT" \
        --out-dir "$LIVE_DIR" \
        --target-arg "$LIVE_AGENT" \
        --target-arg "$REPORTS_DIR" \
        --target-arg "$SECRET_FILE"

    "$JAVA_BIN" \
        -XX:+DisableAttachMechanism \
        -XX:-EnableDynamicAgentLoading \
        -Xshare:off \
        -XX:-EnableJVMCI \
        --enable-native-access=dev.mazewall.platform \
        --illegal-native-access=deny \
        --sun-misc-unsafe-memory-access=deny \
        --module-path="$PLATFORM_JAR:$ENFORCER_JAR:$KOTLIN_STDLIB_JAR" \
        --add-modules=dev.mazewall.platform,dev.mazewall.enforcer,kotlin.stdlib \
        "-agentpath:$LIVE_AGENT=live-stack=only,live-dir=$LIVE_DIR" \
        -cp "$DEMO_JAR:$REPORT_READER_JAR" \
        demo.corridor.LiveCorridorEnforcedRunner \
        "$LIVE_AGENT" "$REPORTS_DIR" "$SECRET_FILE"
else
    echo "=== [4/4] /proc/self/map_files not readable: running corridor-seal --dry-run ==="
    run_cli corridor-seal \
        --artifacts "$MANIFEST_JSON" \
        --plan "$PLAN_JSON" \
        --approve-review "$APPROVE_PREFIX" \
        --target-main demo.corridor.LiveCorridorEnforcedRunner \
        --target-agent "$LIVE_AGENT" \
        --probe-agent "$PROBE_AGENT" \
        --dry-run
    echo ""
    echo "To run full live enforcement under CAP_CHECKPOINT_RESTORE, invoke inside the confined container:"
    echo "  docker run --rm --cap-add=CAP_CHECKPOINT_RESTORE -v \"$REPO_ROOT:/work\" -w /work mazewall-confined-ci ./demos/live-corridor-demo/run-demo.sh"
fi
