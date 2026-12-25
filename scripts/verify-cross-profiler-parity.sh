#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
JVM_ENRICHER_BIN="${JVM_ENRICHER_BIN:-${REPO_ROOT}/profiler/jvm-enricher/build/mw-jvm-enricher}"
IG_ENRICHER_BIN="${IG_ENRICHER_BIN:-${REPO_ROOT}/profiler/ig-enricher/build/mw-ig-enricher}"
MERGER_BIN="${MERGER_BIN:-${REPO_ROOT}/profiler/jvm-enricher/build/mw-kubescape-merge}"
SBOB_CLI="${SBOB_CLI:-${REPO_ROOT}/sbob/cli/build/install/cli/bin/cli}"
PROFILERS="user-notif,jvm-enricher,ig-enricher"
CAPTURE_DURATION="${CAPTURE_DURATION:-10s}"

for arg in "$@"; do
  case "${arg}" in
    --profilers=*)
      PROFILERS="${arg#--profilers=}"
      ;;
    --duration=*)
      CAPTURE_DURATION="${arg#--duration=}"
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      echo "Usage: $0 [--profilers=user-notif,jvm-enricher,ig-enricher] [--duration=10s]" >&2
      exit 2
      ;;
  esac
done

has_profiler() {
  local want="$1"
  [[ ",${PROFILERS}," == *",${want},"* ]]
}

if [[ ! -x "${SBOB_CLI}" ]]; then
  echo "missing CLI ${SBOB_CLI}; run './gradlew :sbob:cli:installDist' first" >&2
  exit 1
fi
if has_profiler "jvm-enricher" && [[ ! -x "${JVM_ENRICHER_BIN}" ]]; then
  echo "missing binary ${JVM_ENRICHER_BIN}; run 'make -C profiler/jvm-enricher build' first" >&2
  exit 1
fi
if has_profiler "ig-enricher" && [[ ! -x "${IG_ENRICHER_BIN}" ]]; then
  echo "missing binary ${IG_ENRICHER_BIN}; run 'make -C profiler/ig-enricher build' first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${REPO_ROOT}/build/cross-profiler-parity-XXXXXX")"
SRC_DIR="${TMP_DIR}/src/com/acme/parity"
CLASSES_DIR="${TMP_DIR}/classes"
CONFIG_DIR="${TMP_DIR}/config"
WORK_DIR="${TMP_DIR}/work"
OUT_DIR="${TMP_DIR}/out"
JVM_DELTAS_DIR="${OUT_DIR}/jvm-deltas"
IG_DELTAS_DIR="${OUT_DIR}/ig-deltas"
MERGED_DIR="${OUT_DIR}/merged"
mkdir -p "${SRC_DIR}" "${CLASSES_DIR}" "${CONFIG_DIR}" "${WORK_DIR}" "${OUT_DIR}" \
  "${JVM_DELTAS_DIR}" "${IG_DELTAS_DIR}" "${MERGED_DIR}"
echo "mode=production" > "${CONFIG_DIR}/service.conf"
chmod -R a+rX "${CONFIG_DIR}"
chmod 0777 "${WORK_DIR}" "${OUT_DIR}" "${JVM_DELTAS_DIR}" "${IG_DELTAS_DIR}" "${MERGED_DIR}"

CONTAINERS=()
cleanup() {
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

TCP_PORT="$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
UDP_PORT=19999

cat > "${SRC_DIR}/ParityProbeApp.java" <<'JAVA'
package com.acme.parity;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.channels.DatagramChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

public final class ParityProbeApp {
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "exercise-failover".equals(args[0])) {
            failoverConnect();
            return;
        }
        int iterations = 10;
        int tcpPort = 18443;
        int udpPort = 19999;
        for (int i = 0; i < args.length; i++) {
            if ("--iterations".equals(args[i]) && i + 1 < args.length) {
                iterations = Integer.parseInt(args[++i]);
            } else if ("--tcp-port".equals(args[i]) && i + 1 < args.length) {
                tcpPort = Integer.parseInt(args[++i]);
            } else if ("--udp-port".equals(args[i]) && i + 1 < args.length) {
                udpPort = Integer.parseInt(args[++i]);
            }
        }
        Path configPath = Path.of("/app/config/service.conf");
        Path workDir = Path.of("/app/work");
        System.out.println("PARITY_READY");
        System.out.flush();
        for (int i = 0; i < iterations; i++) {
            readConfig(configPath);
            Path src = workDir.resolve("src.tmp");
            Path dst = workDir.resolve("dst.tmp");
            Path sub = workDir.resolve("subdir-" + (i % 10));
            writeTempFile(src);
            moveTempFile(src, dst);
            deleteTempFile(dst);
            createWorkDir(sub);
            deleteTempFile(sub);
            try (ServerSocket server = bindServer(tcpPort)) {
                connectPeer("127.0.0.1", server.getLocalPort());
            }
            sendUdp("127.0.0.1", udpPort);
            runEcho();
            if (iterations > 20) {
                Thread.sleep(40);
            }
        }
    }

    public static String readConfig(Path path) throws IOException {
        return Files.readString(path);
    }

    public static void writeTempFile(Path path) throws IOException {
        Files.writeString(path, "parity-probe");
    }

    public static void createWorkDir(Path dir) throws IOException {
        Files.createDirectory(dir);
    }

    public static void moveTempFile(Path from, Path to) throws IOException {
        Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
    }

    public static void deleteTempFile(Path path) throws IOException {
        Files.delete(path);
    }

    public static ServerSocket bindServer(int port) throws IOException {
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 4);
        return ss;
    }

    public static void connectPeer(String host, int port) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 5000);
        }
    }

    public static void sendUdp(String host, int port) throws IOException {
        try (DatagramChannel ch = DatagramChannel.open()) {
            ch.connect(new InetSocketAddress(host, port));
        }
    }

    public static void runEcho() throws Exception {
        Process p = new ProcessBuilder("/bin/echo", "parity-ok").start();
        p.waitFor();
    }

    public static void failoverConnect() throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("failover.internal", 8443), 100);
        }
    }
}
JAVA

cat > "${SRC_DIR}/ParityProbeApp__ApplicationContextInitializer.java" <<'JAVA'
package com.acme.parity;

public final class ParityProbeApp__ApplicationContextInitializer {}
JAVA

echo "[parity] Compiling ParityProbeApp inside pinned Temurin 25..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --user "$(id -u):$(id -g)" \
  -v "${TMP_DIR}:/build:rw" -w /build "${TEMURIN_IMAGE}" \
  javac -d /build/classes \
    /build/src/com/acme/parity/ParityProbeApp.java \
    /build/src/com/acme/parity/ParityProbeApp__ApplicationContextInitializer.java

RAW_JAR="${OUT_DIR}/parity-probe-raw.jar"
FAT_JAR="${OUT_DIR}/parity-probe.jar"
python3 - "${CLASSES_DIR}" "${RAW_JAR}" <<'PY'
import os, sys, zipfile

classes_dir, jar_path = sys.argv[1], sys.argv[2]
manifest = (
    "Manifest-Version: 1.0\r\n"
    "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n"
    "Start-Class: com.acme.parity.ParityProbeApp\r\n"
    "Spring-Boot-Version: 4.2.0\r\n"
    "Spring-Boot-Classes: BOOT-INF/classes/\r\n"
    "Spring-Boot-Lib: BOOT-INF/lib/\r\n"
    "\r\n"
)
with zipfile.ZipFile(jar_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("META-INF/MANIFEST.MF", manifest)
    for root, _, files in os.walk(classes_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, classes_dir).replace(os.sep, "/")
            zf.write(full, f"BOOT-INF/classes/{rel}")
PY

echo "[parity] Sealing FAT JAR and generating static SinkSiteManifest..."
"${SBOB_CLI}" seal-jar --input-jar "${RAW_JAR}" --output-jar "${FAT_JAR}" >/dev/null
SINK_SITES_JSON="${OUT_DIR}/sbob-sinksites.json"
"${SBOB_CLI}" explain --jar "${FAT_JAR}" --sink-sites-out "${SINK_SITES_JSON}" >/dev/null

REPORTS_LIST="${OUT_DIR}/reports.list"
: > "${REPORTS_LIST}"

reconcile_artifact() {
  local label="$1"
  local trace_file="$2"
  local extra_args=("${@:3}")
  local report_json="${OUT_DIR}/reconcile-${label}.json"
  local draft_yaml="${OUT_DIR}/draft-${label}.yaml"
  "${SBOB_CLI}" reconcile \
    --sink-sites "${SINK_SITES_JSON}" \
    --trace "${trace_file}" \
    "${extra_args[@]}" \
    --format json \
    --admission-draft-out "${draft_yaml}" \
    --output "${report_json}" >/dev/null
  echo "${label}|${report_json}|${draft_yaml}" >> "${REPORTS_LIST}"
}

wait_for_ready() {
  local cid="$1"
  for _ in $(seq 1 100); do
    if "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" logs "${cid}" 2>&1 | grep -q "PARITY_READY"; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: timed out waiting for PARITY_READY from container ${cid}" >&2
  return 1
}

if has_profiler "user-notif"; then
  echo "[parity] Running USER_NOTIF (UserNotifProfileMain) in Temurin 25 container..."
  CP_FILE="${TMP_DIR}/usernotif.cp"
  if [[ -n "${USER_NOTIF_CP_FILE:-}" && -s "${USER_NOTIF_CP_FILE}" ]]; then
    cp "${USER_NOTIF_CP_FILE}" "${CP_FILE}"
  else
    INIT_SCRIPT="${TMP_DIR}/print-cp.init.gradle.kts"
    cat > "${INIT_SCRIPT}" <<'GRADLE'
allprojects {
    if (path == ":profiler") {
        val targetProject = this
        tasks.register("printToolingRuntimeClasspath") {
            val outFile = targetProject.providers.gradleProperty("outFile")
            doLast {
                val sourceSets = targetProject.extensions.getByType(org.gradle.api.tasks.SourceSetContainer::class.java)
                val cp = sourceSets.getByName("tooling").runtimeClasspath.asPath
                java.io.File(outFile.get()).writeText(cp)
            }
        }
    }
}
GRADLE
    "${REPO_ROOT}/gradlew" -p "${REPO_ROOT}" --max-workers=4 --no-configuration-cache \
      -I "${INIT_SCRIPT}" -q :profiler:toolingClasses :profiler:printToolingRuntimeClasspath \
      -PoutFile="${CP_FILE}"
  fi
  UN_CP="$(<"${CP_FILE}")"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --privileged --network=none \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
    -v "${REPO_ROOT}:${REPO_ROOT}:ro" \
    -v "${GRADLE_USER_HOME:-$HOME/.gradle}:${GRADLE_USER_HOME:-$HOME/.gradle}:ro" \
    -v "${CLASSES_DIR}:/app/classes:ro" \
    -v "${CONFIG_DIR}:/app/config:ro" \
    -v "${WORK_DIR}:/app/work:rw" \
    -v "${OUT_DIR}:/out:rw" \
    "${TEMURIN_IMAGE}" \
    java --enable-native-access=ALL-UNNAMED -cp "${UN_CP}" \
      io.mazewall.profiler.tooling.UserNotifProfileMain \
      --main-class com.acme.parity.ParityProbeApp \
      --app-classpath /app/classes \
      --out-profile-doc /out/user-notif-profile.json \
      --out-sbob-yaml /out/user-notif-sbob.yaml \
      -- --iterations 4 --tcp-port "${TCP_PORT}" --udp-port "${UDP_PORT}"
  reconcile_artifact "user-notif" "${OUT_DIR}/user-notif-profile.json"
fi

if has_profiler "jvm-enricher"; then
  echo "[parity] Running mw-jvm-enricher (single-shot + DeltaDocument)..."
  APP_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --user "$(id -u):$(id -g)" \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
    -v "${CLASSES_DIR}:/app/classes:ro" \
    -v "${CONFIG_DIR}:/app/config:ro" \
    -v "${WORK_DIR}:/app/work:rw" \
    "${TEMURIN_IMAGE}" \
    java -cp /app/classes com.acme.parity.ParityProbeApp \
      --iterations 5000 --tcp-port "${TCP_PORT}" --udp-port "${UDP_PORT}")"
  CONTAINERS+=("${APP_CID}")
  wait_for_ready "${APP_CID}"
  APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --privileged --pid=host --cgroupns=host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
    -v "$(dirname "${JVM_ENRICHER_BIN}"):/work:ro" \
    -v "${OUT_DIR}:/out:rw" \
    "${TEMURIN_IMAGE}" \
    /work/mw-jvm-enricher \
      --pid "${APP_PID}" \
      --duration "${CAPTURE_DURATION}" \
      --flush-interval 3s \
      --cooldown-ms 0 \
      --cooldown-burst 0 \
      --output /out/jvm-single.json \
      --output-dir /out/jvm-deltas
  JVM_DELTA="$(find "${JVM_DELTAS_DIR}" -maxdepth 1 -name 'delta-*.v1.json' | sort | head -n 1)"
  if [[ -z "${JVM_DELTA}" ]]; then
    echo "ERROR: no delta-*.v1.json emitted by mw-jvm-enricher" >&2
    exit 1
  fi
  reconcile_artifact "jvm-enricher-single" "${OUT_DIR}/jvm-single.json"
  reconcile_artifact "jvm-enricher-delta" "${JVM_DELTA}"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${APP_CID}" >/dev/null 2>&1 || true
fi

if has_profiler "ig-enricher"; then
  echo "[parity] Running mw-ig-enricher (single-shot + NDJSON + merged)..."
  IG_CTR_NAME="mw-parity-ig-$$"
  APP_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --name "${IG_CTR_NAME}" \
    --user "$(id -u):$(id -g)" \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
    -v "${CLASSES_DIR}:/app/classes:ro" \
    -v "${CONFIG_DIR}:/app/config:ro" \
    -v "${WORK_DIR}:/app/work:rw" \
    "${TEMURIN_IMAGE}" \
    java -cp /app/classes com.acme.parity.ParityProbeApp \
      --iterations 5000 --tcp-port "${TCP_PORT}" --udp-port "${UDP_PORT}")"
  CONTAINERS+=("${APP_CID}")
  wait_for_ready "${APP_CID}"
  APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --privileged --pid=host --cgroupns=host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
    -v /sys/kernel/debug:/sys/kernel/debug:ro \
    -v "$(dirname "${IG_ENRICHER_BIN}"):/work:ro" \
    -v "${OUT_DIR}:/out:rw" \
    "${TEMURIN_IMAGE}" \
    /work/mw-ig-enricher \
      --pid "${APP_PID}" \
      --container-name "${IG_CTR_NAME}" \
      --duration "${CAPTURE_DURATION}" \
      --flush-interval 3s \
      --cooldown-ns 0 \
      --cooldown-burst 0 \
      --output /out/ig-single.json \
      --output-dir /out/ig-deltas \
      --ndjson-out /out/ig-events.ndjson
  reconcile_artifact "ig-enricher-single" "${OUT_DIR}/ig-single.json"
  reconcile_artifact "ig-enricher-ndjson" "${OUT_DIR}/ig-events.ndjson" --container "${IG_CTR_NAME}"
  if [[ -x "${MERGER_BIN}" ]]; then
    "${MERGER_BIN}" \
      --deltas-dir "${IG_DELTAS_DIR}" \
      --output-dir "${MERGED_DIR}" \
      --once >/dev/null
    MERGED_JSON="${MERGED_DIR}/jvm-stack-enrichment.v1.json"
    if [[ -s "${MERGED_JSON}" ]]; then
      reconcile_artifact "kubescape-merged" "${MERGED_JSON}"
    fi
  fi
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${APP_CID}" >/dev/null 2>&1 || true
fi

python3 - "${REPORTS_LIST}" <<'PY'
import json, sys

expected_callers = [
    "readConfig",
    "writeTempFile",
    "createWorkDir",
    "moveTempFile",
    "deleteTempFile",
    "bindServer",
    "connectPeer",
    "sendUdp",
    "runEcho",
]

entries = []
with open(sys.argv[1]) as fh:
    for line in fh:
        line = line.strip()
        if line:
            entries.append(tuple(line.split("|", 2)))

assert entries, "No profiler reports produced"

baseline = None
for label, report_path, draft_path in entries:
    report = json.load(open(report_path))
    assert report["policyEligibility"] is False, f"{label}: policyEligibility must be false"
    assert report["governing"] is False, f"{label}: governing must be false"
    if report["outOfModelEscapes"]:
        print(f"=== {label}: {len(report['outOfModelEscapes'])} outOfModelEscapes ===", file=sys.stderr)
        for esc in report["outOfModelEscapes"][:20]:
            print(f"  {esc['syscall']} {esc['resources']} caller={esc.get('topNonJdkFrame')} sink={esc.get('sinkFrame')} reason={esc['reason']}", file=sys.stderr)
    assert len(report["outOfModelEscapes"]) == 0, f"{label}: unexpected escapes: {len(report['outOfModelEscapes'])}"

    observed_bindings = [b for b in report["siteBindings"] if b["state"] == "OBSERVED"]
    observed_ids = {b["siteId"] for b in observed_bindings}
    observed_callers = {b["callerMethod"] for b in observed_bindings}
    missing = [fn for fn in expected_callers if not any(fn in c for c in observed_callers)]
    assert not missing, f"{label}: missing OBSERVED bindings for {missing}; observed={sorted(observed_callers)}"

    advice_map = {a["siteId"]: a["target"] for a in report["enforcementAdvice"]}
    failover = [a for a in report["enforcementAdvice"] if "failoverConnect" in a["callerMethod"]]
    assert len(failover) == 1, f"{label}: expected 1 failoverConnect advice"
    assert failover[0]["target"] == "UNEXERCISED_STEADY_STATE", f"{label}: failover target={failover[0]['target']}"
    assert failover[0].get("staticLiteralHint") == "failover.internal:8443", f"{label}: failover hint mismatch"

    read_advice = [a for a in report["enforcementAdvice"] if "readConfig" in a["callerMethod"]]
    assert len(read_advice) == 1 and read_advice[0]["target"] in ("MODE_B_LIVE_CANDIDATE", "PORTAL_ISOLATION_REQUIRED"), (
        f"{label}: unexpected readConfig advice: {read_advice}"
    )

    draft = open(draft_path).read()
    assert 'policy-eligibility: "false"' in draft, f"{label}: draft missing policy-eligibility=false"
    assert "sbob/managed-by: User" not in draft, f"{label}: draft stamped managed-by User"
    for needle in ["/app/config/service.conf", "/app/work/src.tmp", "127.0.0.1", "/bin/echo"]:
        assert needle in draft, f"{label}: draft missing expected resource {needle}"

    snap = (observed_ids, advice_map)
    if baseline is None:
        baseline = (label, snap, {b["siteId"]: f"{b['callerMethod']} -> {b['sinkCallee']}" for b in report["siteBindings"]})
    else:
        base_label, (base_ids, base_advice), site_labels = baseline
        if observed_ids != base_ids:
            only_base = sorted(base_ids - observed_ids)
            only_cur = sorted(observed_ids - base_ids)
            print(f"ONLY IN {base_label}: {[site_labels.get(i, i) for i in only_base]}", file=sys.stderr)
            print(f"ONLY IN {label}: {[site_labels.get(i, i) for i in only_cur]}", file=sys.stderr)
        assert observed_ids == base_ids, f"PARITY MISMATCH {label} vs {base_label}: observed_ids {sorted(observed_ids)} != {sorted(base_ids)}"
        assert advice_map == base_advice, f"PARITY MISMATCH {label} vs {base_label}: advice_map differs"

    print(f"[parity] {label} PASSED: observed={len(observed_ids)}/{report['primaryTotalCount']}, escapes=0")

print(f"ALL {len(entries)} CROSS-PROFILER PARITY CHECKS PASSED!")
PY
