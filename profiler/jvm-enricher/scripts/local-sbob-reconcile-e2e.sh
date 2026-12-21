#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MODULE_DIR}/../.." && pwd)"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
ENRICHER_BIN="${MODULE_DIR}/build/mw-jvm-enricher"
SBOB_CLI="${REPO_ROOT}/sbob/cli/build/install/cli/bin/cli"

if [[ ! -x "${ENRICHER_BIN}" ]]; then
  echo "missing binary ${ENRICHER_BIN}; run 'make -C profiler/jvm-enricher build' first" >&2
  exit 1
fi
if [[ ! -x "${SBOB_CLI}" ]]; then
  echo "missing CLI ${SBOB_CLI}; run './gradlew :sbob:cli:installDist' first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${MODULE_DIR}/build/sbob-e2e-XXXXXX")"
SRC_DIR="${TMP_DIR}/src/com/acme/e2e"
CLASSES_DIR="${TMP_DIR}/classes"
CONFIG_DIR="${TMP_DIR}/config"
WORK_DIR="${TMP_DIR}/work"
OUT_DIR="${TMP_DIR}/out"
DELTAS_DIR="${OUT_DIR}/deltas"
mkdir -p "${SRC_DIR}" "${CLASSES_DIR}" "${CONFIG_DIR}" "${WORK_DIR}" "${DELTAS_DIR}"
echo "mode=production" > "${CONFIG_DIR}/service.conf"
chmod -R a+rX "${CONFIG_DIR}"
chmod 0777 "${WORK_DIR}" "${OUT_DIR}" "${DELTAS_DIR}"

CONTAINERS=()
cleanup() {
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

cat > "${SRC_DIR}/E2eProbeApp.java" <<'JAVA'
package com.acme.e2e;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

public final class E2eProbeApp {
    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "exercise-failover".equals(args[0])) {
            failoverConnect();
            return;
        }
        Path configPath = Path.of("/app/config/service.conf");
        Path workDir = Path.of("/app/work");
        try (ServerSocket server = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int tcpPort = server.getLocalPort();
            Thread acceptor = new Thread(() -> {
                while (!server.isClosed()) {
                    try (Socket s = server.accept()) {
                        s.getInputStream().read();
                    } catch (Throwable ignored) {
                    }
                }
            }, "e2e-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();

            for (int i = 0; i < 5000; i++) {
                readConfig(configPath);
                Path src = workDir.resolve("src.tmp");
                Path dst = workDir.resolve("dst.tmp");
                Path sub = workDir.resolve("subdir-" + (i % 10));
                writeTempFile(src);
                moveTempFile(src, dst);
                deleteTempFile(dst);
                if (!Files.exists(sub)) {
                    createWorkDir(sub);
                    deleteTempFile(sub);
                }
                if (i % 2 == 0) {
                    connectPeer("127.0.0.1", tcpPort);
                    runEcho();
                }
                Thread.sleep(40);
            }
        }
    }

    public static String readConfig(Path path) throws IOException {
        return Files.readString(path);
    }

    public static void writeTempFile(Path path) throws IOException {
        Files.writeString(path, "sbob-e2e");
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

    public static void connectPeer(String host, int port) throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 5000);
            s.getOutputStream().write(1);
        }
    }

    public static void runEcho() throws Exception {
        Process p = new ProcessBuilder("/bin/echo", "sbob-e2e-ok").start();
        p.waitFor();
    }

    public static void failoverConnect() throws IOException {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("failover.internal", 8443), 100);
        }
    }
}
JAVA

cat > "${SRC_DIR}/E2eProbeApp__ApplicationContextInitializer.java" <<'JAVA'
package com.acme.e2e;

public final class E2eProbeApp__ApplicationContextInitializer {}
JAVA

echo "Compiling E2eProbeApp.java inside pinned Temurin 25..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --user "$(id -u):$(id -g)" \
  -v "${TMP_DIR}:/build:rw" -w /build "${TEMURIN_IMAGE}" \
  javac -d /build/classes \
    /build/src/com/acme/e2e/E2eProbeApp.java \
    /build/src/com/acme/e2e/E2eProbeApp__ApplicationContextInitializer.java

FAT_JAR="${OUT_DIR}/e2e-probe.jar"
python3 - "${CLASSES_DIR}" "${FAT_JAR}" <<'PY'
import os, sys, zipfile

classes_dir, jar_path = sys.argv[1], sys.argv[2]
manifest = (
    "Manifest-Version: 1.0\r\n"
    "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n"
    "Start-Class: com.acme.e2e.E2eProbeApp\r\n"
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

SINK_SITES_JSON="${OUT_DIR}/sbob-sinksites.json"
echo "Generating static SinkSiteManifest via sbob CLI..."
"${SBOB_CLI}" explain \
  --jar "${FAT_JAR}" \
  --sink-sites-out "${SINK_SITES_JSON}" >/dev/null

echo "Launching E2eProbeApp inside pinned Temurin 25 container..."
APP_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --user "$(id -u):$(id -g)" \
  -v "${CLASSES_DIR}:/app/classes:ro" \
  -v "${CONFIG_DIR}:/app/config:ro" \
  -v "${WORK_DIR}:/app/work:rw" \
  "${TEMURIN_IMAGE}" \
  java -cp /app/classes com.acme.e2e.E2eProbeApp)"
CONTAINERS+=("${APP_CID}")
APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
sleep 2

echo "Running mw-jvm-enricher (single-shot + DeltaDocument) against PID ${APP_PID}..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --privileged --pid=host --cgroupns=host --network=none \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${MODULE_DIR}:/work:ro" \
  -v "${OUT_DIR}:/out:rw" \
  "${TEMURIN_IMAGE}" \
  /work/build/mw-jvm-enricher \
    --pid "${APP_PID}" \
    --duration 8s \
    --flush-interval 3s \
    --cooldown-ms 10 \
    --cooldown-burst 32 \
    --output /out/single-shot.json \
    --output-dir /out/deltas

DELTA_FILE="$(ls -1 "${DELTAS_DIR}"/delta-*.v1.json | head -n 1)"
if [[ -z "${DELTA_FILE}" ]]; then
  echo "ERROR: no delta-*.v1.json emitted by mw-jvm-enricher" >&2
  exit 1
fi

echo "Reconciling single-shot artifact..."
SINGLE_REPORT="${OUT_DIR}/reconcile-single.json"
SINGLE_DRAFT="${OUT_DIR}/single-draft.yaml"
"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${OUT_DIR}/single-shot.json" \
  --format json \
  --admission-draft-out "${SINGLE_DRAFT}" \
  --output "${SINGLE_REPORT}" \
  --fail-on-escape >/dev/null

echo "Reconciling DeltaDocument artifact (${DELTA_FILE})..."
DELTA_REPORT="${OUT_DIR}/reconcile-delta.json"
"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${DELTA_FILE}" \
  --format json \
  --output "${DELTA_REPORT}" \
  --fail-on-escape >/dev/null

python3 - "${SINGLE_REPORT}" "${DELTA_REPORT}" "${SINGLE_DRAFT}" <<'PY'
import json, sys

single_path, delta_path, draft_path = sys.argv[1], sys.argv[2], sys.argv[3]
expected_bound = [
    "readConfig",
    "writeTempFile",
    "createWorkDir",
    "moveTempFile",
    "deleteTempFile",
    "connectPeer",
    "runEcho",
]

for label, path in [("single-shot", single_path), ("delta", delta_path)]:
    report = json.load(open(path))
    assert report["policyEligibility"] is False, f"{label}: policyEligibility must be false"
    assert report["governing"] is False, f"{label}: governing must be false"
    if report["outOfModelEscapes"]:
        print(f"=== {label}: {len(report['outOfModelEscapes'])} outOfModelEscapes ===")
        for e in report["outOfModelEscapes"][:20]:
            print(f"  {e['syscall']} {e['resources']} caller={e.get('topNonJdkFrame')} sink={e.get('sinkFrame')} reason={e['reason']}")
        observed_callers = sorted({b["callerMethod"] for b in report["siteBindings"] if b["state"] == "OBSERVED"})
        print(f"=== {label}: observed_callers={observed_callers} ===")
    assert len(report["outOfModelEscapes"]) == 0, f"{label}: unexpected escapes: {len(report['outOfModelEscapes'])}"

    observed_callers = {
        b["callerMethod"]
        for b in report["siteBindings"]
        if b["state"] == "OBSERVED"
    }
    for fn in expected_bound:
        assert any(fn in c for c in observed_callers), (
            f"{label}: missing OBSERVED binding for {fn}; observed={sorted(observed_callers)}"
        )

    failover = [a for a in report["enforcementAdvice"] if "failoverConnect" in a["callerMethod"]]
    assert len(failover) == 1, f"{label}: expected 1 failoverConnect advice, got {failover}"
    assert failover[0]["target"] == "STARTUP_ONLY_UNEXERCISED" or failover[0]["target"] == "UNEXERCISED_STEADY_STATE", (
        f"{label}: unexpected failover target: {failover[0]}"
    )
    assert failover[0].get("staticLiteralHint") == "failover.internal:8443", (
        f"{label}: expected staticLiteralHint=failover.internal:8443, got {failover[0]}"
    )
    print(f"E2E {label} PASSED: observed={report['primaryObservedCount']}/{report['primaryTotalCount']}, escapes=0")

draft = open(draft_path).read()
assert 'policy-eligibility: "false"' in draft
assert "sbob/managed-by: User" not in draft
assert "/app/config/service.conf" in draft
assert "127.0.0.1" in draft
assert "/bin/echo" in draft
print("E2E admission draft PASSED (policy-eligibility=false, includes /app/config/service.conf, 127.0.0.1, /bin/echo).")
PY

echo "=== Live E2E Reconcile Text Summary (single-shot) ==="
"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${OUT_DIR}/single-shot.json" \
  --format text \
  --fail-on-escape
