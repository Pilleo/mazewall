#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MODULE_DIR}/../.." && pwd)"

DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
ENRICHER_BIN="${ENRICHER_BIN:-${MODULE_DIR}/build/mw-ig-enricher}"
MERGER_BIN="${MERGER_BIN:-${REPO_ROOT}/profiler/jvm-enricher/build/mw-kubescape-merge}"
SBOB_CLI="${SBOB_CLI:-${REPO_ROOT}/sbob/cli/build/install/cli/bin/cli}"
CAPTURE_DURATION="${CAPTURE_DURATION:-10s}"

if [[ ! -x "${ENRICHER_BIN}" ]]; then
  echo "ERROR: ${ENRICHER_BIN} not found; run 'make -C profiler/ig-enricher build' first." >&2
  exit 1
fi
if [[ ! -x "${SBOB_CLI}" ]]; then
  echo "ERROR: ${SBOB_CLI} not found; run './gradlew :sbob:cli:installDist' first." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${MODULE_DIR}/build/ig-sbob-e2e-XXXXXX")"
SRC_DIR="${TMP_DIR}/src/com/acme/e2e"
CLASSES_DIR="${TMP_DIR}/classes"
CONFIG_DIR="${TMP_DIR}/config"
WORK_DIR="${TMP_DIR}/work"
OUT_DIR="${TMP_DIR}/out"
DELTAS_DIR="${OUT_DIR}/deltas"
MERGED_DIR="${OUT_DIR}/merged"
mkdir -p "${SRC_DIR}" "${CLASSES_DIR}" "${CONFIG_DIR}" "${WORK_DIR}" "${DELTAS_DIR}" "${MERGED_DIR}"
echo "mode=production" > "${CONFIG_DIR}/service.conf"
chmod -R a+rX "${CONFIG_DIR}"
chmod 0777 "${WORK_DIR}" "${OUT_DIR}" "${DELTAS_DIR}" "${MERGED_DIR}"

CONTAINER_NAME="mw-ig-sbob-e2e-$$"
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

echo "[1/5] Compiling E2eProbeApp.java inside pinned Temurin 25..."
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
echo "[2/5] Generating static SinkSiteManifest via sbob CLI..."
"${SBOB_CLI}" explain \
  --jar "${FAT_JAR}" \
  --sink-sites-out "${SINK_SITES_JSON}" >/dev/null

echo "[3/5] Launching E2eProbeApp inside pinned Temurin 25 container (${CONTAINER_NAME})..."
APP_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --name "${CONTAINER_NAME}" \
  --user "$(id -u):$(id -g)" \
  -v "${CLASSES_DIR}:/app/classes:ro" \
  -v "${CONFIG_DIR}:/app/config:ro" \
  -v "${WORK_DIR}:/app/work:rw" \
  "${TEMURIN_IMAGE}" \
  java -cp /app/classes com.acme.e2e.E2eProbeApp)"
CONTAINERS+=("${APP_CID}")
APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
sleep 2

echo "[4/5] Running mw-ig-enricher against host PID ${APP_PID} for ${CAPTURE_DURATION}..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --privileged --pid=host --cgroupns=host --network=none \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v "${MODULE_DIR}:/work:ro" \
  -v "${OUT_DIR}:/out:rw" \
  "${TEMURIN_IMAGE}" \
  /work/build/mw-ig-enricher \
    --pid "${APP_PID}" \
    --container-name "${CONTAINER_NAME}" \
    --duration "${CAPTURE_DURATION}" \
    --flush-interval 3s \
    --cooldown-ns 10000000 \
    --cooldown-burst 32 \
    --output /out/single-shot.json \
    --output-dir /out/deltas \
    --ndjson-out /out/ig-events.ndjson

echo "[5/5] Reconciling IG artifacts via sbob CLI (--fail-on-escape)..."
test -s "${OUT_DIR}/single-shot.json"
test -s "${OUT_DIR}/ig-events.ndjson"
"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${OUT_DIR}/single-shot.json" \
  --format json \
  --output "${OUT_DIR}/reconcile-single.json" \
  --fail-on-escape >/dev/null

"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${OUT_DIR}/ig-events.ndjson" \
  --container "${CONTAINER_NAME}" \
  --format json \
  --output "${OUT_DIR}/reconcile-ndjson.json" \
  --fail-on-escape >/dev/null

MERGED_REPORT=""
if [[ -x "${MERGER_BIN}" ]]; then
  "${MERGER_BIN}" \
    --deltas-dir "${DELTAS_DIR}" \
    --output-dir "${MERGED_DIR}" \
    --once >/dev/null
  MERGED_JSON="${MERGED_DIR}/jvm-stack-enrichment.v1.json"
  if [[ -s "${MERGED_JSON}" ]]; then
    "${SBOB_CLI}" reconcile \
      --sink-sites "${SINK_SITES_JSON}" \
      --trace "${MERGED_JSON}" \
      --format json \
      --output "${OUT_DIR}/reconcile-merged.json" \
      --fail-on-escape >/dev/null
    MERGED_REPORT="${OUT_DIR}/reconcile-merged.json"
  fi
fi

python3 - "${OUT_DIR}/reconcile-single.json" "${OUT_DIR}/reconcile-ndjson.json" "${MERGED_REPORT}" <<'PY'
import json, sys

single_path, ndjson_path, merged_path = sys.argv[1], sys.argv[2], sys.argv[3]
checks = [("single-shot", single_path), ("ndjson", ndjson_path)]
if merged_path:
    checks.append(("merged", merged_path))

expected_bound = [
    "readConfig",
    "writeTempFile",
    "createWorkDir",
    "moveTempFile",
    "deleteTempFile",
    "connectPeer",
    "runEcho",
]

for label, path in checks:
    report = json.load(open(path))
    assert report["policyEligibility"] is False, f"{label}: policyEligibility must be false"
    assert report["governing"] is False, f"{label}: governing must be false"
    assert len(report["outOfModelEscapes"]) == 0, f"{label}: unexpected escapes: {report['outOfModelEscapes'][:5]}"
    observed_callers = {b["callerMethod"] for b in report["siteBindings"] if b["state"] == "OBSERVED"}
    missing = [fn for fn in expected_bound if not any(fn in c for c in observed_callers)]
    print(f"E2E IG {label}: observed={report['primaryObservedCount']}/{report['primaryTotalCount']}, escapes=0, missing={missing}")
    assert not missing, f"{label}: missing OBSERVED bindings for {missing}; observed={sorted(observed_callers)}"
print("ALL IG E2E RECONCILE CHECKS PASSED!")
PY
