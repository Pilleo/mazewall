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
WITH_MICROK8S=false
MICROK8S_NS=""

for arg in "$@"; do
  case "${arg}" in
    --profilers=*)
      PROFILERS="${arg#--profilers=}"
      ;;
    --duration=*)
      CAPTURE_DURATION="${arg#--duration=}"
      ;;
    --with-microk8s)
      WITH_MICROK8S=true
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      echo "Usage: $0 [--profilers=user-notif,jvm-enricher,ig-enricher] [--duration=10s] [--with-microk8s]" >&2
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
OUT_DIR="${TMP_DIR}/out"
JVM_DELTAS_DIR="${OUT_DIR}/jvm-deltas"
IG_DELTAS_DIR="${OUT_DIR}/ig-deltas"
MERGED_DIR="${OUT_DIR}/merged"
mkdir -p "${SRC_DIR}" "${CLASSES_DIR}" "${CONFIG_DIR}" "${OUT_DIR}" \
  "${JVM_DELTAS_DIR}" "${IG_DELTAS_DIR}" "${MERGED_DIR}"
echo "mode=production" > "${CONFIG_DIR}/service.conf"
chmod -R a+rX "${CONFIG_DIR}"
chmod 0755 "${TMP_DIR}" "${OUT_DIR}" "${JVM_DELTAS_DIR}" "${IG_DELTAS_DIR}" "${MERGED_DIR}"

if [[ "${WITH_MICROK8S}" == "true" ]]; then
  if ! command -v microk8s >/dev/null 2>&1; then
    echo "ERROR: --with-microk8s requested but 'microk8s' is not installed" >&2
    exit 1
  fi
  if [[ ! -x "${IG_ENRICHER_BIN}" ]]; then
    echo "missing binary ${IG_ENRICHER_BIN}; run 'make -C profiler/ig-enricher build' first" >&2
    exit 1
  fi
fi

CONTAINERS=()
cleanup() {
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
  if [[ -n "${MICROK8S_NS}" ]]; then
    microk8s kubectl delete namespace "${MICROK8S_NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT INT TERM

# Runs a privileged container without any host :rw bind mount. Output files written
# to /mw-out inside the container's writable rootfs layer are copied out via
# `docker cp`, so every host artifact is owned by the invoking user.
run_privileged_to_out() {
  local dest_dir="$1"
  shift
  local cid rc=0
  cid="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" create "$@")"
  CONTAINERS+=("${cid}")
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" start --attach "${cid}" || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" cp "${cid}:/mw-out/." "${dest_dir}/"
  fi
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  return "${rc}"
}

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

build_kubescape_crd_from_single_json() {
  local single_json="$1"
  local namespace="$2"
  local out_json="$3"
  local out_yaml="${4:-}"
  python3 - "${single_json}" "${namespace}" "${out_json}" "${out_yaml}" <<'PY'
import hashlib, json, sys

single_json_path, ns, out_json_path, out_yaml_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
symbols = {}
stacks = []
seen = set()

def sym_key(sym):
    payload = "\0".join([
        sym.get("frameType", ""),
        sym.get("functionName", ""),
        sym.get("className", ""),
        sym.get("methodName", ""),
        sym.get("sourceFile", ""),
        str(sym.get("line", 0)),
    ]).encode("utf-8")
    return "sym:" + hashlib.sha256(payload).hexdigest()[:32]

doc = json.load(open(single_json_path))
observations = list(doc.get("observations") or [])
for ctr in (doc.get("containers") or []):
    if isinstance(ctr, dict):
        observations.extend(ctr.get("observations") or [])
for ev in observations:
    syscall = (ev.get("syscall") or "").lower()
    frames = ev.get("frames") or []
    if not syscall or not frames:
        continue
    # Reverse leaf-first frames into Kubescape root-to-leaf CallStackNode chain.
    nodes = []
    for f in reversed(frames):
        if isinstance(f, str):
            sym = {
                "frameType": "",
                "functionName": f,
                "sourceFile": "",
                "line": 0,
            }
        else:
            if f.get("error_frame") or (f.get("scope_lookup") or "").lower() == "stub":
                continue
            sym = {
                "frameType": (f.get("frame_type") or ""),
                "functionName": (f.get("function_name") or ""),
                "sourceFile": (f.get("source_file") or ""),
                "line": int(f.get("source_line") or 0),
            }
        if not sym["functionName"]:
            continue
        k = sym_key(sym)
        symbols[k] = sym
        node = {"frame": {"fileID": k, "lineno": str(sym["line"]) if sym["line"] > 0 else ""}}
        nodes.append(node)
    if not nodes:
        continue
    for i in range(len(nodes) - 2, -1, -1):
        nodes[i]["children"] = [nodes[i + 1]]
    ctx = {"syscall": syscall}
    if ev.get("path"):
        ctx["path"] = ev["path"]
    raw_flags = ev.get("open_flags")
    if isinstance(raw_flags, list) and raw_flags:
        ctx["openFlags"] = [str(x) for x in raw_flags]
    elif isinstance(raw_flags, int) and syscall in ("openat", "openat2", "open"):
        accmode = raw_flags & 3
        decoded_flags = []
        if accmode == 0:
            decoded_flags.append("O_RDONLY")
        elif accmode == 1:
            decoded_flags.append("O_WRONLY")
        elif accmode == 2:
            decoded_flags.append("O_RDWR")
        if raw_flags & 0o100:
            decoded_flags.append("O_CREAT")
        if raw_flags & 0o1000:
            decoded_flags.append("O_TRUNC")
        if raw_flags & 0o2000:
            decoded_flags.append("O_APPEND")
        if decoded_flags:
            ctx["openFlags"] = decoded_flags
    net_proto = (ev.get("net_proto") or "").lower()
    if net_proto:
        ctx["netProto"] = net_proto
    addr = ev.get("net_addr") or ""
    port = ev.get("net_port")
    if addr:
        if port:
            ctx["endpoint"] = f"[{addr}]:{port}" if (":" in addr and not addr.startswith("[")) else f"{addr}:{port}"
        else:
            ctx["endpoint"] = addr
    dedup = json.dumps({"root": nodes[0], "ctx": ctx}, sort_keys=True)
    if dedup in seen:
        continue
    seen.add(dedup)
    cid = "cs:" + hashlib.sha256(dedup.encode("utf-8")).hexdigest()[:16]
    stacks.append({"callID": cid, "context": ctx, "callStack": {"root": nodes[0]}})

crd = {
    "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
    "kind": "ContainerProfile",
    "metadata": {
        "name": "parity-probe-profile",
        "namespace": ns,
        "labels": {"kubescape.io/workload-container-name": "app"},
    },
    "spec": {
        "callStackSymbols": symbols,
        "identifiedCallStacks": stacks,
    },
}
with open(out_json_path, "w") as out:
    json.dump(crd, out)

def emit_yaml_key(k):
    import re
    s = str(k)
    if re.fullmatch(r"[A-Za-z0-9_.-]+", s):
        return s
    return json.dumps(s)

def emit_yaml(val, indent=0):
    sp = "  " * indent
    if isinstance(val, dict):
        if not val:
            return "{}"
        lines = []
        for k, v in val.items():
            key_str = emit_yaml_key(k)
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{sp}{key_str}:\n{emit_yaml(v, indent + 1)}")
            else:
                lines.append(f"{sp}{key_str}: {emit_yaml(v, indent + 1)}")
        return "\n".join(lines)
    if isinstance(val, list):
        if not val:
            return "[]"
        lines = []
        for item in val:
            if isinstance(item, (dict, list)) and item:
                sub = emit_yaml(item, indent + 1)
                first, *rest = sub.splitlines()
                entry = f"{sp}- {first.lstrip()}"
                if rest:
                    entry = entry + "\n" + "\n".join(rest)
                lines.append(entry)
            else:
                lines.append(f"{sp}- {emit_yaml(item, indent + 1)}")
        return "\n".join(lines)
    if isinstance(val, bool):
        return "true" if val else "false"
    if val is None:
        return "null"
    if isinstance(val, (int, float)):
        return str(val)
    return json.dumps(str(val))

if out_yaml_path:
    with open(out_yaml_path, "w") as yml:
        yml.write(emit_yaml(crd) + "\n")
PY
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
  run_privileged_to_out "${OUT_DIR}" \
    --privileged --network=none \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv6.conf.lo.disable_ipv6=0 \
    -v "${REPO_ROOT}:${REPO_ROOT}:ro" \
    -v "${GRADLE_USER_HOME:-$HOME/.gradle}:${GRADLE_USER_HOME:-$HOME/.gradle}:ro" \
    -v "${CLASSES_DIR}:/app/classes:ro" \
    -v "${CONFIG_DIR}:/app/config:ro" \
    --tmpfs /app/work:rw,mode=1777 \
    "${TEMURIN_IMAGE}" \
    sh -c 'mkdir -p /mw-out && exec "$@"' -- \
    java --enable-native-access=ALL-UNNAMED -cp "${UN_CP}" \
      io.mazewall.profiler.tooling.UserNotifProfileMain \
      --main-class com.acme.parity.ParityProbeApp \
      --app-classpath /app/classes \
      --out-profile-doc /mw-out/user-notif-profile.json \
      --out-sbob-yaml /mw-out/user-notif-sbob.yaml \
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
    --tmpfs /app/work:rw,mode=1777 \
    "${TEMURIN_IMAGE}" \
    java -cp /app/classes com.acme.parity.ParityProbeApp \
      --iterations 5000 --tcp-port "${TCP_PORT}" --udp-port "${UDP_PORT}")"
  CONTAINERS+=("${APP_CID}")
  wait_for_ready "${APP_CID}"
  APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
  run_privileged_to_out "${OUT_DIR}" \
    --privileged --pid=host --cgroupns=host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
    -v "$(dirname "${JVM_ENRICHER_BIN}"):/work:ro" \
    "${TEMURIN_IMAGE}" \
    sh -c 'mkdir -p /mw-out/jvm-deltas && exec "$@"' -- \
    /work/mw-jvm-enricher \
      --pid "${APP_PID}" \
      --duration "${CAPTURE_DURATION}" \
      --flush-interval 3s \
      --cooldown-ms 0 \
      --cooldown-burst 0 \
      --output /mw-out/jvm-single.json \
      --output-dir /mw-out/jvm-deltas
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
    --tmpfs /app/work:rw,mode=1777 \
    "${TEMURIN_IMAGE}" \
    java -cp /app/classes com.acme.parity.ParityProbeApp \
      --iterations 5000 --tcp-port "${TCP_PORT}" --udp-port "${UDP_PORT}")"
  CONTAINERS+=("${APP_CID}")
  wait_for_ready "${APP_CID}"
  APP_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${APP_CID}")"
  run_privileged_to_out "${OUT_DIR}" \
    --privileged --pid=host --cgroupns=host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
    -v /sys/kernel/debug:/sys/kernel/debug:ro \
    -v "$(dirname "${IG_ENRICHER_BIN}"):/work:ro" \
    "${TEMURIN_IMAGE}" \
    sh -c 'mkdir -p /mw-out/ig-deltas && exec "$@"' -- \
    /work/mw-ig-enricher \
      --pid "${APP_PID}" \
      --container-name "${IG_CTR_NAME}" \
      --duration "${CAPTURE_DURATION}" \
      --flush-interval 3s \
      --cooldown-ns 0 \
      --cooldown-burst 0 \
      --output /mw-out/ig-single.json \
      --output-dir /mw-out/ig-deltas \
      --ndjson-out /mw-out/ig-events.ndjson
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
  build_kubescape_crd_from_single_json "${OUT_DIR}/ig-single.json" "default" \
    "${OUT_DIR}/kubescape-crd.json" "${OUT_DIR}/kubescape-crd.yaml"
  reconcile_artifact "kubescape-crd" "${OUT_DIR}/kubescape-crd.yaml" --container "app"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${APP_CID}" >/dev/null 2>&1 || true
fi

if [[ "${WITH_MICROK8S}" == "true" ]]; then
  echo "[parity] Running live MicroK8s ContainerProfile CRD parity check..."
  NODE_LINES="$(microk8s kubectl get nodes --no-headers 2>&1)" || {
    echo "ERROR: MicroK8s API server is unreachable (run 'sudo microk8s start' first): ${NODE_LINES}" >&2
    exit 1
  }
  if ! printf '%s\n' "${NODE_LINES}" | awk '{print $2}' | grep -qx 'Ready'; then
    echo "ERROR: MicroK8s node is not Ready (run 'sudo snap restart microk8s.daemon-kubelite' or 'sudo microk8s stop && sudo microk8s start'):" >&2
    printf '%s\n' "${NODE_LINES}" >&2
    exit 1
  fi

  microk8s kubectl apply -f - >/dev/null <<'CRD_YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: containerprofiles.spdx.softwarecomposition.kubescape.io
spec:
  group: spdx.softwarecomposition.kubescape.io
  names:
    kind: ContainerProfile
    listKind: ContainerProfileList
    plural: containerprofiles
    singular: containerprofile
  scope: Namespaced
  versions:
    - name: v1beta1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          x-kubernetes-preserve-unknown-fields: true
CRD_YAML

  MICROK8S_NS="mw-parity-$$"
  microk8s kubectl create namespace "${MICROK8S_NS}" >/dev/null
  for _ in $(seq 1 30); do
    if microk8s kubectl get serviceaccount default -n "${MICROK8S_NS}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  microk8s kubectl apply -n "${MICROK8S_NS}" -f - >/dev/null <<POD_YAML
apiVersion: v1
kind: Pod
metadata:
  name: parity-probe
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: ${TEMURIN_IMAGE}
      imagePullPolicy: IfNotPresent
      command:
        - java
        - -cp
        - /app/classes
        - com.acme.parity.ParityProbeApp
        - --iterations
        - "5000"
        - --tcp-port
        - "${TCP_PORT}"
        - --udp-port
        - "${UDP_PORT}"
      volumeMounts:
        - name: app-classes
          mountPath: /app/classes
          readOnly: true
        - name: app-config
          mountPath: /app/config
          readOnly: true
        - name: app-work
          mountPath: /app/work
  volumes:
    - name: app-classes
      hostPath:
        path: ${CLASSES_DIR}
        type: Directory
    - name: app-config
      hostPath:
        path: ${CONFIG_DIR}
        type: Directory
    - name: app-work
      emptyDir: {}
POD_YAML

  READY=false
  for _ in $(seq 1 120); do
    if microk8s kubectl logs -n "${MICROK8S_NS}" parity-probe 2>/dev/null | grep -q "PARITY_READY"; then
      READY=true
      break
    fi
    sleep 0.5
  done
  if [[ "${READY}" != "true" ]]; then
    echo "ERROR: timed out waiting for PARITY_READY from MicroK8s pod parity-probe" >&2
    microk8s kubectl describe pod -n "${MICROK8S_NS}" parity-probe >&2 || true
    exit 1
  fi

  MK8S_JAVA_PID="$(pgrep -f "ParityProbeApp --iterations 5000 --tcp-port ${TCP_PORT}" | head -n 1 || true)"
  if [[ -z "${MK8S_JAVA_PID}" ]]; then
    echo "ERROR: unable to locate host PID for MicroK8s parity-probe pod" >&2
    exit 1
  fi
  echo "[parity] Capturing live MicroK8s pod PID=${MK8S_JAVA_PID} via mw-ig-enricher..."
  run_privileged_to_out "${OUT_DIR}" \
    --privileged --pid=host --cgroupns=host --network=none \
    -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
    -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
    -v /sys/kernel/debug:/sys/kernel/debug:ro \
    -v "$(dirname "${IG_ENRICHER_BIN}"):/work:ro" \
    "${TEMURIN_IMAGE}" \
    sh -c 'mkdir -p /mw-out && exec "$@"' -- \
    /work/mw-ig-enricher \
      --pid "${MK8S_JAVA_PID}" \
      --container-name "app" \
      --duration "${CAPTURE_DURATION}" \
      --flush-interval 3s \
      --cooldown-ns 0 \
      --cooldown-burst 0 \
      --output /mw-out/mk8s-ig-single.json \
      --ndjson-out /mw-out/mk8s-ig-events.ndjson

  MK8S_CRD_INPUT="${OUT_DIR}/mk8s-containerprofile-input.json"
  build_kubescape_crd_from_single_json "${OUT_DIR}/mk8s-ig-single.json" "${MICROK8S_NS}" "${MK8S_CRD_INPUT}"
  microk8s kubectl create -f "${MK8S_CRD_INPUT}" >/dev/null
  MK8S_CRD_YAML="${OUT_DIR}/kubescape-containerprofile.yaml"
  microk8s kubectl get containerprofile -n "${MICROK8S_NS}" parity-probe-profile -o yaml > "${MK8S_CRD_YAML}"
  reconcile_artifact "kubescape-crd-microk8s" "${MK8S_CRD_YAML}" --container "app"
  microk8s kubectl delete namespace "${MICROK8S_NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  MICROK8S_NS=""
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
