#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
BINARY="${MODULE_DIR}/build/mw-jvm-enricher"

if [[ ! -x "${BINARY}" ]]; then
  echo "missing binary ${BINARY}; run make build first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${MODULE_DIR}/build/proof-XXXXXX")"
WORKLOAD_DIR="${TMP_DIR}/workload"
OUT_DIR="${TMP_DIR}/out"
mkdir -p "${WORKLOAD_DIR}" "${OUT_DIR}"

HOST_UNPINNED_PID=""
CONTAINERS=()

cleanup() {
  if [[ -n "${HOST_UNPINNED_PID}" ]] && kill -0 "${HOST_UNPINNED_PID}" >/dev/null 2>&1; then
    kill "${HOST_UNPINNED_PID}" >/dev/null 2>&1 || true
    wait "${HOST_UNPINNED_PID}" >/dev/null 2>&1 || true
  fi
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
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

cat > "${WORKLOAD_DIR}/LocalProofApp.java" <<'JAVA'
import java.io.FileInputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;

public class LocalProofApp {
    private static final int AT_FDCWD = -100;
    private static final int O_RDONLY = 0;
    private static final long SYS_OPENAT2 = 437L;
    private static MethodHandle syscallHandle;

    public static void main(String[] args) throws Throwable {
        String mode = args.length > 0 ? args[0] : "pinned";
        if ("unpinned".equals(mode)) {
            while (true) {
                try (var is = new FileInputStream("/etc/hosts")) {
                    is.read();
                }
                Thread.sleep(50);
            }
        }

        Linker linker = Linker.nativeLinker();
        SymbolLookup stdlib = linker.defaultLookup();
        syscallHandle = linker.downcallHandle(
            stdlib.findOrThrow("syscall"),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
            Linker.Option.firstVariadicArg(1)
        );
        SymbolLookup libc = SymbolLookup.libraryLookup("libc.so.6", Arena.global());
        MethodHandle closeHandle = linker.downcallHandle(
            libc.findOrThrow("close"),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
        );

        try (ServerSocket acceptServer = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int tcpPort = acceptServer.getLocalPort();
            Thread acceptor = new Thread(() -> {
                while (!acceptServer.isClosed()) {
                    try (Socket s = acceptServer.accept()) {
                        s.getInputStream().read();
                    } catch (Throwable ignored) {
                    }
                }
            }, "proof-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();

            // Exercise all Phase 1 + Phase 2 syscalls cleanly in steady loop.
            for (int iter = 0; iter < 5000; iter++) {
                readOpenat("/etc/hosts");
                callOpenat2("/etc/hostname", closeHandle);
                if (iter % 4 == 0) {
                    bindEphemeralZero();
                    connectTCP(tcpPort);
                    connectUDP(19999);
                    runProcessBuilder();
                }
                Thread.sleep(30);
            }
        }
    }

    private static int readOpenat(String path) throws Exception {
        return Files.readString(Path.of(path)).length();
    }

    private static void callOpenat2(String path, MethodHandle closeHandle) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment cPath = arena.allocateFrom(path);
            MemorySegment how = arena.allocate(MemoryLayout.structLayout(
                ValueLayout.JAVA_LONG.withName("flags"),
                ValueLayout.JAVA_LONG.withName("mode"),
                ValueLayout.JAVA_LONG.withName("resolve")
            ));
            how.set(ValueLayout.JAVA_LONG, 0, O_RDONLY);
            how.set(ValueLayout.JAVA_LONG, 8, 0L);
            how.set(ValueLayout.JAVA_LONG, 16, 0x02L);
            int fd = (int) (long) syscallHandle.invokeExact(SYS_OPENAT2, AT_FDCWD, cPath, how, 24L);
            if (fd >= 0) {
                int ignored = (int) closeHandle.invokeExact(fd);
            }
        }
    }

    private static void bindEphemeralZero() throws Exception {
        try (ServerSocket ss = new ServerSocket()) {
            ss.bind(new InetSocketAddress("127.0.0.1", 0));
        }
    }

    private static void connectTCP(int port) throws Exception {
        try (Socket s = new Socket("127.0.0.1", port)) {
            s.getOutputStream().write(1);
        }
    }

    private static void connectUDP(int port) throws Exception {
        try (DatagramSocket ds = new DatagramSocket()) {
            ds.connect(InetAddress.getByName("127.0.0.1"), port);
        }
    }

    private static void runProcessBuilder() throws Exception {
        Process p = new ProcessBuilder("/bin/echo", "mw-phase2-ok").start();
        p.waitFor();
    }
}
JAVA

echo "Compiling LocalProofApp.java using pinned Temurin 25..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --user "$(id -u):$(id -g)" \
  -v "${WORKLOAD_DIR}:/app:rw" -w /app "${TEMURIN_IMAGE}" \
  javac LocalProofApp.java

echo "=== Test A: Multi-syscall pinned Temurin 25 + simultaneous unpinned JDK negative control ==="
PINNED_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --user "$(id -u):$(id -g)" \
  -v "${WORKLOAD_DIR}:/app:ro" -w /app "${TEMURIN_IMAGE}" \
  java --enable-native-access=ALL-UNNAMED -cp /app LocalProofApp pinned)"
CONTAINERS+=("${PINNED_CID}")
PINNED_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${PINNED_CID}")"

java -cp "${WORKLOAD_DIR}" LocalProofApp unpinned >/dev/null 2>&1 &
HOST_UNPINNED_PID="$!"
sleep 2

run_privileged_to_out "${OUT_DIR}" \
  --privileged --pid=host --cgroupns=host --network=none \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${MODULE_DIR}:/work:ro" \
  "${TEMURIN_IMAGE}" \
  sh -c 'mkdir -p /mw-out && exec "$@"' -- \
  /work/build/mw-jvm-enricher \
    --pid "${PINNED_PID},${HOST_UNPINNED_PID}" \
    --duration 10s \
    --cooldown-ms 20 \
    --cooldown-burst 16 \
    --output /mw-out/test-a.json

python3 - "${OUT_DIR}/test-a.json" "${PINNED_PID}" "${HOST_UNPINNED_PID}" <<'PY'
import json, sys

report_path, pinned_pid, unpinned_pid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
doc = json.load(open(report_path))
assert doc["policy_eligibility"] is False
assert doc["coverage_complete"] is False

targets = {t["pid"]: t for t in doc.get("targets") or []}
assert pinned_pid in targets
assert unpinned_pid not in targets
assert targets[pinned_pid].get("container_id"), f"missing container_id on target: {targets[pinned_pid]}"

rejs = {r["pid"]: r for r in doc.get("unpinned_rejections") or []}
assert unpinned_pid in rejs and rejs[unpinned_pid]["reason"] == "unpinned_jvm"

qc = doc["quality_counts"]
non_cold = qc["resolved"] + qc["definition_timeout"] + qc["task_mismatch"] + qc["error_stack"]
ratio = qc["resolved"] / non_cold if non_cold else 0.0
print(f"Test A counts: submitted={doc['bpf_counts']['submitted']}, quality={qc}, ratio={ratio:.3f}")
assert non_cold > 0 and ratio >= 0.95, f"resolved ratio {ratio:.3f} < 0.95"

obs = doc.get("observations") or []
assert any(o["syscall"] == "openat" and o.get("path") == "/etc/hosts" and any("LocalProofApp.readOpenat" in f["function_name"] for f in o["frames"]) for o in obs), "missing openat LocalProofApp.readOpenat"
assert any(o["syscall"] == "openat2" and o.get("path") == "/etc/hostname" and any("LocalProofApp.callOpenat2" in f["function_name"] for f in o["frames"]) for o in obs), "missing openat2 LocalProofApp.callOpenat2"
assert any(o["syscall"] == "bind" and o.get("net_addr") == "127.0.0.1" and o.get("net_port") == 0 and o.get("net_proto") == "tcp" and any("LocalProofApp.bindEphemeralZero" in f["function_name"] for f in o["frames"]) for o in obs), "missing bind port-0 LocalProofApp.bindEphemeralZero"
assert any(o["syscall"] == "connect" and o.get("net_addr") == "127.0.0.1" and o.get("net_proto") == "tcp" and any("LocalProofApp.connectTCP" in f["function_name"] for f in o["frames"]) for o in obs), "missing TCP connect LocalProofApp.connectTCP"
assert any(o["syscall"] == "connect" and o.get("net_addr") == "127.0.0.1" and o.get("net_port") == 19999 and o.get("net_proto") == "udp" and any("LocalProofApp.connectUDP" in f["function_name"] for f in o["frames"]) for o in obs), "missing UDP connect LocalProofApp.connectUDP"
assert any(o["syscall"] in ("execve", "execveat") and o.get("path") == "/bin/echo" and o.get("spawn_correlated") is True and not o.get("exec_args") and any("LocalProofApp.runProcessBuilder" in f["function_name"] for f in o["frames"]) for o in obs), "missing ProcessBuilder execve LocalProofApp.runProcessBuilder"
print("Test A PASSED (openat, openat2, bind:0, TCP/UDP connect, ProcessBuilder exec + unpinned rejection).")
PY

# Stop Test A containers before Test B/C so --discover starts cleanly.
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${PINNED_CID}" >/dev/null 2>&1 || true

echo "=== Test B: Pinned UID-0 containerized Temurin 25 positive control ==="
UID0_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --user 0:0 \
  -v "${WORKLOAD_DIR}:/app:ro" -w /app "${TEMURIN_IMAGE}" \
  java --enable-native-access=ALL-UNNAMED -cp /app LocalProofApp pinned)"
CONTAINERS+=("${UID0_CID}")
UID0_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${UID0_CID}")"
sleep 2

run_privileged_to_out "${OUT_DIR}" \
  --privileged --pid=host --cgroupns=host --network=none \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${MODULE_DIR}:/work:ro" \
  "${TEMURIN_IMAGE}" \
  sh -c 'mkdir -p /mw-out && exec "$@"' -- \
  /work/build/mw-jvm-enricher \
    --pid "${UID0_PID}" \
    --duration 8s \
    --cooldown-ms 20 \
    --cooldown-burst 16 \
    --output /mw-out/test-b.json

python3 - "${OUT_DIR}/test-b.json" "${UID0_PID}" <<'PY'
import json, sys

doc = json.load(open(sys.argv[1]))
uid0_pid = int(sys.argv[2])
targets = {t["pid"]: t for t in doc.get("targets") or []}
assert uid0_pid in targets and targets[uid0_pid]["uid"] == 0
assert doc["quality_counts"]["resolved"] > 0
assert any(any("LocalProofApp." in f["function_name"] for f in o["frames"]) for o in doc.get("observations") or [])
print(f"Test B PASSED (UID-0 container admitted, resolved={doc['quality_counts']['resolved']}).")
PY

"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${UID0_CID}" >/dev/null 2>&1 || true

echo "=== Test C: Zero-egress --discover dynamic container enrollment (sched_process_exec + retry) ==="
DISC_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --privileged --pid=host --cgroupns=host --network=none \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${MODULE_DIR}:/work:ro" \
  "${TEMURIN_IMAGE}" \
  sh -c 'mkdir -p /mw-out && exec "$@"' -- \
  /work/build/mw-jvm-enricher \
    --discover \
    --duration 12s \
    --cooldown-ms 20 \
    --cooldown-burst 16 \
    --output /mw-out/test-c.json)"
CONTAINERS+=("${DISC_CID}")

sleep 2
DYN_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d --user "$(id -u):$(id -g)" \
  -v "${WORKLOAD_DIR}:/app:ro" -w /app "${TEMURIN_IMAGE}" \
  java --enable-native-access=ALL-UNNAMED -cp /app LocalProofApp pinned)"
CONTAINERS+=("${DYN_CID}")
DYN_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${DYN_CID}")"

"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" wait "${DISC_CID}" >/dev/null
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" cp "${DISC_CID}:/mw-out/test-c.json" "${OUT_DIR}/test-c.json"
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${DISC_CID}" >/dev/null 2>&1 || true

python3 - "${OUT_DIR}/test-c.json" "${DYN_PID}" "${DYN_CID}" <<'PY'
import json, sys

doc = json.load(open(sys.argv[1]))
dyn_pid, dyn_cid = int(sys.argv[2]), sys.argv[3]
assert doc["policy_eligibility"] is False
assert doc["coverage_complete"] is False
targets = {t["pid"]: t for t in doc.get("targets") or []}
assert dyn_pid in targets, f"dynamically started pid {dyn_pid} not discovered: {targets}"
assert targets[dyn_pid]["container_id"] == dyn_cid, f"container_id mismatch: {targets[dyn_pid]} vs {dyn_cid}"
obs = [o for o in (doc.get("observations") or []) if o["pid"] == dyn_pid]
assert any(any("LocalProofApp." in f["function_name"] for f in o["frames"]) for o in obs), f"discovered pid {dyn_pid} missing LocalProofApp frames"
print(f"Test C PASSED (--discover dynamically enrolled pid={dyn_pid} cid={dyn_cid[:12]}, obs={len(obs)}).")
PY
