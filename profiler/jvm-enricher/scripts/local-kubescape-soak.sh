#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
SOAK_SECONDS="${SOAK_SECONDS:-65}"
FLUSH_INTERVAL="${FLUSH_INTERVAL:-15s}"
METRICS_PORT="${METRICS_PORT:-19090}"

READER_BIN="${MODULE_DIR}/build/mw-jvm-enricher"
MERGER_BIN="${MODULE_DIR}/build/mw-kubescape-merge"
if [[ ! -x "${READER_BIN}" || ! -x "${MERGER_BIN}" ]]; then
  echo "missing static binaries under ${MODULE_DIR}/build; run make -C profiler/jvm-enricher build first" >&2
  exit 1
fi

READER_IMAGE="mazewall-mw-jvm-enricher:soak-$$"
MERGER_IMAGE="mazewall-mw-kubescape-merge:soak-$$"

TMP_DIR="$(mktemp -d /tmp/mw-kubescape-soak-XXXXXX)"
WORKLOAD_DIR="${TMP_DIR}/workload"
FIXTURES_DIR="${TMP_DIR}/fixtures"
DELTAS_DIR="${TMP_DIR}/deltas"
DELTAS_ZERO_DIR="${TMP_DIR}/deltas-zeroegress"
OUT_DIR="${TMP_DIR}/out"
mkdir -p "${WORKLOAD_DIR}" "${FIXTURES_DIR}" "${DELTAS_DIR}" "${DELTAS_ZERO_DIR}" "${OUT_DIR}"

DELTAS_VOL="mw-soak-deltas-$$"
DELTAS_ZERO_VOL="mw-soak-deltas-zero-$$"
OUT_VOL="mw-soak-out-$$"
CONTAINERS=()
BUILT_IMAGES=()
VOLUMES=("${DELTAS_VOL}" "${DELTAS_ZERO_VOL}" "${OUT_VOL}")

cleanup() {
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
  for vol in "${VOLUMES[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" volume rm -f "${vol}" >/dev/null 2>&1 || true
  done
  for img in "${BUILT_IMAGES[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rmi -f "${img}" >/dev/null 2>&1 || true
  done
  rm -rf "${TMP_DIR}" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

for vol in "${VOLUMES[@]}"; do
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" volume create "${vol}" >/dev/null
done
# Allow the unprivileged UID 65532 merger container to read deltas and write output.
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --network=none \
  -v "${DELTAS_VOL}:/d" -v "${DELTAS_ZERO_VOL}:/z" -v "${OUT_VOL}:/o" \
  "${TEMURIN_IMAGE}" chmod 0777 /d /z /o

copy_volume_to_host() {
  local vol_name="$1"
  local host_dir="$2"
  local cid
  cid="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" create --network=none -v "${vol_name}:/v:ro" "${TEMURIN_IMAGE}" true)"
  CONTAINERS+=("${cid}")
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" cp "${cid}:/v/." "${host_dir}/"
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
}

echo "=== Building two-container images from scratch Dockerfiles ==="
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" build \
  -f "${MODULE_DIR}/deploy/Dockerfile.reader" \
  -t "${READER_IMAGE}" \
  "${MODULE_DIR}" >/dev/null
BUILT_IMAGES+=("${READER_IMAGE}")

"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" build \
  -f "${MODULE_DIR}/deploy/Dockerfile.merger" \
  -t "${MERGER_IMAGE}" \
  "${MODULE_DIR}" >/dev/null
BUILT_IMAGES+=("${MERGER_IMAGE}")

cat > "${WORKLOAD_DIR}/SoakWorkloadApp.java" <<'JAVA'
import java.io.FileInputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

public class SoakWorkloadApp {
    private static final int AT_FDCWD = -100;
    private static final int O_RDONLY = 0;
    private static final long SYS_OPENAT2 = 437L;
    private static final int RARE_TCP_PORT = 19876;

    private static MethodHandle syscallHandle;
    private static MethodHandle closeHandle;
    private static final List<Path> noiseFiles = new ArrayList<>();

    public static void main(String[] args) throws Throwable {
        Linker linker = Linker.nativeLinker();
        SymbolLookup stdlib = linker.defaultLookup();
        syscallHandle = linker.downcallHandle(
            stdlib.findOrThrow("syscall"),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG),
            Linker.Option.firstVariadicArg(1)
        );
        SymbolLookup libc = SymbolLookup.libraryLookup("libc.so.6", Arena.global());
        closeHandle = linker.downcallHandle(
            libc.findOrThrow("close"),
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT)
        );

        Path noiseRoot = Path.of("/tmp/soak-work");
        for (int i = 0; i < 32; i++) {
            String uid = UUID.randomUUID().toString();
            String num = Integer.toString(100000 + i);
            Path p = noiseRoot.resolve(uid).resolve(num).resolve("item.dat");
            Files.createDirectories(p.getParent());
            Files.writeString(p, "soak-noise-" + i);
            noiseFiles.add(p);
        }

        // Fixed loopback TCP responder for deterministic rare connect() target matching NetworkNeighborhood.
        ServerSocket tcpResponder = new ServerSocket();
        tcpResponder.setReuseAddress(true);
        tcpResponder.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), RARE_TCP_PORT));
        Thread responderThread = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try (Socket client = tcpResponder.accept()) {
                    // Drain immediately.
                } catch (Throwable ignored) {
                    if (tcpResponder.isClosed()) {
                        return;
                    }
                }
            }
        }, "soak-tcp-responder");
        responderThread.setDaemon(true);
        responderThread.start();

        // Warmup rare paths once early, then fire them sparsely across multiple flush windows.
        long startMs = System.currentTimeMillis();
        long nextRareMs = startMs + 3000;
        int iter = 0;
        while (true) {
            for (int i = 0; i < noiseFiles.size(); i++) {
                try (var is = new FileInputStream(noiseFiles.get(i).toFile())) {
                    is.read();
                }
                Thread.sleep(25);
            }
            long nowMs = System.currentTimeMillis();
            if (nowMs >= nextRareMs || iter == 0) {
                rareOpenAt2EtcHosts();
                rareBindZero();
                rareTcpConnect();
                rareExecEcho();
                if (iter > 0) {
                    nextRareMs = nowMs + 12000;
                }
            }
            iter++;
        }
    }

    private static void rareOpenAt2EtcHosts() throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pathSeg = arena.allocateFrom("/etc/hosts");
            MemoryLayout howLayout = MemoryLayout.structLayout(
                ValueLayout.JAVA_LONG.withName("flags"),
                ValueLayout.JAVA_LONG.withName("mode"),
                ValueLayout.JAVA_LONG.withName("resolve")
            );
            MemorySegment howSeg = arena.allocate(howLayout);
            howSeg.set(ValueLayout.JAVA_LONG, 0, O_RDONLY);
            int fd = (int) (long) syscallHandle.invokeExact(SYS_OPENAT2, AT_FDCWD, pathSeg, howSeg, howLayout.byteSize());
            if (fd >= 0) {
                int ignored = (int) closeHandle.invokeExact(fd);
            }
        }
    }

    private static void rareBindZero() throws Exception {
        try (ServerSocket ss = new ServerSocket()) {
            ss.bind(new InetSocketAddress(InetAddress.getByName("0.0.0.0"), 0));
        }
    }

    private static void rareTcpConnect() throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), RARE_TCP_PORT), 1000);
        }
    }

    private static void rareExecEcho() throws Exception {
        Process p = new ProcessBuilder("/bin/echo", "soak-rare-exec").start();
        p.waitFor();
    }
}
JAVA

echo "Compiling SoakWorkloadApp.java using pinned Temurin 25..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --user "$(id -u):$(id -g)" \
  -v "${WORKLOAD_DIR}:/app:rw" -w /app "${TEMURIN_IMAGE}" \
  javac /app/SoakWorkloadApp.java

echo "=== Starting pinned Temurin 25 soak workload (--cgroupns=host) ==="
WORKLOAD_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d \
  --cgroupns=host \
  -v "${WORKLOAD_DIR}:/app:ro" -w /app "${TEMURIN_IMAGE}" \
  java -Djava.net.preferIPv4Stack=true --enable-native-access=ALL-UNNAMED -cp /app SoakWorkloadApp)"
CONTAINERS+=("${WORKLOAD_CID}")
WORKLOAD_PID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" inspect -f '{{.State.Pid}}' "${WORKLOAD_CID}")"
sleep 2

echo "=== Starting privileged reader container (${SOAK_SECONDS}s soak, flush=${FLUSH_INTERVAL}) ==="
READER_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d \
  --privileged --pid=host --cgroupns=host --network=host --read-only \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${DELTAS_VOL}:/var/run/mw-deltas:rw" \
  "${READER_IMAGE}" \
    --discover \
    --duration "${SOAK_SECONDS}s" \
    --flush-interval "${FLUSH_INTERVAL}" \
    --output-dir /var/run/mw-deltas \
    --node-name local-soak-node \
    --listen-addr "127.0.0.1:${METRICS_PORT}" \
    --cooldown-ms 50 \
    --cooldown-burst 16)"
CONTAINERS+=("${READER_CID}")

sleep 6
echo "=== Checking live observability (/healthz, /readyz, /metrics) and container RSS ==="
python3 - "http://127.0.0.1:${METRICS_PORT}" <<'PY'
import sys, urllib.request

base = sys.argv[1]
for ep, expected in [("/healthz", "ok"), ("/readyz", "ready")]:
    with urllib.request.urlopen(base + ep, timeout=5) as resp:
        assert resp.status == 200, f"{ep} HTTP {resp.status}"
        body = resp.read().decode().strip()
        assert body == expected, f"{ep} body {body!r} != {expected!r}"
with urllib.request.urlopen(base + "/metrics", timeout=5) as resp:
    assert resp.status == 200
    metrics = resp.read().decode()
    for name in [
        "mw_jvm_events_total",
        "mw_jvm_ringbuf_drops_total",
        "mw_jvm_cooldown_skipped_total",
        "mw_jvm_trace_cache_recoveries_total",
        "mw_jvm_active_targets",
        "mw_jvm_unpinned_rejections_total",
        "mw_jvm_delta_flushes_total",
        "mw_jvm_truncated_categories_total",
    ]:
        assert name in metrics, f"missing metric {name}"
print("Observability endpoints verified (200 OK on /healthz, /readyz, /metrics).")
PY
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" stats --no-stream --format 'Reader container stats: mem={{.MemUsage}} cpu={{.CPUPerc}}' "${READER_CID}"

READER_STATUS="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" wait "${READER_CID}")"
if [[ "${READER_STATUS}" != "0" ]]; then
  echo "reader exited non-zero (${READER_STATUS}):" >&2
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" logs "${READER_CID}" >&2 || true
  exit 1
fi
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${READER_CID}" >/dev/null 2>&1 || true
copy_volume_to_host "${DELTAS_VOL}" "${DELTAS_DIR}"

echo "=== Verifying zero-egress --network=none delta collection (10s) ==="
ZERO_CID="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run -d \
  --privileged --pid=host --cgroupns=host --network=none --read-only \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v "${DELTAS_ZERO_VOL}:/var/run/mw-deltas:rw" \
  "${READER_IMAGE}" \
    --discover \
    --duration 10s \
    --flush-interval 5s \
    --output-dir /var/run/mw-deltas \
    --node-name zero-egress-node \
    --cooldown-ms 50 \
    --cooldown-burst 16)"
CONTAINERS+=("${ZERO_CID}")
ZERO_STATUS="$("${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" wait "${ZERO_CID}")"
if [[ "${ZERO_STATUS}" != "0" ]]; then
  echo "zero-egress reader exited non-zero (${ZERO_STATUS})" >&2
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" logs "${ZERO_CID}" >&2 || true
  exit 1
fi
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${ZERO_CID}" >/dev/null 2>&1 || true
copy_volume_to_host "${DELTAS_ZERO_VOL}" "${DELTAS_ZERO_DIR}"

"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${WORKLOAD_CID}" >/dev/null 2>&1 || true

cat > "${FIXTURES_DIR}/container-profile.yaml" <<'YAML'
apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: ContainerProfile
metadata:
  name: soak-workload
  namespace: default
spec:
  syscalls:
    - openat
    - openat2
    - execve
    - connect
    - bind
  opens:
    - path: /etc/hosts
      flags: ["O_RDONLY"]
    - path: /tmp/soak-work/*
      flags: ["O_RDONLY"]
  execs:
    - path: /bin/echo
YAML

cat > "${FIXTURES_DIR}/network-neighborhood.yaml" <<'YAML'
apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
kind: NetworkNeighborhood
metadata:
  name: soak-workload
  namespace: default
spec:
  egress:
    - identifier: soak-loopback-egress
      type: external
      ipAddress: 127.0.0.1
      ports:
        - name: TCP-19876
          protocol: TCP
          port: 19876
  ingress:
    - identifier: soak-bind-zero
      type: external
      ipAddress: 0.0.0.0
      ports:
        - name: TCP-0
          protocol: TCP
          port: 0
YAML

cat > "${FIXTURES_DIR}/container-map.json" <<JSON
{
  "${WORKLOAD_CID}": {
    "namespace": "default",
    "workload_kind": "Deployment",
    "workload_name": "soak-jvm-app",
    "pod_name": "soak-jvm-app-pod",
    "container_name": "soak-workload",
    "image_digest": "${TEMURIN_IMAGE}"
  }
}
JSON

echo "=== Running unprivileged zero-capability merger container (--once #1 and #2 idempotency check) ==="
run_merger() {
  "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm \
    --user 65532:65532 \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --read-only \
    --network=none \
    -v "${DELTAS_VOL}:/var/run/mw-deltas:ro" \
    -v "${OUT_VOL}:/var/run/mw-output:rw" \
    -v "${FIXTURES_DIR}:/fixtures:ro" \
    "${MERGER_IMAGE}" \
      --deltas-dir /var/run/mw-deltas \
      --output-dir /var/run/mw-output \
      --profile /fixtures/container-profile.yaml \
      --network-neighborhood /fixtures/network-neighborhood.yaml \
      --container-map /fixtures/container-map.json \
      --emit-sbob \
      --once
  copy_volume_to_host "${OUT_VOL}" "${OUT_DIR}"
}

run_merger
cp "${OUT_DIR}/jvm-stack-enrichment.v1.json" "${TMP_DIR}/enrichment-pass1.json"
run_merger

echo "=== Verifying multi-window deltas, rare-call survival, Kubescape join, SBOB 0.4.0, and idempotency ==="
python3 - "${DELTAS_DIR}" "${DELTAS_ZERO_DIR}" "${TMP_DIR}/enrichment-pass1.json" "${OUT_DIR}/jvm-stack-enrichment.v1.json" "${OUT_DIR}/runtime-profile.sbob040.yaml" "${WORKLOAD_CID}" <<'PY'
import glob, json, os, sys

deltas_dir, zero_dir, pass1_path, pass2_path, sbob_path, cid = sys.argv[1:7]

tmp_leftovers = glob.glob(os.path.join(deltas_dir, "*.tmp"))
assert not tmp_leftovers, f"leftover temp delta files: {tmp_leftovers}"

delta_files = sorted(glob.glob(os.path.join(deltas_dir, "delta-*.v1.json")))
assert len(delta_files) >= 3, f"expected >=3 periodic delta files, got {len(delta_files)}: {delta_files}"

seqs = []
noise_norm_seen = False
for df in delta_files:
    d = json.load(open(df))
    assert d["schema_version"] == 1
    assert d["policy_eligibility"] is False
    assert d["coverage_complete"] is False
    assert d.get("gc_evicted_files", 0) == 0, f"unexpected GC eviction in {df}"
    seqs.append(d["seq"])
    for c in d.get("containers") or []:
        assert not c.get("truncated_categories"), f"unexpected truncation in {df}: {c['truncated_categories']}"
        for o in c.get("observations") or []:
            if o.get("path") == "/tmp/soak-work/<uuid>/<num>/item.dat":
                noise_norm_seen = True

assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs), f"non-monotonic delta seqs: {seqs}"
assert noise_norm_seen, "normalized /tmp/soak-work/<uuid>/<num>/item.dat noise path not seen"

zero_files = sorted(glob.glob(os.path.join(zero_dir, "delta-*.v1.json")))
assert len(zero_files) >= 1, "zero-egress run produced no delta files"
zero_resolved = sum(c["quality_counts"]["resolved"] for zf in zero_files for c in (json.load(open(zf)).get("containers") or []))
assert zero_resolved > 0, f"zero-egress run resolved 0 events"

p1 = json.load(open(pass1_path))
p2 = json.load(open(pass2_path))
assert p1 == p2, "merger outputs changed on repeated --once run (idempotency failure)"
assert p2["policy_eligibility"] is False
assert p2["coverage_complete"] is False
assert len(p2["processed_delta_files"]) == len(delta_files)

workloads = [w for w in (p2.get("workloads") or []) if w.get("container_id") == cid]
assert len(workloads) == 1, f"expected workload entry for container {cid[:12]}, got {[w.get('container_id') for w in p2.get('workloads') or []]}"
w = workloads[0]
assert w["identity"]["workload_name"] == "soak-jvm-app"
matched = w.get("matched_observations") or []

def has_matched(section, syscall, target=None, frame_substr="SoakWorkloadApp.", spawn=None):
    for m in matched:
        if m["kubescape_section"] != section:
            continue
        o = m["observation"]
        if o["syscall"] != syscall:
            continue
        if target is not None and m["kubescape_target"] != target:
            continue
        if spawn is not None and bool(o.get("spawn_correlated")) != spawn:
            continue
        if any(frame_substr in f["function_name"] for f in o["frames"]):
            return True
    return False

assert has_matched("opens", "openat2", target="/etc/hosts", frame_substr="SoakWorkloadApp.rareOpenAt2EtcHosts"), "missing matched rare openat2 /etc/hosts"
assert has_matched("execs", "execve", target="/bin/echo", frame_substr="SoakWorkloadApp.rareExecEcho", spawn=True), "missing matched rare ProcessBuilder execve /bin/echo"
assert has_matched("egress", "connect", frame_substr="SoakWorkloadApp.rareTcpConnect"), "missing matched rare TCP connect 127.0.0.1:19876"
assert has_matched("ingress", "bind", frame_substr="SoakWorkloadApp.rareBindZero"), "missing matched rare bind:0"

q = w["quality_counts"]
total_events = q["resolved"] + q["cold_unready"] + q["definition_timeout"] + q["task_mismatch"] + q["error_stack"]
ratio = q["resolved"] / total_events if total_events else 0.0
assert ratio >= 0.90, f"resolved ratio too low: {q} ({ratio:.3f})"

sbob = open(sbob_path).read()
assert "apiVersion: profiles.sbob/v1beta1" in sbob
assert "kind: RuntimeProfile" in sbob
assert "subject: container" in sbob
assert "- execve" in sbob
assert "\n  - exec\n" not in sbob and "\n        - exec\n" not in sbob
assert "/tmp/soak-work/⋯/⋯/item.dat" in sbob
assert "<uuid>" not in sbob and "<num>" not in sbob
assert "sbob/completion: partial" in sbob
assert "sbob/status: incomplete" in sbob
assert "sbob/managed-by" not in sbob
assert "⋯⋯" in sbob

out_dir = os.path.dirname(sbob_path)
sbob_index = json.load(open(os.path.join(out_dir, "sbob", "index.json")))
assert sbob_index["policy_eligibility"] is False
assert sbob_index["coverage_complete"] is False
assert len(sbob_index["profiles"]) == 1, f"expected 1 isolated SBOB profile, got {sbob_index}"
iso_path = os.path.join(out_dir, "sbob", sbob_index["profiles"][0]["file"])
assert open(iso_path).read() == sbob, "isolated sbob/<slug>.sbob040.yaml differs from top-level runtime-profile.sbob040.yaml"

print(
    f"SOAK PASSED: windows={len(delta_files)}, resolved={q['resolved']}, "
    f"cold_unready={q['cold_unready']}, timeouts={q['definition_timeout']}, "
    f"mismatches={q['task_mismatch']}, ratio={ratio:.3f}, matched={len(matched)}, "
    f"zero_egress_resolved={zero_resolved}"
)
PY