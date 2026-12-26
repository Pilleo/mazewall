#!/usr/bin/env bash
set -euo pipefail

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${DEMO_DIR}/../.." && pwd)"
DOCKER_BIN="${DOCKER:-docker}"
DOCKER_HOST_SOCK="${DOCKER_HOST_SOCK:-unix:///var/run/docker.sock}"
TEMURIN_IMAGE="${TEMURIN_IMAGE:-eclipse-temurin@sha256:119a3d18f160a3e7655a66034d0f43beee31cd7b3b9142d57a5de29772011de6}"
SBOB_CLI="${SBOB_CLI:-${REPO_ROOT}/sbob/cli/build/install/cli/bin/cli}"
IG_ENRICHER_BIN="${IG_ENRICHER_BIN:-${REPO_ROOT}/profiler/ig-enricher/build/mw-ig-enricher}"
CAPTURE_DURATION="${CAPTURE_DURATION:-10s}"
KEEP_ARTIFACTS=false
DEMO_PORT="${DEMO_PORT:-18080}"

for arg in "$@"; do
  case "${arg}" in
    --keep-artifacts)
      KEEP_ARTIFACTS=true
      ;;
    --duration=*)
      CAPTURE_DURATION="${arg#--duration=}"
      ;;
    --port=*)
      DEMO_PORT="${arg#--port=}"
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      echo "Usage: $0 [--duration=10s] [--port=18080] [--keep-artifacts]" >&2
      exit 2
      ;;
  esac
done

# Fail-closed preflight (zero sudo).
if [[ ! -x "${SBOB_CLI}" ]]; then
  echo "missing CLI ${SBOB_CLI}; run './gradlew :sbob:cli:installDist :sbob:spring-boot:jar' first" >&2
  exit 1
fi
ADAPTER_JAR="$(find "${REPO_ROOT}/sbob/spring-boot/build/libs" -maxdepth 1 -name 'sbob-spring-boot-*.jar' ! -name '*-sources.jar' ! -name '*-javadoc.jar' | sort | head -n 1)"
if [[ -z "${ADAPTER_JAR}" ]]; then
  echo "missing Spring Boot adapter jar under sbob/spring-boot/build/libs; run './gradlew :sbob:spring-boot:jar' first" >&2
  exit 1
fi
if [[ ! -x "${IG_ENRICHER_BIN}" ]]; then
  echo "missing binary ${IG_ENRICHER_BIN}; run 'make -C profiler/ig-enricher build' first" >&2
  exit 1
fi
if ! command -v microk8s >/dev/null 2>&1; then
  echo "microk8s is required for the live K8s demo" >&2
  exit 1
fi
if command -v helm >/dev/null 2>&1; then
  HELM_CMD=(helm)
elif microk8s helm3 version >/dev/null 2>&1; then
  HELM_CMD=(microk8s helm3)
else
  echo "helm (or microk8s helm3) is required" >&2
  exit 1
fi

NODE_LINES="$(microk8s kubectl get nodes --no-headers 2>&1)" || {
  echo "ERROR: MicroK8s API server is unreachable: ${NODE_LINES}" >&2
  exit 1
}
if ! printf '%s\n' "${NODE_LINES}" | awk '{print $2}' | grep -qx 'Ready'; then
  echo "ERROR: MicroK8s node is not Ready (run 'sudo snap restart microk8s.daemon-kubelite'):" >&2
  printf '%s\n' "${NODE_LINES}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${REPO_ROOT}/build/k8s-sbob-demo-XXXXXX")"
STUBS_CLASSES="${TMP_DIR}/stubs-classes"
APP_CLASSES="${TMP_DIR}/app-classes"
OUT_DIR="${TMP_DIR}/out"
mkdir -p "${STUBS_CLASSES}" "${APP_CLASSES}" "${OUT_DIR}"
chmod 0755 "${TMP_DIR}" "${OUT_DIR}"

CONTAINERS=()
NS=""
cleanup() {
  for cid in "${CONTAINERS[@]}"; do
    "${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" rm -f "${cid}" >/dev/null 2>&1 || true
  done
  if [[ -n "${NS}" ]]; then
    microk8s kubectl delete namespace "${NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
  if [[ "${KEEP_ARTIFACTS}" == "true" ]]; then
    echo "[demo] Kept artifacts in ${OUT_DIR}"
  else
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT INT TERM

# Runs a privileged container without any host :rw bind mount so zero root-owned
# files ever touch the host filesystem.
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

echo "[demo] Step 1/6: Compiling OrderDemoApp inside pinned Temurin 25..."
"${DOCKER_BIN}" --host "${DOCKER_HOST_SOCK}" run --rm --user "$(id -u):$(id -g)" \
  -v "${DEMO_DIR}/app:/src:ro" \
  -v "${TMP_DIR}:/build:rw" \
  "${TEMURIN_IMAGE}" \
  sh -c 'javac -d /build/stubs-classes /src/stubs/org/springframework/web/bind/annotation/*.java && javac -cp /build/stubs-classes -d /build/app-classes /src/src/com/acme/orders/*.java'

STUB_JAR="${OUT_DIR}/spring-web-stub.jar"
RAW_JAR="${OUT_DIR}/order-demo-raw.jar"
SEALED_JAR="${OUT_DIR}/order-demo-sealed.jar"
CLASSES_JAR="${OUT_DIR}/order-demo-classes.jar"
python3 - "${STUBS_CLASSES}" "${APP_CLASSES}" "${STUB_JAR}" "${RAW_JAR}" "${CLASSES_JAR}" <<'PY'
import io, os, sys, zipfile

stubs_dir, app_dir, stub_jar, raw_jar, classes_jar = sys.argv[1:6]

def add_tree(zf, src_dir, prefix=""):
    for root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
            zf.write(full, f"{prefix}{rel}")

# Small JAR containing compiled annotation stubs (nested in BOOT-INF/lib for sealing).
with zipfile.ZipFile(stub_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    add_tree(zf, stubs_dir)

# Runtime ConfigMap JAR (~6 KB) containing both app classes and annotation stubs.
with zipfile.ZipFile(classes_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    add_tree(zf, stubs_dir)
    add_tree(zf, app_dir)

manifest = (
    "Manifest-Version: 1.0\r\n"
    "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n"
    "Start-Class: com.acme.orders.OrderDemoApp\r\n"
    "Spring-Boot-Version: 4.2.0\r\n"
    "Spring-Boot-Classes: BOOT-INF/classes/\r\n"
    "Spring-Boot-Lib: BOOT-INF/lib/\r\n"
    "\r\n"
)
with zipfile.ZipFile(raw_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("META-INF/MANIFEST.MF", manifest)
    add_tree(zf, app_dir, "BOOT-INF/classes/")
    zf.write(stub_jar, "BOOT-INF/lib/spring-web-stub.jar")
PY

echo "[demo] Step 2/6: Sealing Spring Boot 4.2 AOT Fat JAR and running sbob explain..."
"${SBOB_CLI}" seal-jar \
  --input-jar "${RAW_JAR}" \
  --output-jar "${SEALED_JAR}" \
  --adapter-jar "${ADAPTER_JAR}" >/dev/null
"${SBOB_CLI}" verify-digest --jar "${SEALED_JAR}" >/dev/null
SINK_SITES_JSON="${OUT_DIR}/sbob-sinksites.json"
"${SBOB_CLI}" explain \
  --jar "${SEALED_JAR}" \
  --adapter-jar "${ADAPTER_JAR}" \
  --sink-sites-out "${SINK_SITES_JSON}" >/dev/null

python3 - "${SINK_SITES_JSON}" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
roots = [r["kind"] for r in doc.get("attributionRoots", [])]
print(f"[demo] Static SinkSiteManifest: sites={len(doc.get('sinkSites', []))}, rootKinds={sorted(set(roots))}")
PY

echo "[demo] Step 3/6: Deploying restricted Pod to MicroK8s via Helm v3 overlay..."
NS="mw-sbob-demo-$$"
microk8s kubectl create namespace "${NS}" >/dev/null
microk8s kubectl label namespace "${NS}" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted >/dev/null
for _ in $(seq 1 30); do
  if microk8s kubectl get serviceaccount default -n "${NS}" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
microk8s kubectl create configmap order-demo-jar -n "${NS}" \
  --from-file=order-demo-classes.jar="${CLASSES_JAR}" >/dev/null

INSTALL_CRD=true
if microk8s kubectl get crd containerprofiles.spdx.softwarecomposition.kubescape.io >/dev/null 2>&1; then
  INSTALL_CRD=false
  echo "[demo] Reusing existing ContainerProfile CRD on cluster (kubescapeCrd.install=false)"
fi

"${HELM_CMD[@]}" template sbob-orders "${DEMO_DIR}/chart" \
  -n "${NS}" \
  -f "${DEMO_DIR}/chart/values-microk8s.yaml" \
  --set "port=${DEMO_PORT}" \
  --set "kubescapeCrd.install=${INSTALL_CRD}" \
  | microk8s kubectl apply -n "${NS}" -f - >/dev/null

if [[ "${INSTALL_CRD}" == "true" ]]; then
  microk8s kubectl wait --for=condition=Established --timeout=30s \
    crd/containerprofiles.spdx.softwarecomposition.kubescape.io >/dev/null
fi

microk8s kubectl rollout status deployment/sbob-orders -n "${NS}" --timeout=120s >/dev/null
READY=false
for _ in $(seq 1 60); do
  if microk8s kubectl logs -n "${NS}" deployment/sbob-orders 2>/dev/null | grep -q "ORDER_DEMO_READY"; then
    READY=true
    break
  fi
  sleep 0.5
done
if [[ "${READY}" != "true" ]]; then
  echo "ERROR: timed out waiting for ORDER_DEMO_READY" >&2
  microk8s kubectl describe pod -n "${NS}" >&2 || true
  exit 1
fi

echo "[demo] Step 4/6: Observing live Pod JVM via out-of-band mw-ig-enricher (zero host :rw mounts)..."
APP_PID="$(pgrep -f "com.acme.orders.OrderDemoApp --port ${DEMO_PORT}" | head -n 1 || true)"
if [[ -z "${APP_PID}" ]]; then
  echo "ERROR: unable to locate host PID for OrderDemoApp pod" >&2
  exit 1
fi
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
    --pid "${APP_PID}" \
    --container-name "app" \
    --duration "${CAPTURE_DURATION}" \
    --flush-interval 3s \
    --cooldown-ns 0 \
    --cooldown-burst 0 \
    --output /mw-out/ig-single.json

echo "[demo] Step 5/6: Round-tripping native ContainerProfile CRD through MicroK8s API server..."
CRD_INPUT="${OUT_DIR}/containerprofile-input.json"
CRD_YAML="${OUT_DIR}/containerprofile.yaml"
python3 "${DEMO_DIR}/scripts/enricher-to-containerprofile.py" \
  "${OUT_DIR}/ig-single.json" "${NS}" "order-demo-profile" "${CRD_INPUT}"
microk8s kubectl create -f "${CRD_INPUT}" >/dev/null
microk8s kubectl get containerprofile -n "${NS}" order-demo-profile -o yaml > "${CRD_YAML}"

echo "[demo] Step 6/6: Reconciling ContainerProfile CRD YAML and synthesizing admission draft..."
REPORT_JSON="${OUT_DIR}/reconcile-report.json"
DRAFT_YAML="${OUT_DIR}/admission-draft.yaml"
"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${CRD_YAML}" \
  --container app \
  --fail-on-escape \
  --format json \
  --output "${REPORT_JSON}" \
  --admission-draft-out "${DRAFT_YAML}" >/dev/null

"${SBOB_CLI}" reconcile \
  --sink-sites "${SINK_SITES_JSON}" \
  --trace "${CRD_YAML}" \
  --container app \
  --format text

python3 - "${REPORT_JSON}" "${DRAFT_YAML}" <<'PY'
import json, sys

report = json.load(open(sys.argv[1]))
draft = open(sys.argv[2]).read()

assert report["policyEligibility"] is False, "policyEligibility must be false"
assert report["governing"] is False, "governing must be false"
assert len(report["outOfModelEscapes"]) == 0, f"unexpected escapes: {report['outOfModelEscapes']}"

advice = report["enforcementAdvice"]
by_caller = {}
for item in advice:
    by_caller.setdefault(item["callerMethod"], []).append(item)

def expect_target(needle, allowed_targets):
    matches = [a for k, items in by_caller.items() if needle in k for a in items]
    assert matches, f"missing advice for caller matching {needle!r}; saw {sorted(by_caller)}"
    for m in matches:
        assert m["target"] in allowed_targets, f"{m['callerMethod']}: got {m['target']}, expected {allowed_targets}"
    return matches

expect_target("readOrderConfig", {"MODE_B_LIVE_CANDIDATE"})
expect_target("writeAuditEntry", {"PORTAL_ISOLATION_REQUIRED"})
expect_target("callLedger", {"PORTAL_ISOLATION_REQUIRED"})
failover = expect_target("failoverLedger", {"UNEXERCISED_STEADY_STATE"})
assert any(m.get("staticLiteralHint") == "failover-ledger.internal:8443" for m in failover), (
    f"missing failover literal hint: {failover}"
)

assert 'policy-eligibility: "false"' in draft, "draft missing policy-eligibility=false"
assert "sbob/managed-by: User" not in draft, "draft must not stamp sbob/managed-by: User"
for needle in ["/app/config/orders.properties", "/app/work/audit.log", "127.0.0.1"]:
    assert needle in draft, f"draft missing expected resource {needle!r}"

print("[demo] ALL K8S SBOB + KUBESCAPE RECONCILIATION ASSERTIONS PASSED!")
PY

echo "[demo] --- Admission draft excerpt (non-governing) ---"
head -n 45 "${DRAFT_YAML}"
