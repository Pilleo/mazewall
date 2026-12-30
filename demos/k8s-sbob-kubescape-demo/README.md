# End-to-End Kubernetes / Spring Boot SBoB + Kubescape Demo

Self-contained, non-Gradle runnable walkthrough proving Mazewall's **observe-in-Kubernetes → reconcile → non-governing admission draft** loop on MicroK8s:

1. **Seal & Explain (`sbob seal-jar`, `sbob explain`):** Compiles a Spring Boot 4.2 AOT-layout `OrderDemoApp` inside pinned Temurin 25, seals it with `:sbob:spring-boot`'s `SpringBootAotFrameworkAdapter`, prunes unreachable `DeadDiagnosticGadget` (`ProcessBuilder`), and emits `sbob-sinksites.json`.
2. **Deploy (`chart/` + `values-microk8s.yaml`):** Renders a lean Helm v3 chart into an ephemeral `restricted` Pod Security namespace (`runAsUser: 65532`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`). The ~6 KB classes JAR is mounted via `ConfigMap` — zero `hostPath`, zero `sudo`, zero `microk8s ctr` image import.
3. **Observe out-of-band (`mw-jvm-enricher`):** Captures the live Pod JVM's syscalls and HotSpot 25 stacks via zero-mount privileged Docker (`docker cp`), leaving zero root-owned files on the host.
4. **Native Kubescape CRD round-trip:** Projects captured observations into a native `spdx.softwarecomposition.kubescape.io/v1beta1` `ContainerProfile` JSON, creates it on the Kubernetes API server, and fetches it back with `kubectl get containerprofile -o yaml`.
5. **Reconcile & synthesize (`sbob reconcile --fail-on-escape`):** Parses the API-server YAML via hardened `KubescapeCrdDocumentParser` and asserts:
   - `readOrderConfig` → `OBSERVED` / `MODE_B_LIVE_CANDIDATE`
   - `writeAuditEntry` & `callLedger` → `OBSERVED` / `PORTAL_ISOLATION_REQUIRED`
   - `failoverLedger` → `UNOBSERVED` / `UNEXERCISED_STEADY_STATE` (`failover-ledger.internal:8443`)
   - Zero `OutOfModelEscape`s, `policyEligibility: false`, `governing: false`, and no `sbob/managed-by: User` stamp in the synthesized admission draft YAML.

## Prerequisites & Quickstart

```bash
./gradlew --max-workers=4 :sbob:cli:installDist :sbob:spring-boot:jar
make -C profiler/jvm-enricher build
./demos/k8s-sbob-kubescape-demo/run-demo.sh
```

Useful flags: `--duration=10s`, `--port=18080`, `--keep-artifacts`.

Requires: Linux host with Docker (`unix:///var/run/docker.sock`), MicroK8s with a `Ready` node, and `helm` (or `microk8s helm3`). If a `ContainerProfile` CRD already exists on the cluster (e.g., Kubescape Operator installed), `run-demo.sh` automatically passes `--set kubescapeCrd.install=false` so it never modifies or deletes the cluster's CRD.

## Production Handoff (DaemonSet + Kubescape Operator)

This chart intentionally avoids duplicating [`profiler/jvm-enricher/deploy/daemonset.yaml`](../../profiler/jvm-enricher/deploy/daemonset.yaml) and never embeds a privileged eBPF sidecar inside the application Pod namespace:

```bash
helm upgrade --install kubescape kubescape/kubescape-operator \
  -n kubescape --create-namespace \
  -f demos/k8s-sbob-kubescape-demo/overlays/kubescape-values.yaml
kubectl apply -f profiler/jvm-enricher/deploy/daemonset.yaml
```

## Honest Limits

- Runtime reconciliation (`sbob reconcile`) is **always non-governing** (`policy-eligibility: "false"`): it binds observed values and flags escapes, never widens static effect ceilings.
- This demo focuses on **observe → reconcile → draft** inside a `restricted` Pod. Live Stage K0/K1 nested Seccomp/Landlock enforcement inside Kubernetes additionally requires installing a node-level `Localhost` seccomp profile (covered on host/container by [`:demos:sbob-demo`](../sbob-demo/README.md) and `:sbob:spring-boot:kernelCheck`).
