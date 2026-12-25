# `profiler/jvm-enricher` — JVM Stack Enricher & Kubescape/SBOB Merger

Standalone Linux `x86_64` Go + eBPF collector (`mw-jvm-enricher`) paired with an unprivileged zero-capability merger (`mw-kubescape-merge`) for attaching HotSpot Java call stacks onto Kubescape `ContainerProfile` / `NetworkNeighborhood` and SBOB 0.4.0 `RuntimeProfile` artifacts.

## Architecture & Security Model

- **Two-container privilege split (Option A2):**
  - `mw-jvm-enricher` (privileged node reader, `hostPID: true`, zero Kubernetes credentials, zero CA certificates, zero egress sockets): monitors pinned Temurin 25 JVMs via eBPF kprobes + `opentelemetry-ebpf-profiler` HotSpot unwinding and flushes bounded periodic `delta-*.v1.json` files (carrying node-level `unpinned_rejections` at the document root without emitting phantom `cgroup_id=0` containers).
  - `mw-kubescape-merge` (non-root `65532:65532`, `cap_drop: ["ALL"]`, `readOnlyRootFilesystem: true`, `256 MiB` limit with `GOMEMLIMIT=180MiB`, `256Mi` `mw-output` `emptyDir`, `gcr.io/distroless/static-debian13:nonroot` CA certs base, zero `cilium/ebpf` or `ebpf-profiler` dependencies): consumes delta files idempotently via stack-deduplicated streaming `.merger-state.json` (with per-class + global observation caps, persistent Layer 2 adaptive ephemeral collapse, and cached workload identities across pod GC), joins observations on demand against unified Kubescape `1.43.0` `ContainerProfile` or legacy `ApplicationProfile` + `NetworkNeighborhood` objects (`--kubescape-join`), writes `manifest.json` alongside JSON/YAML/SBOB 0.4.0 artifacts, exports bundles via `mw-kubescape-merge export` or opt-in loopback `--artifacts-listen-addr`, and queries Pod/ReplicaSet metadata (`resourceVersion=0`) over stdlib HTTPS (`--k8s-resolve`).
- **Direct OTel + `cilium/ebpf` engine (Option 2C):** Shares `profiler/enricher-core/` (`allowlist`, `preflight`, `discovery`, `schema`, `aggregate`, `overlay`, `patches/otel/` — only `golang.org/x/sys`). Wires `github.com/cilium/ebpf` and pinned `github.com/inspektor-gadget/opentelemetry-ebpf-profiler` (`ig-20261208` / `69731273afc6`) directly via `prepare-otel` (`ValidateGoModPin` fails closed on `go.mod` drift), 5 shared `--fuzz=0` patches in `../enricher-core/patches/otel/` (`pr-2251-hotspot-ptrcheck.patch`, `ig-generic-params-ringbuf-drop.patch`, `hotspot-recordingreader-growth.patch`, `hotspot-pcdesc-stride.patch`, `hotspot-scope-bounds.patch`), and local `patches/otel-hotspot-quality.patch` with zero `inspektor-gadget` or `containerd` dependencies (`internal/deps_isolation_test.go`). Correlation IDs come natively from `ig-20261208`'s `dedup_trace` + `meta.ContextValues[0]` (the legacy `otel-correlation-ids.patch` is retired).
- **Fail-closed JVM allowlist (Option 3A):** Defaults to pinned Eclipse Temurin `25.0.4.1+1-LTS` (`Build-ID: e4dad22744e32e4d71755f4a58c5cf1f1d336f87`, `SHA-256: 5e0fb6e83a5676090f28ff0b453e9199df06af1ff90d473c1b9837e41096114c`) opened safely through `/proc/<pid>/map_files/<start>-<end>`. Unpinned JVMs are rejected per-target (`ErrUnpinnedJVM`) without crashing healthy targets; global kernel `EPERM`/`EACCES` fails closed.
- **Observational-only invariant:** All collector deltas and merged outputs unconditionally report `policy_eligibility: false` and `coverage_complete: false`. Unmatched observations are preserved rather than silently dropped.

## Hooked Kernel Surface & Bounds

- **Kprobes (`bpf/jvm_enricher.bpf.c`, 17 probes):** `__x64_sys_openat`, `__x64_sys_openat2`, `__x64_sys_unlink`, `__x64_sys_unlinkat`, `__x64_sys_rmdir`, `__x64_sys_mkdir`, `__x64_sys_mkdirat`, `__x64_sys_rename`, `__x64_sys_renameat`, `__x64_sys_renameat2`, `__x64_sys_connect`, `__x64_sys_bind`, `__x64_sys_clone3`, `__x64_sys_vfork`, `__x64_sys_clone`, `__x64_sys_execve`, `__x64_sys_execveat` (`tracepoint/sched/sched_process_exec` added when `--discover` is enabled).
- **`ProcessBuilder` correlation:** Two-stage `spawn_inflight` tracking correlates `posix_spawn` (`clone3`/`vfork`/`clone`) -> `/lib/jspawnhelper` -> target `execve`/`execveat` back to the initiating Java stack while filtering intermediate `jspawnhelper` noise unless `--include-jspawnhelper` is set.
- **Normalization & Quotas (`internal/aggregate/`, `internal/schema/`, `internal/merge/`):** Protected prefixes (`/etc`, `/proc/self`, `/var/run/secrets`, `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/lib`, `/usr/lib`) stay literal; `/proc/<pid>` and `/proc/<pid>/task/<tid>` plus volatile UUID/hex/`>=5`-digit numeric segments collapse outside protected prefixes; `AT_FDCWD` relative paths keep their `relative:` prefix and `O_PATH` suppresses synthetic `O_RDONLY`; synthetic `jdk.proxy`/`$$Lambda` frame names normalize cleanly; Layer 1 & Layer 2 adaptive ephemeral port collapse (`>= 32768`, loopback threshold `4`, remote threshold `16`) bounds high-churn client ports while emitting portless `{protocol: TCP}` SBOB entries; merger enforces per-class quotas (`open: 2048`, `exec: 512`, `net: 1536`), `maxTotalObservations: 16384`, up to `256` partitions (`4096` unique observations/partition), and chronological delta retention GC defaults to `256` files / `128 MiB`.

## CLI Flags & Endpoints

### `mw-jvm-enricher`
- `--pid <csv>` and/or `--discover` (zero-egress `/proc` + `sched_process_exec` discovery)
- `--jvm-allowlist <path>` (optional JSON override)
- `--duration <dur>` (default `15s`; `0` runs until `SIGINT`/`SIGTERM`)
- `--cooldown-ms <ms>` (default `100`), `--cooldown-burst <n>` (default `8`)
- `--capture-argv` (opt-in redacted argv capture with `exec_args_truncated` flagging; path-only by default), `--include-jspawnhelper`
- `--output <file>` (single-shot report) or `--output-dir <dir>` with `--flush-interval` (`15s`), `--node-name`, `--max-delta-files` (`256`), `--max-delta-bytes` (`134217728`)
- `--listen-addr <addr>` (disabled by default; e.g. `127.0.0.1:9090` serves `/healthz`, `/readyz`, and Prometheus text `/metrics`)

### `mw-kubescape-merge`
- `--deltas-dir <dir>`, `--output-dir <dir>`
- `--profile <yaml|json>` (static fallback; accepts unified Kubescape `1.43.0` `ContainerProfile` or legacy `ApplicationProfile`), `--network-neighborhood <yaml|json>` (accepts `NetworkNeighborhood` or `ContainerProfile`)
- `--container-map <json>` (local/Docker identity map) and/or `--k8s-resolve` (watch-cache `resourceVersion=0` Pod/ReplicaSet resolver with projected SA token reload, `lastState.terminated`, and init/ephemeral container support)
- `--kubescape-join` (demand-driven in-cluster lookup against `spdx.softwarecomposition.kubescape.io/v1beta1` `ContainerProfile`, falling back on `404` to `ApplicationProfile`/`NetworkNeighborhood`; enabled in `deploy/daemonset.yaml`; requires `--k8s-resolve`)
- `--node-name <name>` (optional `spec.nodeName` `fieldSelector` scope when `--k8s-resolve` is enabled)
- `--listen-addr <addr>` (optional HTTP `/healthz`, `/readyz`, and `/metrics` including `mw_merger_kubescape_workloads_joined`; `deploy/daemonset.yaml` uses `0.0.0.0:9091`)
- `--artifacts-listen-addr <loopback:port>` (opt-in, disabled by default; strictly requires loopback host `127.0.0.1`/`::1`/`localhost` and serves read-only `/v1/manifest.json`, `/v1/enrichment.json`, `/v1/export.tar.gz`, `/v1/files/<relpath>`)
- `--emit-sbob` (writes per-workload isolated `sbob/<slug>.sbob040.yaml` + `sbob/index.json` conformant with SBOB 0.4.0 `profiles.sbob/v1beta1`, plus `runtime-profile.sbob040.yaml` when exactly one workload is present), `--subject <container|host>`
- `--emit-yaml` (default `true`; `deploy/daemonset.yaml` sets `false`), `--pretty` (default `true`; `deploy/daemonset.yaml` sets `false`), `--max-partitions`, `--max-obs-per-partition`
- `--once` or `--interval <dur>` (default `30s`)
- Subcommand `mw-kubescape-merge export [--output-dir=/var/run/mw-output] [--format=tar.gz|manifest|json] [--file=<relpath>]`: streams verified `manifest.json`-indexed artifacts to stdout without exposing `.merger-state.json`.

### `mw-pin-jvm` (Operator Allowlist Pinning CLI)
- `generate`: `--path <libjvm.so|JAVA_HOME>` or `--pid <pid>`, `--label <name>` (optional for `<JAVA_HOME>/release`), `--base <allowlist.json>`, `--include-default`, `--output <file>`
- `verify`: `--allowlist <allowlist.json>` (defaults to built-in Temurin 25), optional `--path <libjvm.so|JAVA_HOME>` or `--pid <pid>`

## Build, Verification & Measured Local Soak

```bash
# Prepare patched OTel checkout, compile eBPF, run race unit + sbob-go conformance tests & vuln scan, build static binaries
make -C profiler/jvm-enricher unit vuln build

# Cross-validate committed golden SBOB 0.4.0 fixtures against :enforcer SbobParser/SbobProjector
./gradlew :enforcer:test --tests io.mazewall.enforcer.api.JvmEnricherSbobInteropTest

# Multi-syscall proof (openat, openat2, bind:0, TCP/UDP connect, ProcessBuilder execve, unpinned & UID-0 & --discover controls)
./profiler/jvm-enricher/scripts/local-proof.sh

# 65s containerized two-container Kubescape soak (from-scratch images, observability, --network=none zero-egress, 0-cap merger)
./profiler/jvm-enricher/scripts/local-kubescape-soak.sh
```

Measured local verification results on Linux `7.2.11` / Temurin `25.0.4.1+1-LTS`:
- Static binaries: `build/mw-jvm-enricher`, `build/mw-kubescape-merge`, `build/mw-pin-jvm`.
- Conformance: validated with `github.com/k8sstormcenter/sbob-go v0.9.1` (`profile.Validate` + `match`) and projected through `:enforcer`'s `SbobParser`/`SbobProjector`.
- 65s containerized soak (`local-kubescape-soak.sh`): `windows=5`, `resolved=1337`, `cold_unready=1`, `timeouts=0`, `mismatches=0`, `ratio=0.999`, `matched=7`, reader RSS `177.9 MiB`, `--network=none` zero-egress `resolved=217`, `govulncheck` `0` vulnerabilities.
- MicroK8s `v1.35.6` (`containerd 2.1.6` cgroupfs, Calico CNI) + Kubescape `1.43.0` (`storage:v0.0.451`) live cluster validation on Linux `7.2.11`: validated unmodified `deploy/daemonset.yaml` (`443`/`6443`/`16443` egress, unique probe port names, `GOMEMLIMIT`, `--kubescape-join`, `--emit-yaml=false`, `--pretty=false`), FFM `openat2` + `openat`/`connect`/`bind`/`execve` unwinding, live in-cluster `ContainerProfile` join (`mw_merger_kubescape_workloads_joined`), and verified artifact bundle extraction (`mw-kubescape-merge export` & opt-in loopback `--artifacts-listen-addr`).

## 3-Stage Upstreaming Blueprint

Once validated in external Kubescape clusters, upstream incrementally in this exact order:
1. **`open-telemetry/opentelemetry-ebpf-profiler` & `inspektor-gadget/opentelemetry-ebpf-profiler`:** Upstreamed/pinned patch stack on `ig-20261208` (`pr-2251-hotspot-ptrcheck.patch`, `ig-generic-params-ringbuf-drop.patch`, `hotspot-recordingreader-growth.patch`, `hotspot-pcdesc-stride.patch`, `hotspot-scope-bounds.patch` in `../enricher-core/patches/otel/`), plus Mazewall's local `HotSpotQuality` overlay (`patches/otel-hotspot-quality.patch`). The legacy `otel-correlation-ids.patch` and `identity.go.txt` additions are retired.
2. **`inspektor-gadget` / `kubescape/inspektor-gadget`:** Port the proven kprobe hooks (`openat2`, `connect`/`bind`, two-stage `clone3`+`jspawnhelper` exec correlation) as bounded syscall events carrying OTel correlation IDs.
3. **`kubescape/node-agent` & `kubescape/storage`:** Propose the soak-proven `jvm-stack-enrichment.v1` / SBOB 0.4.0 join schema for unprivileged attachment onto persisted `ContainerProfile` / `ApplicationProfile` / `NetworkNeighborhood` objects.
