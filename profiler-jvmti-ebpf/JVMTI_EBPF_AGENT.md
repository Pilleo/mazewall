# JVMTI-eBPF Stack Profiler agent

This uses `JvmtiEbpfProfiler` in opt-in module `:profiler-jvmti-ebpf` (`-PincludeJvmtiEbpfProfiler=true`). It is not `HOTSPOT_AGENTLESS`. `AUTO` on core `MazewallProfiler` stays `USER_NOTIF`.

```kotlin
JvmtiEbpfProfiler.open(
    AgentOptions(
        agentLibrary = Path.of("/absolute/libmazewall_jvmti_ebpf_profiler.so"),
        captureProfile = "jdk25-unix-openat0",
        classpathEntries = listOf(Path.of("/absolute/app.jar")),
    ),
).use { profiler ->
    val result = profiler.profileCommand(listOf("java", "-cp", "/absolute/app.jar", "com.example.Main"))
    check(!result.coverage.complete)
    println(result.toProfileDocumentJson())
}
```

`profile { }` refuses. `toPolicy()` throws `IncompleteProfileException`. The result value is the child exit code.

## Build

```text
cmake -S profiler-jvmti-ebpf/native -B profiler-jvmti-ebpf/native/build
cmake --build profiler-jvmti-ebpf/native/build --target mazewall_jvmti_ebpf_profiler
./gradlew -PincludeJvmtiEbpfProfiler=true :profiler-jvmti-ebpf:installDist
```

## Run & PID namespace behavior

Run in the initial user namespace with `CAP_BPF`, `CAP_PERFMON`, or `CAP_SYS_ADMIN`. Rootful Docker with `--privileged --pid=host` satisfies this. `uid 0` inside a user namespace does not.

- In the initial PID namespace, `TierEBpfProgramBuilder` emits `bpf_get_current_pid_tgid()` (helper `14`).
- In a non-initial container PID namespace, `HostPidGate.resolveNamespaceFromProc()` reads `nsfs` `(st_dev, st_ino)` from `/proc/self/ns/pid` and `TierEBpfProgramBuilder` emits `bpf_get_ns_current_pid_tgid()` (helper `120`) for `AgentProfiler.runLive` / `JvmtiEbpfProfiler`, while `UprobeBinaryVerifier` validates mapped agent `(st_dev, st_ino)` via `/proc/<pid>/map_files`. Split-privilege registration files and privileged Docker fixture gates still default to `--pid=host`.

```text
env -u DOCKER_HOST -u DOCKER_CONTEXT docker --host unix:///var/run/docker.sock run --rm \
  --privileged --pid=host --entrypoint bash \
  -v "$PWD/profiler-jvmti-ebpf/native/build/libmazewall_jvmti_ebpf_profiler.so:/agent/libmazewall_jvmti_ebpf_profiler.so:ro" \
  -v "$PWD/profiler-jvmti-ebpf/build/install/jvmti-ebpf-daemon:/opt/jvmti-ebpf:ro" \
  mazewall-tier-e-rootful:latest -lc \
  '/opt/jvmti-ebpf/bin/jvmti-ebpf-tools agent-run \
    --agent /agent/libmazewall_jvmti_ebpf_profiler.so \
    --mode ebpf \
    --capture-profile jdk25-unix-openat0 \
    --classpath /absolute/app.jar \
    --out /tmp/report.json \
    -- java -cp /absolute/app.jar com.example.Main'
```

For unprivileged pure-JVMTI corridor discovery (zero `CAP_BPF`/eBPF, joins `MZOB` + `MZSE` strictly by `invocation_id`, defaults `--capture-profile` to `jdk25-unix-openat0`):

```text
/opt/jvmti-ebpf/bin/jvmti-ebpf-tools agent-run \
  --agent /absolute/libmazewall_jvmti_ebpf_profiler.so \
  --mode jvmti-only \
  --classpath /absolute/app.jar \
  --out /tmp/report.json \
  -- java -cp /absolute/app.jar com.example.Main
```

`--mode` accepts `ebpf` (default, fails closed without tracing eBPF), `jvmti-only` (unprivileged pure-JVMTI), or `jvmti-usernotif` (unprivileged Architecture B hybrid using `libmazewall_stack_slot.so` + `:profiler` `SUBPROCESS_USER_NOTIF`, passing `-agentpath:<so>=bootstrap=<abs-path>`). Modes are never downgraded silently. Unknown values exit `2`.

For unprivileged Architecture B hybrid discovery (zero `CAP_BPF`/eBPF, kernel-authoritative syscalls + exact JVM descriptors in TLS slot):

```text
/opt/jvmti-ebpf/bin/jvmti-ebpf-tools agent-run \
  --agent /absolute/libmazewall_stack_slot.so \
  --mode jvmti-usernotif \
  --classpath /absolute/app.jar \
  --out /tmp/report.json \
  -- java -cp /absolute/app.jar com.example.Main
```

The command must be a JVM invocation. In `--mode ebpf`, the tool inserts `-agentpath:/absolute/libmazewall_jvmti_ebpf_profiler.so=session=4d5a,session-bound-definitions,definitions=/absolute/definitions.mzse,mode=full-stream,ready-gate=/absolute/ready` as the first JVM argument. In `--mode jvmti-only`, it passes `open-boundary=<abs-path>` instead of `ready-gate=`.

A missing agent, refused attach, unmapped agent binary, or target exiting before attach fails the command without leaving a report. The workload is destroyed if still alive after a collection failure. All `live-stack=` options are unconditionally rejected by `libmazewall_jvmti_ebpf_profiler.so`.

## Seeding an operator-reviewed Live Corridor plan (`ADR-008`)

Raw `JvmtiEbpfProfiler` output stays permanently `policy_eligibility = false` and `coverage.complete = false`. The unified `pinned-artifacts.json` (`mazewall-artifacts/v1`, `PinnedArtifactsManifest`) pins `entry`, optional `read_root`/`live_dir`, and SHA-256-verified `module_path`/`class_path` JARs across profiling, plan export, and `libmazewall_manifest_probe.so` spec generation (`LiveCorridorBootstrap.renderProbeSpec(...)`).

```text
/opt/jvmti-ebpf/bin/jvmti-ebpf-tools agent-run \
  --agent /absolute/libmazewall_jvmti_ebpf_profiler.so \
  --artifacts /absolute/pinned-artifacts.json \
  --out /tmp/report.json \
  -- java -cp /absolute/app.jar com.example.Main

/opt/jvmti-ebpf/bin/jvmti-ebpf-tools corridor-plan \
  --profile /tmp/report.json \
  --artifacts /absolute/pinned-artifacts.json \
  --out /tmp/live-corridors.json

/opt/jvmti-ebpf/bin/jvmti-ebpf-tools corridor-plan \
  --verify /tmp/live-corridors.json \
  --artifacts /absolute/pinned-artifacts.json
```

When `--artifacts` is supplied to `agent-run` and `--mode` is omitted, it defaults to `jvmti-only` (without `--artifacts`, it still defaults to `ebpf`). `corridor-plan --artifacts` writes both `<out>` and an atomic `<out>.sha256` sidecar, and `--verify --artifacts` reads `<plan>.sha256` when neither `--sha256` nor `--sha256-file` is passed. The explicit `--entry`/`--pin-jar`/`--read-root`/`--sha256` flags remain supported.

`corridor-plan --verify` exits `0` on a valid SHA-256-pinned plan and `2` on any mismatch or forbidden frame. At runtime, `:enforcer` loads the reviewed plan via `LiveCorridorPlan.loadReviewed(...)` or `LiveCorridorBootstrap.loadReviewedPlan(planPath, sha256File)` and enforces it with `LiveCorridorBootstrap` and `libmazewall_live_stack.so`.
