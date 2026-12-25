# Tier E agent profiler

This uses `JvmtiEbpfProfiler` in opt-in module `:profiler-jvmti-ebpf` (`-PincludeJvmtiEbpfProfiler=true`). It is not `EBPF` and not `HOTSPOT_AGENTLESS`. `AUTO` on core `MazewallProfiler` stays `USER_NOTIF`.

```kotlin
JvmtiEbpfProfiler.open(
    AgentOptions(Path.of("/absolute/libmazewall_jvmti_ebpf_profiler.so")),
).use { profiler ->
    val result = profiler.profileCommand(listOf("java", "-cp", "/absolute/app.jar", "com.example.Main"))
    check(!result.coverage.complete)
    println(result.toProfileDocumentJson())
}
```

`profile { }` refuses. `toPolicy()` refuses. The result value is the child exit code.

Build the agent, then install the tool:

```text
cmake -S profiler-jvmti-ebpf/native -B profiler-jvmti-ebpf/native/build
cmake --build profiler-jvmti-ebpf/native/build --target mazewall_jvmti_ebpf_profiler
./gradlew -PincludeJvmtiEbpfProfiler=true :profiler-jvmti-ebpf:installDist
```

Run it in the initial user namespace with `CAP_BPF`, `CAP_PERFMON`, or `CAP_SYS_ADMIN`. Rootful Docker with `--privileged --pid=host` has that. uid 0 inside a user namespace does not. A container without the initial PID namespace is refused before launch. The runner chooses the definitions path. The agent writes that file at exit. The definitions path is optional. When set, it must not already exist, and its directory must.

```text
env -u DOCKER_HOST -u DOCKER_CONTEXT docker --host unix:///var/run/docker.sock run --rm \
  --privileged --pid=host --entrypoint bash \
  -v "$PWD/profiler-jvmti-ebpf/native/build/libmazewall_jvmti_ebpf_profiler.so:/agent/libmazewall_jvmti_ebpf_profiler.so:ro" \
  -v "$PWD/profiler-jvmti-ebpf/build/install/jvmti-ebpf-daemon:/opt/tier-e:ro" \
  mazewall-tier-e-rootful:latest -lc \
  '/opt/tier-e/bin/jvmti-ebpf-tools agent-run \
    --agent /agent/libmazewall_jvmti_ebpf_profiler.so \
    --out /tmp/report.json \
    -- java -cp /absolute/app.jar com.example.Main'
```

The command must be a JVM invocation. The tool inserts this as the first JVM argument:

```text
-agentpath:/absolute/libmazewall_jvmti_ebpf_profiler.so=session=4d5a,session-bound-definitions,definitions=/absolute/definitions.mzse,mode=full-stream,ready-gate=/absolute/ready
```

Collection needs the same privilege as the existing Tier E daemon. A missing agent, a refused attach, or a target that exits before attach fails the command and does not leave a report. The workload is destroyed if it is still alive after a collection failure.

The report is observational. `policy_eligibility` and `coverage_complete` stay false. `toPolicy()` is not this path. The process exit code is the workload's exit code after a finished collection.

Inline mode is not the operator default. Live-stack options are refused by this recipe. Rootful collection remains the existing `TierEEndToEndIntegrationTest` gate. This note does not rerun that gate and does not qualify it.
