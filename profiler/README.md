# mazewall-profiler

**Observe workloads and generate coverage-qualified policy candidates.**

Figuring out which system calls and filesystem paths your code uses by hand is error-prone. The profiler observes test workloads and generates candidates; collection completeness is not future-path coverage, trusted review approval or proof of enforcement. The canonical policy compiler preserves the JVM coordination floor.

> **Dev/test only.** Do not include the `:profiler` module as a production runtime dependency.

For event-correlated Java evidence on the pinned interpreter JVM, see the explicit
[HotSpot agentless backend](HOTSPOT_AGENTLESS.md). Its coverage is always incomplete
and its results cannot generate an enforceable policy.

---

## Quick Start

<!-- consumer: profiler-collect -->
```kotlin
import io.mazewall.profiler.api.MazewallProfiler

fun collectProfile(workload: () -> Unit) = MazewallProfiler.open().use { session ->
    session.profile { workload() }
}
```

Profile in a disposable test JVM before an application baseline that forbids the
profiler's child services. The synchronous `profile()` call finalizes its internal
collection session before returning the result. Closing the outer `MazewallProfiler`
facade prevents further use; it is not the collection-drain boundary. Neither
operation removes installed filters. Inspect `result.coverage` and its scope/warnings first.

Select the runtime on the profiled component **before** restrictive composition.
For a HotSpot JVM, normalize the template's executable-mapping floor explicitly:

<!-- consumer: profiler-convert -->
```kotlin
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.restrictFurtherWith
import io.mazewall.profiler.api.ProfilingResult

fun convertProfile(result: ProfilingResult<*>) = run {
    val profileBase = WorkerPolicyBuilder.denyList()
        .blockProcessCreation()
        .blockFilesystemMutations()
        .allowMmapExec()
        .build()
    println(result.toProfileDocumentJson()) // persist behavior AND measured coverage
    println(result.toDsl(basePolicyName = "profileBase", base = profileBase))
    val candidate = result.toPolicy(base = profileBase) // refuses incomplete coverage
    candidate.restrictFurtherWith(
        ProcessPolicyBuilder.denyList().blockNetwork().build(),
    )
}
```

`profileBase` in the emitted DSL refers to the base constructed above. Keep that
declaration with the generated code. For Native Image, call `.denyExecutableMappings()` on
both the base and restrictive component. An intersection cannot restore mapping
permission already denied by another component. Unrestricted JIT helper threads
do not prove mapping denial safe on every HotSpot worker.

After reviewing and validating the candidate against representative workloads,
prepare it in an explicitly bootstrapped owned runtime:

<!-- consumer: profiler-prepare -->
```kotlin
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.ManagedRuntime

fun prepareCandidate(
    runtime: ManagedRuntime,
    reviewedPolicy: Policy<PolicyScope.ThreadLocalOnly, Uncompiled>,
) = runtime.prepare(
    reviewedPolicy,
    DomainLimits(workers = 4, maxAdmissions = 64),
)
```

Use `domain.call(Callable { ... })` on an `InProcessDomain` for materialized
synchronous work. The [owned runtime recipe](../enforcer/README.md#owned-synchronous-workers)
defines bootstrap, admission, cancellation, physical end and bounded drain. Required
installation precedes body entry; review approval is not conferred by conversion.

---

## The Problem It Solves

A `Policy` is a BPF program loaded into the Linux kernel. Writing one by hand means:
- Knowing the exact syscall numbers for your CPU architecture
- Anticipating every path your library touches during lazy classloading
- Knowing which JVM coordination calls (`futex`, `sched_yield`, `madvise`) must never be blocked
- Getting it wrong → JVM deadlock, no stack trace, no recovery

The profiler handles all of this by observing the actual execution.

---

## Layer 1 (`ScopedProfiler`) & Layer 2 (`TestProfiler`)

OS-boundary test verification APIs (`ScopedProfiler` and `TestProfiler`, including `TestSupervisorDaemonMain --fd3`) live in the `:testing` module (`io.mazewall:testing`). See [testing/README.md](../testing/README.md) and [Testing with Mazewall](../docs/guides/testing-with-mazewall.md).

---

## Profiling Tiers

Three profiling strategies are available depending on your environment and what you need to discover:

| Tier | API | Best For | Privilege |
|------|-----|----------|-----------|
| **S (Recommended)** | `MazewallProfiler` (`MazewallProfiler.open().use { it.profile { } }`) | Standard synchronous workloads, accurate syscall + path capture | Unprivileged |
| **H (Hybrid)** | `ProfileStrategy.HYBRID_NO_URING` | Disable `io_uring` while profiling; allow `io_uring_*` at runtime and let Landlock bind paths | Unprivileged |
| **P (strace, internal)** | Not a session API | JVM-floor lab dump / USER_NOTIF-unavailable environments | Parent-child `ptrace` |
| **eBPF (recorded)** | `ProfileStrategy.EBPF` + `ebpfEventLog` | Compile a rootful sidecar log (`kind=uring ...`) | Capture needs host `CAP_BPF`; compile does not |
| **eBPF (live)** | `ProfileStrategy.EBPF` without a log | Not implemented — fails closed | Host `CAP_BPF` in the **init** user ns |

The operator API is `MazewallProfiler.open().use { it.profile { workload() } }`. There is no `profile(Class)` / `TraceableWorkload` contract.

Descendant strace is an internal floor probe (`DescendantStrace`), not how you profile application code. `AUTO` never selects STRACE.

`result.toPolicy()` and `result.toDsl()` refuse incomplete coverage (for example
`io_uring` syscalls with no destinations). There is no public `allowIncomplete`
override. Keep incomplete results as diagnostics; do not synthesize complete
coverage or use an internal test seam to authorize enforcement.

### Tier S — `USER_NOTIF` Daemon (Recommended)

The default. An out-of-process daemon intercepts every syscall on the profiled thread via the kernel's `SECCOMP_USER_NOTIF` interface. It captures both the syscall number and the resolved filesystem path (via `/proc/<pid>/fd/`), then releases the thread and lets it continue.

**Limitations:**
- `io_uring` operations bypass syscall interception (see [IO_URING_PROFILING.md](IO_URING_PROFILING.md) for solutions)
- Requires `ptrace_scope ≤ 1` or a container with `SYS_PTRACE` if cross-process path resolution is needed

### Tier P — Descendant `strace` Probe

Wraps a subprocess under `strace -f` and parses the syscall log stream asynchronously. Useful for tracing legacy workloads or child JVM processes without modifying their code.

---

## SBoB Output

The profiler's final output is a `BillOfBehavior` — a structured behavioral contract that lists observed syscalls, filesystem paths, and network endpoints. This is the JVM-native contribution to the [SBoB (Software Bill of Behavior)](../docs/presentation/article1-threat-model.md) concept.

<!-- consumer: profiler-exports -->
```kotlin
import io.mazewall.profiler.api.ProfilingResult

fun inspectProfile(result: ProfilingResult<*>) {
    val behavior = result.behavior

    behavior.syscalls        // Set<Syscall> — recorded syscall kinds
    behavior.opens           // Set<String> — resolved observed open paths
    behavior.fsWritePaths    // Set<String> — observed write paths
    behavior.connects        // Set<NetworkEndpoint> — observed connect destinations
    behavior.ioUringOps      // Set<String> — io_uring opcodes (eBPF collector only)

    behavior.toRuntimeProfileYaml("my-app") // String — standard SBOB v0.4.0 RuntimeProfile YAML
    behavior.toStackTracesJson()           // String — stacks associated with events
    result.toProfileDocumentJson()         // versioned behavior + measured coverage
}
```

The [standalone Portal diagnostics launcher](../docs/public-api.md#migration-from-native-and-platform-apis)
accepts `--complete-profile`. Supply `result.toProfileDocumentJson()` as shown
above so the worker can validate the measured coverage. `result.toRuntimeProfileYaml(...)`
or `behavior.toRuntimeProfileYaml(...)` exports the standard SBOB v0.4.0 `RuntimeProfile` YAML manifest.

`ProfileDocument.fromJson(profileDocumentJson)` restores both the SBoB and the complete
`ProfilingCoverage`. Portal workers reject a missing, legacy, plain-SBoB, or incomplete
document. The document is structured operator evidence, not a cryptographic signature.
Do not export `result.behavior.toPolicy()`/`toDsl()` without measured coverage:
their default absent evidence is incomplete. Result-level conversion retains the
collector's evidence but cannot prove unexecuted future paths, independent helpers,
or late asynchronous work. Generic permission errors are inferred diagnostics;
only correlated observed events identify the intercepted operation.

---

## Technical Architecture

For detailed design and lifecycle rules, see [docs/architecture/profiler-usernotif.md](../docs/architecture/profiler-usernotif.md).

- **`Profiler` / `ProfilerDaemon`**: Implements the out-of-process `USER_NOTIF` engine. The daemon receives the seccomp listener FD via UNIX socket `SCM_RIGHTS` passing, intercepts trapped syscalls, resolves paths via `process_vm_readv`, and sends an ACK back to release the worker thread.
- **`ProfilerTraceListener`**: Bridge between the daemon and the JVM — receives `TraceEvent`s and correlates them with JVM stack traces via `ThreadRegistry`.
- **`MazewallProfiler`**: Owned session, strategy selection, coverage on the result. eBPF fails closed until a collector exists.
- **`DescendantStrace` / `StraceCollector`**: Internal child-JVM `strace -f` tooling (`src/tooling`) for floor dumps (traces `file,network,io_uring_setup,io_uring_enter,io_uring_register` with streaming parsing). Not part of the runtime JAR or operator API.
- **`BobCompiler` / `BillOfBehavior`**: Deduplicates raw high-frequency syscall streams and compiles the structured behavioral contract.

Layer 1 `ScopedProfiler` and Layer 2 `TestProfiler` live in `:testing` ([testing/README.md](../testing/README.md)). For the critical ACK loop architecture and deadlock prevention rules, see [docs/architecture/usernotif-liveness.md](../docs/architecture/usernotif-liveness.md) and [docs/architecture/overview.md](../docs/architecture/overview.md).

---

## Source Tree

> Use `./scripts/sg.sh` (`ast-grep`) or `jbcontext` (`code_search`) to explore unfamiliar subsystems or call sites.

```
profiler/src/
├── main/kotlin/io/mazewall/profiler/
│   ├── api/                 # MazewallProfiler, BillOfBehavior, ProfilingResult
│   ├── compiler/            # BobCompiler, StraceLogParser, SubprocessSpecCompiler, RuntimeProfileExporter
│   ├── internal/
│   │   ├── engine/          # USER_NOTIF daemon & session handlers
│   │   └── ...              # TraceEventQueue (intrinsic monitor, no kotlinx-coroutines), ProfilerTraceListener
│   └── triage/              # Internal diagnostic tooling
└── tooling/kotlin/io/mazewall/profiler/
    ├── api/TraceableWorkload.kt
    ├── collector/StraceCollector.kt
    ├── internal/DescendantStrace.kt
    └── strace/StraceWorkloadRunner.kt
```



## Testing

```bash
# Unit tests (no kernel interaction)
./gradlew :profiler:test

# Full integration suite (requires Podman/container, Linux 5.0+)
./scripts/run_containerized_tests.sh :profiler:integrationTest

# Isolated fresh-JVM suites (Linux 5.13+ with Landlock ABI v1+ & SECCOMP_RET_USER_NOTIF)
./gradlew :profiler:freshJvmTest
```
