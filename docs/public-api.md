# Public API

See the [stability policy](../STABILITY.md) for compatibility and runtime qualification.

## Preview and legacy APIs

- **Enforcer preview** uses `ProcessLockdown.install(Preset, RuntimeProfile)` with a curated preset and `HOTSPOT_JIT`. The installation reports filter depth and architecture. [Enforcer quickstart](../enforcer/README.md#process-wide-lockdown-at-startup)
- **Profiler preview** uses synchronous `USER_NOTIF` through `MazewallProfiler.open` and `profile`. Inspect coverage and the profile document before using the observations in policy design. [Profiler quickstart](../profiler/README.md#quick-start)
- **Legacy standalone snapshot — [`:lockdown`](../lockdown/README.md) (`io.mazewall:mazewall-lockdown`):**
  - Public package: `io.mazewall.lockdown` (`Mazewall`, `ProcessPolicy`, `LockdownPreset`, `LockdownSyscall`, `RuntimeProfile`, `ProcessInstallation`, `MazewallInstallationException`).
  - Install explicitly with `Mazewall.installOnProcess(first, ...more)` on a startup platform thread before readiness. The `ProcessInstallation` receipt reports `filterDepth()` and `architecture()`; it cannot uninstall the filter.
  - Select a preset (`ProcessPolicy.elasticsearch`, `ProcessPolicy.openSearch`, `ProcessPolicy.denyProcessCreation`, `ProcessPolicy.fromPreset`). Inspect its syscall set with `LockdownPreset.defaultBlockedSyscalls()` or `ProcessPolicy.blockedSyscalls()`, then customize it with `block` or `unblock` before installation. These methods return new policies; they cannot relax an installed filter.
  - Pre-install validation fails closed with `MazewallInstallationException` when `-XX:OnError` / `-XX:OnOutOfMemoryError` is active on a no-exec policy, and `PR_SET_NO_NEW_PRIVS` denials fall back to verifying `PR_GET_NO_NEW_PRIVS == 1` for pre-locked containers without relaxing security.
  - Has zero project dependencies beyond `kotlin-stdlib`, targets JDK 22 bytecode, and is guarded by `lockdown/api/lockdown.api`, `verifySupportedApiSurface`, and `verifyLockdownPublication`.
- **Experimental features — `:enforcer`, `:profiler`, `:portals:*`, `:integrations:*`:**
  - Retained in-repository for active development and evaluation (Landlock, thread-scoped workers, `USER_NOTIF` stacktrace supervision, profiling, and out-of-process portals).
  - Enforcer, Profiler, and Portal have checked-in ABI baselines and run through `verifySupportedApiSurface`.
- **Internal — `:platform`, `io.mazewall.ffi.*`, `io.mazewall.seccomp.*`, `io.mazewall.platform.*`, `*.internal.*`:**
  - Private implementation details with no compatibility guarantee. Inside `:lockdown`, internalized core classes carry Kotlin `internal` visibility and never appear in `lockdown/api/lockdown.api`.

## In-Repository Experimental Surface (`0.1.0-SNAPSHOT` modules)

Supported in-repo experimental contracts across the evaluation modules are limited to:

- `io.mazewall`: configuration, policies, installation assessment and receipts;
- `io.mazewall.enforcer.api` and `io.mazewall.enforcer.diagnostics`: contained execution, violations and diagnostics;
- `io.mazewall.profiler.api`: profiling options, sessions, results and behavioural evidence;
- `io.mazewall.portal`: Portal application types and the generated-code bridges below.

Native engines, syscalls, FFM layouts, descriptor ownership, BPF programs, daemon protocols, attribution, replay and collector types are implementation details. They are not extension points and may change without compatibility notice. The Tier E daemon launcher is an executable JVM entrypoint, not a library API.

The checked-in Kotlin ABI dumps in `lockdown/api`, `enforcer/api`, `profiler/api`, `platform/api`, and the three Portal projects are enforced compatibility baselines. A deliberate public API change must update the relevant dump and this document in the same review.

### Portal application and generated-code ABI

- [Runtime](/portals/runtime/api/runtime.api) covers configuration and its Java overloads and Kotlin default bridges, service lookup and typed submission, grants, results, diagnostics, and profiles. Generated stubs and dispatchers also link to the broker, operation, request writer, codec, method, and exception-mapping types in that snapshot.
- [Codegen](/portals/codegen/api/codegen.api) covers the plugin entry point, its DSL for service registration and group catalogs, and the host-call rules. Task implementations and generator internals can evolve with the plugin.
- [Worker](/portals/worker/api/worker.api) covers the bundled launcher and factory contracts and the generated-configuration check used by the plugin. Applications use the runtime and generated service stubs. The launcher and generated-code bridges are maintained for artifact linkage.

These are in-repository baselines for experimental artifacts under the [stability policy](../STABILITY.md). The [packaged upgrade check](../tests/consumers/portal-plugin/README.md#compiled-consumer-upgrade-check) runs preserved Java and Kotlin binaries against a candidate host runtime.

## Migration from native and platform APIs

Direct imports of `platform`, `core`, `ffi`, syscall, BPF, daemon, attribution,
replay, and collector implementation types were removed in `0.1.0-SNAPSHOT`.
Applications must install containment through `Mazewall` and inspect receipts,
diagnostics, and violations through the enforcer facade. Profiling must start
through `MazewallProfiler` and consume its session, result, evidence, and
coverage contracts.

For a standalone diagnostic worker, persist `ProfilingResult.toProfileDocumentJson()`
and use the opt-in launcher from a MazeWall checkout. Pass the control socket
and document path as worker arguments.

```bash
./gradlew :portals:worker:runPortalProfileDiagnostics \
  --args='/absolute/control.sock --complete-profile /absolute/profile.json'
```

The `--complete-profile` option moved from `PortalWorkerMain` to this launcher.
The converter rejects plain `BillOfBehavior.toJson()`, legacy attestation markers,
and incomplete measured coverage. Broker-managed workers use the fixed baseline.
The production worker and Codegen plugin resolve without Profiler.

When an application combines a process-wide baseline with later thread-scoped
stacktrace-scoped policies, call `Supervision.prepareSupervisor()` before installing
the permanent baseline. It starts required supervision without exposing daemon
state, descriptors, or protocol types.

Repository implementation modules may use narrowly configured Kotlin friend
access while compiling their own production and test code. Published consumers
never receive that friend access. Enforcer, Profiler, and Portal Runtime expose
`platform` on the consumer compile classpath because supported signatures refer
to its value types. The supported platform types are `Syscall`, `SeccompAction`,
`Arch`, `SandboxedPath`, and `Pid`. Portal's existing operator launch-profile
constructor also links to `JvmLaunchPreparation`. Native engines, raw descriptor
owners, and the rest of the platform packages remain implementation details.

`verifySupportedApiSurface` runs with the normal `check` gate after Kotlin ABI
validation. It checks implementation namespaces and restricts platform references
in the Enforcer, Profiler, and Portal snapshots to the supported names above.
