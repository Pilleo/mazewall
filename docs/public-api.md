# Public API

See the [stability policy](../STABILITY.md) for compatibility and runtime qualification.

## Preview and legacy APIs

- **Enforcer preview** uses `ProcessLockdown.install(Preset)` or `ProcessLockdown.builder(Preset)` with one of the three presets (`MAZEWALL`, `ELASTICSEARCH`, `OPENSEARCH`). The returned `ProcessLockdown.Receipt` reports filter depth, architecture, `landlock`, and `spawnerChannelOpen`. [Enforcer quickstart](../enforcer/README.md#process-wide-lockdown-at-startup)
- **Profiler preview** uses synchronous `USER_NOTIF` through `MazewallProfiler.open` and `profile`. Inspect coverage and the profile document before using the observations in policy design. [Profiler quickstart](../profiler/README.md#quick-start)
- **Experimental subprocess confinement (`MazewallProcess`)** exposes `MazewallProcess`, `ProcessSandboxSpec`, `SandboxedProcess`, `ProcessNetworkPolicy`, `ProcAccess`, and `ProcessDegradedPolicy` in `dev.mazewall.enforcer.api` under dual opt-in (`@MazewallExperimental` for Kotlin compiler error enforcement and `@ApiStatus.Experimental` for Java IDE/static-analysis inspection). [Subprocess guide](../enforcer/README.md#confining-external-subprocesses-mazewallprocess-experimental)
- **Experimental pre-lockdown catalog spawner (`SealedProcessSpawner`)** exposes `SealedProcessSpawner`, `SealedCommandTemplate`, `ArgSegment`, and `ArgSlot` (`EnumChoice`, `BoundedInt`, `Token`, `ScopedPath`) in `dev.mazewall.enforcer.api` under dual opt-in (`@MazewallExperimental` + `@ApiStatus.Experimental`) so callers can open a fixed command catalog before `ProcessLockdown.install(...)` while recording `spawnerChannelOpen = true` on `ProcessLockdown.Receipt`. See [the sealed spawner design](architecture/proposal-sealed-process-spawner.md).
- **Experimental features — `:enforcer`, `:profiler`, `:kernelhound` (optional SBoB/Portal bridges), `:portals:*`, `:integrations:*`:**
  - Retained in-repository for active development and evaluation (Landlock, thread-scoped workers, `USER_NOTIF` stacktrace supervision, profiling, OS-boundary test assertions, and out-of-process portals).
  - Enforcer, Profiler, KernelHound, and Portal have checked-in ABI baselines and run through `verifySupportedApiSurface`.
- **Internal — `:platform`, `dev.mazewall.ffi.*`, `dev.mazewall.seccomp.*`, `dev.mazewall.platform.*`, `*.internal.*`:**
  - Private implementation details with no compatibility guarantee.

## In-Repository Experimental Surface (`0.1.0-SNAPSHOT` modules)

Supported in-repo contracts across the evaluation modules are limited to:

- `dev.mazewall.enforcer.api` and `dev.mazewall.enforcer.api.execution`: `ProcessLockdown`, `InProcessDomain`, `ManagedRuntime`, `SandboxedProcess`, `SealedProcessSpawner`, `ContainmentViolationDetector`, policies, receipts, and diagnostics;
- `dev.mazewall.profiler.api`: profiling options, sessions, results and behavioural evidence;
- `dev.mazewall.kernelhound.api`: graduated core Layer 1 `ScopedProfiler` and Layer 2 `KernelHound`, plus `@MazewallExperimental` optional bridges `SbobKernelHound` and `PortalKernelHound`;
- `dev.mazewall.portal`: Portal application types and the generated-code bridges below.

Native engines, syscalls, FFM layouts, descriptor ownership, BPF programs, daemon protocols, attribution, replay and collector types are implementation details. They are not extension points and may change without compatibility notice. The Tier E daemon launcher is an executable JVM entrypoint, not a library API.

The checked-in Kotlin ABI dumps in `enforcer/api`, `profiler/api`, `kernelhound/api`, `platform/api`, and the Portal projects are enforced compatibility baselines. A deliberate public API change must update the relevant dump and this document in the same review.

### Portal application and generated-code ABI

- [Runtime](/portals/runtime/api/runtime.api) covers configuration and its Java overloads and Kotlin default bridges, service lookup and typed submission, codegen-free `RawPortal` and `RawPortalHandler`, grants, results, diagnostics, and profiles. Generated stubs and dispatchers also link to the broker, operation, request writer, codec, method, and exception-mapping types in that snapshot.
- [Codegen](/portals/codegen/api/codegen.api) covers the plugin entry point, its DSL for service registration and group catalogs, and the host-call rules. Task implementations and generator internals can evolve with the plugin.
- [Worker](/portals/worker/api/worker.api) covers the bundled launcher and factory contracts and the generated-configuration check used by the plugin. Applications use the runtime and generated service stubs. The launcher and generated-code bridges are maintained for artifact linkage.

These are in-repository baselines for experimental artifacts under the [stability policy](../STABILITY.md). The [packaged upgrade check](../tests/consumers/portal-plugin/README.md#compiled-consumer-upgrade-check) runs preserved Java and Kotlin binaries against a candidate host runtime.

### KernelHound (`:kernelhound`) public API

Snapshot: [kernelhound.api](/kernelhound/api/kernelhound.api). Core Layer 1 (`ScopedProfiler`) and Layer 2 (`KernelHound`) public APIs are graduated (no `@MazewallExperimental` / `@ApiStatus.Experimental`). Only the two optional bridge surfaces (`SbobKernelHound`, `SbobCapturedExecution`, `SbobEscapeAssertionError` and `PortalKernelHound`) retain `@MazewallExperimental` and `@ApiStatus.Experimental`.

| Area | Key public types / entrypoints | Module |
| --- | --- | --- |
| **Layer 1 (`ScopedProfiler`)** | `ScopedProfiler`, `ScopeHandle`, `ScopeOptions`, `ScopedBillOfBehavior`, `ScopedCaptureResult`, `SbobEffect`, `VanishedSocketPolicy`, `CallAttribution`, `SocketIdentity`, `IoUringActivityKind` (`NetworkEndpoint` in `:platform`) | `:kernelhound` |
| **Layer 2 (`KernelHound`)** | `KernelHound` (`beginIoBoundary`, `resetToIdle`, `assertIoBoundary`, `observeIoBoundary`, `observeIoBoundaryVoid` returning `IoBoundaryReport<Void?>`, `assertNonBlockingThreads`, `withBarrier`, `withBarrierControl`, `withBarrierControlVoid`, `withFault`, `assertContentionBudget(ContentionBudgetSpec, IntThrowingConsumer)`), `IoBoundaryHandle`, `IoBoundarySpec` (`Builder`-only, `java.time.Duration` & `java.util.regex.Pattern`, `inspectDescendantProcesses`, `forbidOrphanedSubprocesses`), `NonBlockingSpec`, `ContentionBudgetSpec` (`Builder`-only), `ContentionBudgetResult`, `SyscallBarrier` (`Builder`-only, `java.time.Duration`), `SyscallFault` (`Builder`-only), `BarrierControl`, `BarrierControlCallable`, `BarrierControlAction`, `SyscallMatcher`, `SyscallMatchers` (`connectFromStack`, `connectToPort`), `SyscallMatchContext`, `BarrierReleaseOrder`, `BarrierArrival`, `ObservedFdMetadata`, `FdKind`, `GrantedDescriptorIdentity`, `ViolationRule` (`ORPHANED_SUBPROCESS`, `UNCLOSED_PORTAL_HANDLE`), `KernelViolation`, `OnUnsupportedPlatform`, `KernelHound.coroutineContext` (`KernelHoundCoroutinesKt`) | `:kernelhound` |
| **SBoB reconciliation (`SbobKernelHound`, `@MazewallExperimental`)** | `SbobKernelHound` (`specFromAllowedEffects`, `specFromLibraryManifest`, `specFromXrayReadiness`, `assertAllowedEffects`, `assertLibraryManifest`, `captureAndReconcile`), `SbobCapturedExecution`, `SbobEscapeAssertionError` (extends `AssertionError`) | `:kernelhound` (optional `requires static dev.mazewall.sbob.core`, `dev.mazewall.sbob.schema`) |
| **Portal pre-flight (`PortalKernelHound`, `@MazewallExperimental`)** | `PortalKernelHound` (`descriptorIdentity`, `workerBoundarySpec`, `assertWorkerIoBoundary`, `wrapCallback`, `assertTwoDomainIoBoundary`, `assertTwoDomainIoBoundaryVoid`) | `:kernelhound` (optional `requires static dev.mazewall.portal.testing`) |
| **Fault injection** | `SyscallFault`, `KernelFaultErrno`, `FaultInjectionArrival`, `FaultInjectionResult` | `:kernelhound` |
| **Sealed assertion errors** | `ProfilerAssertionError` (`SbobAssertionError`, `MazewallAssertionError`, `BarrierTimeoutException`, `FaultNotTriggeredException`) | `:kernelhound` |
| **Functional interfaces** | `IntThrowingConsumer` (`dev.mazewall.kernelhound.api`), `dev.mazewall.platform.function.ThrowingRunnable` (`:platform`) | `:kernelhound` / `:platform` |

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

Active repository implementation modules share internals through JPMS qualified
exports and `@MazewallInternal` public declarations (excluded from published
Kotlin ABI snapshots), rather than Kotlin friend access (`-Xfriend-paths`).
Only the frozen `:profiler-jvmti-ebpf` module retains legacy friend access.
Published consumers never receive internal visibility. Enforcer, Profiler, KernelHound, and
Portal Runtime expose `platform` on the consumer compile classpath because
supported signatures refer to its value types. The supported platform types are `MazewallException`, `NetworkEndpoint`, `ThrowingRunnable`, `Pid`,
`SandboxedPath`, `Tid`, `Arch`, `SeccompAction`, and `Syscall`. Portal's
existing operator launch-profile constructor also links to
`JvmLaunchPreparation`. Native engines, raw descriptor owners, and the rest of
the platform packages remain implementation details.

`verifySupportedApiSurface` runs with the normal `check` gate after Kotlin ABI
validation. It checks implementation namespaces and restricts platform references
in the Enforcer, Profiler, KernelHound, and Portal snapshots to the supported names above.
