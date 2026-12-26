---
status: active
owner_packages: ["io.mazewall.build"]
last_verified: 2026-12-24
---

# Mazewall Architecture Atlas & Sprawl Ledger

Auto-generated L1 boundary atlas. Regenerate with `./gradlew updateArchitectureAtlas`; verified in `unitCheck` by `:verifyArchitectureAtlas`.

## Kernel Surface & Sprawl Ledger

| Metric | Count | Details |
|---|---|---|
| Published modules | 18 | `942` files, `185936` LOC (`src/main`) |
| Public `.api` surface | 9377 lines | 465 top-level public concepts (no `$` synthetics) |
| Production `main()` entrypoints | 12 | Listed in the entrypoint table below |
| Seccomp BPF composers | 7 | `BpfFilter.kt`, `PortalWorkerSeccompComposer.kt`, `SealedSpawnerSeccompComposer.kt`, `SubprocessSeccompComposer.kt`, `UserNotifDaemonSeccompComposer.kt`, `SubprocessUserNotifFilter.kt`, `TestProfilerBpfFilter.kt` |
| Landlock appliers | 7 | `ProcessLockdown.kt`, `ConfinedHelperConfinement.kt`, `SocketHelperMain.kt`, `SupervisorDaemon.kt`, `Landlock.kt`, `DaemonSecurityAttestation.kt`, `ProfilerPreparationMain.kt` |
| `*Machine.kt` state machines | 14 | `ConfinedHelperMachine.kt`, `SupervisorNotificationMachine.kt`, `SupervisorSessionMachine.kt`, `TraceeAuthorityDecisionMachine.kt`, `SeccompConnectionMachine.kt`, `UnixListenDaemonMachine.kt`, `SeccompDaemonMachine.kt`, `PortalBrokerCallMachine.kt`, `PortalIsolatedLauncherSessionMachine.kt`, `PortalReplacementMachine.kt`, `PortalWorkerMachine.kt`, `TraceListenerMachine.kt`, `ProfilerSessionMachine.kt`, `HotSpotSessionMachine.kt` |
| Top 6 package hotspots | 323 files | `io.mazewall.enforcer.internal.supervisor` (66), `io.mazewall.sbob.core.internal` (63), `io.mazewall.enforcer.api` (55), `io.mazewall.portal.internal` (53), `io.mazewall.profiler.api` (45), `io.mazewall.portal` (41) |

## Module Mass, JPMS Exports & Dependencies

| Module | Files | LOC | `.api` Lines | Concepts | JPMS Exports | Module Dependencies |
|---|---:|---:|---:|---:|---|---|
| `:platform` | 118 | 24129 | 489 | 15 | 6 public, 10 qualified | — |
| `:enforcer` | 264 | 50853 | 1902 | 104 | 3 public, 7 qualified | `:platform` |
| `:profiler` | 169 | 30778 | 1146 | 65 | 1 public | `:enforcer`, `:platform`, `:sbob:schema` |
| `:portals:runtime` | 160 | 30689 | 1238 | 84 | 2 public, 2 qualified | `:enforcer`, `:platform` |
| `:portals:codegen` | 16 | 3253 | 94 | 9 | automatic | `:platform`, `:portals:runtime`, `:portals:worker` |
| `:portals:worker` | 23 | 4390 | 20 | 3 | 1 public | `:enforcer`, `:platform`, `:portals:runtime` |
| `:portals:processor` | 2 | 723 | — | — | 1 public | `:portals:runtime` |
| `:sbob:annotations` | 2 | 60 | — | — | 1 public | — |
| `:sbob:schema` | 24 | 3083 | 1466 | 24 | 1 public | — |
| `:sbob:core` | 85 | 24901 | 1806 | 83 | 1 public, 1 qualified | `:sbob:annotations`, `:sbob:schema` |
| `:sbob:graalvm-feature` | 13 | 1708 | 208 | 13 | automatic | `:sbob:annotations`, `:sbob:core`, `:sbob:schema` |
| `:sbob:cli` | 7 | 1296 | 6 | 1 | automatic | `:sbob:annotations`, `:sbob:core`, `:sbob:graalvm-feature`, `:sbob:schema` |
| `:sbob:gradle-plugin` | 16 | 1973 | 276 | 15 | automatic | `:sbob:annotations`, `:sbob:core`, `:sbob:graalvm-feature`, `:sbob:schema` |
| `:sbob:runtime` | 17 | 3796 | 515 | 33 | 1 public | `:enforcer`, `:sbob:core`, `:sbob:schema` |
| `:sbob:agent` | 7 | 1971 | 90 | 6 | 1 public | `:sbob:runtime` |
| `:sbob:spring-boot` | 9 | 1298 | 91 | 7 | automatic | `:sbob:agent`, `:sbob:runtime` |
| `:sbob:adapters` | 3 | 441 | 30 | 3 | automatic | `:sbob:core` |
| `:sbob:micronaut` | 7 | 594 | — | — | automatic | `:sbob:agent`, `:sbob:annotations`, `:sbob:runtime` |

## Module Dependency Graph

```mermaid
flowchart LR
    platform[":platform"]
    enforcer[":enforcer"]
    profiler[":profiler"]
    portals_runtime[":portals:runtime"]
    portals_codegen[":portals:codegen"]
    portals_worker[":portals:worker"]
    portals_processor[":portals:processor"]
    sbob_annotations[":sbob:annotations"]
    sbob_schema[":sbob:schema"]
    sbob_core[":sbob:core"]
    sbob_graalvm_feature[":sbob:graalvm-feature"]
    sbob_cli[":sbob:cli"]
    sbob_gradle_plugin[":sbob:gradle-plugin"]
    sbob_runtime[":sbob:runtime"]
    sbob_agent[":sbob:agent"]
    sbob_spring_boot[":sbob:spring-boot"]
    sbob_adapters[":sbob:adapters"]
    sbob_micronaut[":sbob:micronaut"]
    enforcer --> platform
    profiler --> enforcer
    profiler --> platform
    profiler --> sbob_schema
    portals_runtime --> enforcer
    portals_runtime --> platform
    portals_codegen --> platform
    portals_codegen --> portals_runtime
    portals_codegen --> portals_worker
    portals_worker --> enforcer
    portals_worker --> platform
    portals_worker --> portals_runtime
    portals_processor --> portals_runtime
    sbob_core --> sbob_annotations
    sbob_core --> sbob_schema
    sbob_graalvm_feature --> sbob_annotations
    sbob_graalvm_feature --> sbob_core
    sbob_graalvm_feature --> sbob_schema
    sbob_cli --> sbob_annotations
    sbob_cli --> sbob_core
    sbob_cli --> sbob_graalvm_feature
    sbob_cli --> sbob_schema
    sbob_gradle_plugin --> sbob_annotations
    sbob_gradle_plugin --> sbob_core
    sbob_gradle_plugin --> sbob_graalvm_feature
    sbob_gradle_plugin --> sbob_schema
    sbob_runtime --> enforcer
    sbob_runtime --> sbob_core
    sbob_runtime --> sbob_schema
    sbob_agent --> sbob_runtime
    sbob_spring_boot --> sbob_agent
    sbob_spring_boot --> sbob_runtime
    sbob_adapters --> sbob_core
    sbob_micronaut --> sbob_agent
    sbob_micronaut --> sbob_annotations
    sbob_micronaut --> sbob_runtime
```

## Production `main()` Entrypoints

| Module | Entrypoint | Source Path |
|---|---|---|
| `:enforcer` | `SocketHelperMain` | `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SocketHelperMain.kt` |
| `:enforcer` | `SupervisorDaemon` | `enforcer/src/main/kotlin/io/mazewall/enforcer/internal/supervisor/SupervisorDaemon.kt` |
| `:enforcer` | `SealedSpawnerMain` | `enforcer/src/main/kotlin/io/mazewall/enforcer/subprocess/SealedSpawnerMain.kt` |
| `:portals:runtime` | `PortalIsolatedLauncherService` | `portals/runtime/src/main/kotlin/io/mazewall/portal/internal/PortalIsolatedLauncherService.kt` |
| `:portals:worker` | `PortalNativeWorkerMain` | `portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalNativeWorkerMain.kt` |
| `:portals:worker` | `PortalSealedSpawnerMain` | `portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalSealedSpawnerMain.kt` |
| `:portals:worker` | `PortalWorkerMain` | `portals/worker/src/main/kotlin/io/mazewall/portal/worker/PortalWorkerMain.kt` |
| `:profiler` | `ProfilerDaemon` | `profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerDaemon.kt` |
| `:profiler` | `ProfilerPreparationMain` | `profiler/src/main/kotlin/io/mazewall/profiler/internal/engine/ProfilerPreparationMain.kt` |
| `:profiler` | `StraceWorkloadRunner` | `profiler/src/main/kotlin/io/mazewall/profiler/strace/StraceWorkloadRunner.kt` |
| `:sbob:cli` | `SbobCli` | `sbob/cli/src/main/kotlin/io/mazewall/sbob/cli/SbobCli.kt` |
| `:sbob:core` | `JdkSinkCatalogDeriver` | `sbob/core/src/main/kotlin/io/mazewall/sbob/core/internal/JdkSinkCatalogDeriver.kt` |
