---
status: active
owner_packages: ["dev.mazewall.build"]
last_verified: 2026-12-24
---

# Mazewall Architecture Atlas & Sprawl Ledger

Auto-generated L1 boundary atlas (structural topology only). Regenerate with `./gradlew updateArchitectureAtlas`; verified in `unitCheck` by `:verifyArchitectureAtlas`. Volume metrics (files, LOC, `.api` lines, concepts, package hotspots) come from `./gradlew reportArchitectureMetrics`.

## Kernel Surface & Sprawl Ledger

| Metric | Count | Details |
|---|---|---|
| Published modules | 23 | Listed in the module table below |
| Production `main()` entrypoints | 14 | Listed in the entrypoint table below |
| Seccomp BPF composers | 2 | `BpfFilter.kt`, `BpfRuleCompiler.kt` |
| Landlock appliers | 8 | `ProcessLockdown.kt`, `ConfinedHelperConfinement.kt`, `SocketHelperMain.kt`, `SupervisorDaemon.kt`, `Landlock.kt`, `DaemonSecurityAttestation.kt`, `TestSupervisorDaemonMain.kt`, `ProfilerPreparationMain.kt` |
| `*Machine.kt` state machines | 19 | `ConfinedHelperMachine.kt`, `SupervisorSessionMachine.kt`, `InstallationMachine.kt`, `InspectorBridgeMachine.kt`, `ResilienceRecorderMachine.kt`, `SamplerLifecycleMachine.kt`, `ScopeCoordinatorMachine.kt`, `SessionLifecycleMachine.kt`, `SupervisorReactorMachine.kt`, `SyscallBarrierMachine.kt`, `SyscallFaultMachine.kt`, `TsyncHandshakeMachine.kt`, `SeccompConnectionMachine.kt`, `UnixListenDaemonMachine.kt`, `PortalBrokerCallMachine.kt`, `PortalIsolatedLauncherSessionMachine.kt`, `PortalWorkerMachine.kt`, `TraceListenerMachine.kt`, `ProfilerSessionMachine.kt` |

## Module JPMS Exports & Dependencies

| Module | JPMS Exports | Module Dependencies |
|---|---|---|
| `:platform` | 5 public, 12 qualified | — |
| `:enforcer` | 3 public, 5 qualified | `:platform` |
| `:profiler` | 1 public | `:enforcer`, `:platform`, `:sbob:schema` |
| `:kernelhound` | 1 public, 1 qualified | `:enforcer`, `:platform` |
| `:kernelhound-sbob` | 1 public | `:enforcer`, `:kernelhound`, `:platform`, `:sbob:core`, `:sbob:schema` |
| `:kernelhound-portals` | 1 public | `:enforcer`, `:kernelhound`, `:platform`, `:portals:runtime`, `:portals:testing` |
| `:portals:runtime` | 2 public, 2 qualified | `:enforcer`, `:platform` |
| `:portals:codegen` | automatic | `:platform`, `:portals:processor`, `:portals:runtime`, `:portals:worker` |
| `:portals:worker` | 1 public | `:enforcer`, `:platform`, `:portals:runtime` |
| `:portals:processor` | 1 public, 1 qualified | `:portals:runtime` |
| `:portals:testing` | 1 public | `:portals:runtime` |
| `:sbob:annotations` | 1 public | — |
| `:sbob:schema` | 1 public | — |
| `:sbob:core` | 1 public, 1 qualified | `:sbob:annotations`, `:sbob:schema` |
| `:sbob:graalvm-feature` | automatic | `:sbob:annotations`, `:sbob:core`, `:sbob:schema` |
| `:sbob:cli` | automatic | `:sbob:adapters`, `:sbob:annotations`, `:sbob:core`, `:sbob:graalvm-feature`, `:sbob:schema` |
| `:sbob:gradle-plugin` | automatic | `:sbob:adapters`, `:sbob:annotations`, `:sbob:core`, `:sbob:graalvm-feature`, `:sbob:schema` |
| `:sbob:maven-plugin` | automatic | — |
| `:sbob:runtime` | 1 public | `:enforcer`, `:sbob:core`, `:sbob:schema` |
| `:sbob:agent` | 1 public | `:sbob:runtime` |
| `:sbob:spring-boot` | automatic | `:sbob:adapters`, `:sbob:agent`, `:sbob:runtime` |
| `:sbob:adapters` | automatic | `:sbob:core` |
| `:sbob:micronaut` | automatic | `:sbob:agent`, `:sbob:annotations`, `:sbob:runtime` |

## Module Dependency Graph

```mermaid
flowchart LR
    platform[":platform"]
    enforcer[":enforcer"]
    profiler[":profiler"]
    kernelhound[":kernelhound"]
    kernelhound_sbob[":kernelhound-sbob"]
    kernelhound_portals[":kernelhound-portals"]
    portals_runtime[":portals:runtime"]
    portals_codegen[":portals:codegen"]
    portals_worker[":portals:worker"]
    portals_processor[":portals:processor"]
    portals_testing[":portals:testing"]
    sbob_annotations[":sbob:annotations"]
    sbob_schema[":sbob:schema"]
    sbob_core[":sbob:core"]
    sbob_graalvm_feature[":sbob:graalvm-feature"]
    sbob_cli[":sbob:cli"]
    sbob_gradle_plugin[":sbob:gradle-plugin"]
    sbob_maven_plugin[":sbob:maven-plugin"]
    sbob_runtime[":sbob:runtime"]
    sbob_agent[":sbob:agent"]
    sbob_spring_boot[":sbob:spring-boot"]
    sbob_adapters[":sbob:adapters"]
    sbob_micronaut[":sbob:micronaut"]
    enforcer --> platform
    profiler --> enforcer
    profiler --> platform
    profiler --> sbob_schema
    kernelhound --> enforcer
    kernelhound --> platform
    kernelhound_sbob --> enforcer
    kernelhound_sbob --> kernelhound
    kernelhound_sbob --> platform
    kernelhound_sbob --> sbob_core
    kernelhound_sbob --> sbob_schema
    kernelhound_portals --> enforcer
    kernelhound_portals --> kernelhound
    kernelhound_portals --> platform
    kernelhound_portals --> portals_runtime
    kernelhound_portals --> portals_testing
    portals_runtime --> enforcer
    portals_runtime --> platform
    portals_codegen --> platform
    portals_codegen --> portals_processor
    portals_codegen --> portals_runtime
    portals_codegen --> portals_worker
    portals_worker --> enforcer
    portals_worker --> platform
    portals_worker --> portals_runtime
    portals_processor --> portals_runtime
    portals_testing --> portals_runtime
    sbob_core --> sbob_annotations
    sbob_core --> sbob_schema
    sbob_graalvm_feature --> sbob_annotations
    sbob_graalvm_feature --> sbob_core
    sbob_graalvm_feature --> sbob_schema
    sbob_cli --> sbob_adapters
    sbob_cli --> sbob_annotations
    sbob_cli --> sbob_core
    sbob_cli --> sbob_graalvm_feature
    sbob_cli --> sbob_schema
    sbob_gradle_plugin --> sbob_adapters
    sbob_gradle_plugin --> sbob_annotations
    sbob_gradle_plugin --> sbob_core
    sbob_gradle_plugin --> sbob_graalvm_feature
    sbob_gradle_plugin --> sbob_schema
    sbob_runtime --> enforcer
    sbob_runtime --> sbob_core
    sbob_runtime --> sbob_schema
    sbob_agent --> sbob_runtime
    sbob_spring_boot --> sbob_adapters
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
| `:enforcer` | `LiveCorridorProbeMain` | `enforcer/src/main/kotlin/dev/mazewall/enforcer/api/execution/LiveCorridorProbeMain.kt` |
| `:enforcer` | `SocketHelperMain` | `enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/SocketHelperMain.kt` |
| `:enforcer` | `SupervisorDaemon` | `enforcer/src/main/kotlin/dev/mazewall/enforcer/internal/supervisor/SupervisorDaemon.kt` |
| `:enforcer` | `SealedSpawnerMain` | `enforcer/src/main/kotlin/dev/mazewall/enforcer/subprocess/SealedSpawnerMain.kt` |
| `:kernelhound` | `TestSupervisorDaemonMain` | `kernelhound/src/main/kotlin/dev/mazewall/kernelhound/internal/testing/TestSupervisorDaemonMain.kt` |
| `:portals:runtime` | `PortalIsolatedLauncherService` | `portals/runtime/src/main/kotlin/dev/mazewall/portal/internal/PortalIsolatedLauncherService.kt` |
| `:portals:worker` | `PortalNativeWorkerMain` | `portals/worker/src/main/kotlin/dev/mazewall/portal/worker/PortalNativeWorkerMain.kt` |
| `:portals:worker` | `PortalSealedSpawnerMain` | `portals/worker/src/main/kotlin/dev/mazewall/portal/worker/PortalSealedSpawnerMain.kt` |
| `:portals:worker` | `PortalWorkerMain` | `portals/worker/src/main/kotlin/dev/mazewall/portal/worker/PortalWorkerMain.kt` |
| `:profiler` | `LiveCorridorCli` | `profiler/src/main/kotlin/dev/mazewall/profiler/api/LiveCorridorCli.kt` |
| `:profiler` | `ProfilerDaemon` | `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerDaemon.kt` |
| `:profiler` | `ProfilerPreparationMain` | `profiler/src/main/kotlin/dev/mazewall/profiler/internal/engine/ProfilerPreparationMain.kt` |
| `:sbob:cli` | `SbobCli` | `sbob/cli/src/main/kotlin/dev/mazewall/sbob/cli/SbobCli.kt` |
| `:sbob:core` | `JdkSinkCatalogDeriver` | `sbob/core/src/main/kotlin/dev/mazewall/sbob/core/internal/JdkSinkCatalogDeriver.kt` |
