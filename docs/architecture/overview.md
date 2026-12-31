---
status: active
owner_packages: ["dev.mazewall.platform", "dev.mazewall.enforcer", "dev.mazewall.profiler", "dev.mazewall.kernelhound", "dev.mazewall.portal"]
last_verified: 2026-12-30
---

# Mazewall Architecture Overview

Mazewall is a Linux JVM sandboxing and syscall-observability library built on JDK 25+ Foreign Function & Memory (FFM), Linux Seccomp-BPF, Landlock LSM, and optional eBPF/USDT tracing.

## Module Topology

| Module | JPMS Module | Responsibility | Isolation Level |
|---|---|---|---|
| `:platform` | `dev.mazewall.platform` | Linux UAPI FFM layouts, `NativeEngine` downcalls, `FileDescriptor` lifecycle/epoch tokens, `PrivateUnixEndpoint`, `JvmChildProcess`, `SeccompNotifLoop` | Internal ABI boundary (`dev.mazewall.ffi` & `dev.mazewall.platform.engine` qualified-exported only to first-party modules and quarantined by `ArchitectureTest`) |
| `:enforcer` | `dev.mazewall.enforcer` | Policy DSL, Seccomp-BPF compiler, Landlock ABI builder, `ContainedExecutors` (Tier 1 & Tier 2), experimental `MazewallProcess` subprocess launcher, `ManagedRuntime` / `PreparedOperationResources`, experimental `USER_NOTIF` supervisor | Production enforcement |
| `:profiler` | `dev.mazewall.profiler` | Tier S (`USER_NOTIF` + `/proc` + Yama/ptrace) behavioral discovery, `BillOfBehavior` compiler, `jvm-enricher` Go/eBPF collector sharing `enricher-core` | Dev/test discovery & profiling |
| `:kernelhound` | `dev.mazewall.testing` | Layer 1 `ScopedProfiler` (`TCP_INFO`/JFR), Layer 2 `KernelHound` (`seccomp_unotify` test assertions + `TestSupervisorDaemonMain --fd3`), `SbobKernelHound` (static SBoB ceiling + live `SinkSiteReconciler`), optional `PortalKernelHound` (`PortalLoopbackHarness` pre-flight) | Dev/test verification |
| `:profiler-jvmti-ebpf` | `dev.mazewall.profiler.jvmtiebpf` (opt-in `-PincludeJvmtiEbpfProfiler=true`, unpublished) | Frozen Tier E (eBPF + JVMTI `JvmtiEbpfProfiler`, `jvmti-ebpf-daemon`, `jvmti-ebpf-tools`, BTF generation) | Opt-in frozen reference (`policy_eligibility = false`) |
| `:portals:runtime` | `dev.mazewall.portal.runtime` | `ProcessBroker`, `PortalRuntime`, framed `AF_UNIX` RPC, one-way `Capability.ReadFd` (`SCM_RIGHTS`), delegated cgroup v2 & host reply accounting | Experimental OS-process worker isolation |
| `:portals:worker` | `dev.mazewall.portal.worker` | Isolated child JVM entrypoint (`PortalWorkerMain`), permanent ABI 8+ baseline install, `PortalDispatcherTable` | Child JVM runtime |
| `:portals:codegen` | `dev.mazewall.portal.codegen` (automatic) | Gradle + KotlinPoet plugin emitting host stubs, worker dispatchers, bundles, and canonical wire schemas | Build-time codegen |
| `:portals:testing` | `dev.mazewall.portal.testing` (internal Gradle group `dev.mazewall.portal`, published `dev.mazewall:portals-testing`) | In-memory `PortalLoopbackHarness` for test-only contract and capability verification | Test-only loopback harness |
| `:sbob:{annotations,schema,core}` | `dev.mazewall.sbob.{annotations,schema,core}` | SBoB annotations, SBOB v0.4.0 `RuntimeProfileDocument` & `SbobJvmProfile` codecs, static bytecode/capability analysis & seal verifier | Build/schema core (`:sbob:runtime` owns `SbobParser` & projector) |
| `:sbob:{cli,gradle-plugin,graalvm-feature}` | automatic | Offline JAR sealing CLI (`SbobCli`), Gradle plugin (`sealSbob`), GraalVM Native Image `Feature` | Build-time SBoB tooling |
| `:sbob:{runtime,agent,spring-boot}` | `dev.mazewall.sbob.{runtime,agent}` + automatic (`spring-boot`) | `-javaagent` bytecode/native-lib guards, Stage K0 boot lock, static AOT Spring Boot Stage K1 `ApplicationReadyEvent` ratchet & enclaves | SBoB runtime ratchet |
| `integrations/spring` | `dev.mazewall.spring.*` (opt-in `-PincludeSpringIntegration=true`, automatic) | Manual/dynamic `:enforcer` Spring Boot starter, runtime lifecycle bridge, bean advisor integration (distinct from static AOT `:sbob:spring-boot`) | Optional framework adapter |
| `demos/` | — | End-to-end sample applications and deployment contract fixtures | Non-library demos |
| `tools/ci/` | — | Standalone Kotlin CI routing, workflow/policy validator, and security-audit CLI (`mazewall-ci`) | Internal CI tooling (non-published) |

## Public API & Package Boundary

- **Enforcer (`dev.mazewall.enforcer.api`, `.execution`)**: `ProcessLockdown.install` / `.builder` installs permanent process-wide Tier 1 baselines (`Preset.MAZEWALL`, `ELASTICSEARCH`, `OPENSEARCH`); `ManagedRuntime` / `InProcessDomain.call` runs owned Tier 2 synchronous workers with reviewed artifacts and `O_PATH` descriptors; experimental `@MazewallExperimental` `MazewallProcess` / `SandboxedProcess` (`AutoCloseable`) launches external OS binaries under `NO_NEW_PRIVS` + Landlock + companion Seccomp-BPF + scrubbed environments, and `SealedProcessSpawner` (`ArgSlot.bind`) provides pre-lockdown catalog spawning; `ContainmentViolationDetector` classifies structured and inferred denials; `Policy` / `WorkerPolicyBuilder` express closed-set rules.
- **Profiler (`dev.mazewall.profiler.api`)**: `MazewallProfiler` (`MazewallProfiler.open().use { it.profile { ... } }`) records observed syscalls and filesystem accesses via `USER_NOTIF` into immutable `BillOfBehavior` profiles (never silently widening enforcement).
- **KernelHound (`dev.mazewall.kernelhound.api`)**: graduated core Layer 1 `ScopedProfiler` captures low-overhead `TCP_INFO` `ScopedBillOfBehavior` windows, and Layer 2 `KernelHound` adds `seccomp_unotify` test assertions (I/O boundaries including non-lexical `beginIoBoundary`, carrier purity, `SyscallBarrier`, `futex` contention budgets, and `SyscallFault`); experimental `@MazewallExperimental` optional bridges `SbobKernelHound` (reconciling live observations via `SinkSiteReconciler` and `SbobEscapeAssertionError` when `:sbob:core` and `:sbob:schema` are on the classpath) and `PortalKernelHound` (bridging `PortalLoopbackHarness` + `Capability.ReadFd` grants when `:portals:testing` is on the classpath) keep optional dependencies decoupled.
- **Portals (`dev.mazewall.portal`)**: `PortalRuntime.builder`, codegen-free `RawPortal.builder`, and `PortalClasspath` isolate untrusted first-party JVM components in child processes on **Linux 5.13+** (Landlock ABI v1+) with strict payload/FD budgets; the optional root daemon path adds **Linux 7.0+ (Landlock ABI v8+ `TSYNC`)**.
- **FFM & JPMS Boundary**: Raw `java.lang.foreign`, `dev.mazewall.ffi.*`, and `dev.mazewall.platform.engine` stay encapsulated inside `:platform` and guarded `:enforcer` adapters (`dev.mazewall.ffi.enforcer.*`) via qualified `module-info.java` exports; `ArchitectureTest` rejects FFM imports from public API or application packages, and modular applications grant native FFM access explicitly with `--enable-native-access=dev.mazewall.platform`.
- **Verified `jdeps` Runtime Closures**: `dev.mazewall.platform` depends solely on `java.base`, `java.management`, and `kotlin.stdlib`; `dev.mazewall.enforcer` depends solely on `dev.mazewall.platform`, `java.base`, `java.logging`, `java.management`, and `kotlin.stdlib` (zero third-party runtime dependencies, plus optional `requires static` on `kotlinx.coroutines.core` and `org.jetbrains.annotations`), keeping `kotlinx.serialization`, `:sbob:schema` (`snakeyaml-engine`), profiler, reflection, and HTTP stacks out of enforcement artifacts; `dev.mazewall.kernelhound` declares optional `requires static` edges on `dev.mazewall.sbob.core`, `dev.mazewall.sbob.schema`, `jdk.jfr`, `kotlinx.coroutines.core`, `org.jetbrains.annotations`, `org.junit.platform.launcher`, `dev.mazewall.portal.runtime`, and `dev.mazewall.portal.testing`, so consumers without SBoB, JFR, coroutines, or Portals resolve cleanly.

## OS Process & Trust-Boundary Topology

```mermaid
flowchart LR
    subgraph HostJVM["Host / Broker JVM Process"]
        direction TB
        App["Application / Framework Code"]
        Tier1["Tier 1: Process-Wide Baseline<br/>(TSYNC Seccomp + optional Landlock)"]
        Tier2["Tier 2: Contained Platform Thread<br/>(Thread-Local Landlock/Seccomp)"]
        Daemon["USER_NOTIF Loop<br/>(Daemon / Supervisor)"]
        Broker["ProcessBroker + PortalRuntime<br/>(openat2 RESOLVE_BENEATH)"]
        App --> Tier1
        Tier1 --> Tier2
        Tier2 -- "seccomp USER_NOTIF FD" --> Daemon
        App --> Broker
    end
    subgraph WorkerJVM["Portal Worker JVM Process (Isolated Heap & FDs)"]
        WMain["PortalWorkerMain + Permanent V3 Baseline"]
        Guest["Generated Dispatcher -> Guest Service"]
        WMain --> Guest
    end
    subgraph Kernel["Linux Kernel >= 5.13 (Direct Portals/RawPortal; optional root daemon on 7.0+/ABI8+)"]
        LSM["Landlock LSM + Seccomp-BPF"]
        EBPF["Optional eBPF / USDT Probes (Tier E, policy_eligibility=false)"]
    end
    Broker -- "AF_UNIX RPC + one-way SCM_RIGHTS ReadFd" --> WMain
    Tier2 -. "Syscall trap / ALLOW / EPERM" .- LSM
    WMain -. "Enforced OS boundary" .- LSM
    HostJVM -. "Untrusted ContextId attribution" .- EBPF
```

## Detailed Interaction Diagrams

| Workflow | Diagram | Source |
|---|---|---|
| Profiler daemon startup & listener handoff | [daemon_startup.svg](../diagrams/daemon_startup.svg) | [daemon_startup.puml](../diagrams/daemon_startup.puml) |
| Profiler `USER_NOTIF` liveness & ACK loop | [user_notif_liveness.svg](../diagrams/user_notif_liveness.svg) | [user_notif_liveness.puml](../diagrams/user_notif_liveness.puml) |
| Profiler syscall & stack evidence flow | [profiler_evidence_flow.svg](../diagrams/profiler_evidence_flow.svg) | [profiler_evidence_flow.puml](../diagrams/profiler_evidence_flow.puml) |
| Supervisor installation & listener synchronization | [supervisor_installation.svg](../diagrams/supervisor_installation.svg) | [supervisor_installation.puml](../diagrams/supervisor_installation.puml) |
| Supervisor `USER_NOTIF` proxy & `ADDFD` flow | [supervisor_notif_flow.svg](../diagrams/supervisor_notif_flow.svg) | [supervisor_notif_flow.puml](../diagrams/supervisor_notif_flow.puml) |
| Portal runtime & worker process lifecycle | [portal_lifecycle.svg](../diagrams/portal_lifecycle.svg) | [portal_lifecycle.puml](../diagrams/portal_lifecycle.puml) |
| Portal stub & dispatcher codegen pipeline | [portal_codegen.svg](../diagrams/portal_codegen.svg) | [portal_codegen.puml](../diagrams/portal_codegen.puml) |
| Vulnerable web app demo containment lifecycle | [vulnerable_web_lifecycle.svg](../diagrams/vulnerable_web_lifecycle.svg) | [vulnerable_web_lifecycle.puml](../diagrams/vulnerable_web_lifecycle.puml) |

## Subsystem Index

- [Architecture Atlas & Sprawl Ledger](atlas.md) (auto-generated L1 baseline)
- [Zoom-Out Audit & 10-Minute Presentation Guide](zoom-out-guide.md)
- [Security Model & Threat Boundaries](security-model.md)
- [BPF Compilation & Enforcer Installation](enforcer-bpf.md)
- [Landlock, Prepared Workers & FD Ownership](enforcer-landlock-workers.md)
- [USER_NOTIF Liveness & Supervisor Proxy](usernotif-liveness.md)
- [Profiler (`USER_NOTIF` / `BillOfBehavior`)](profiler-usernotif.md)
- [Scoped SBoB Profiling & Transaction I/O Verification](scoped-sbob-profiling.md)
- [Kernel-Level Testing Profiler (`KernelHound`)](proposal-testing-profiler.md) ([User Guide](../guides/testing-with-mazewall.md))
- [Process Portals (`:portals:*`)](portals.md)
- [JVMTI-eBPF Stack Profiler & Live Corridor](jvmti-ebpf-and-live-corridor.md) ([Profiler Reference](profiler-jvmti-ebpf.md), [Live Corridor Spec](live-corridor.md))
- [Testing & Verification Strategy](testing-strategy.md)
- [Documentation Standards](documentation-standards.md)
