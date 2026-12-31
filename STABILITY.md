# Mazewall API Stability Policy

## Developer preview

The planned `0.1.0-alpha.1` release covers two workflows on **Linux x86-64
with HotSpot JDK 25**, using the classpath with
`--enable-native-access=ALL-UNNAMED` (or `--enable-native-access=dev.mazewall.platform`
on `--module-path`).

| Workflow | Proposed artifact | Preview surface |
|---|---|---|
| Process lockdown | `dev.mazewall:enforcer` | `ProcessLockdown.install(Preset)` / `ProcessLockdown.builder(Preset)`, the 3 preset constants (`MAZEWALL`, `ELASTICSEARCH`, `OPENSEARCH`), and the returned `Receipt` (`filterDepth`, `architecture`, `landlock`, `spawnerChannelOpen`) |
| Test profiling | `dev.mazewall:profiler` | Synchronous `MazewallProfiler.open(ProfileOptions)` with `USER_NOTIF`, its scoped `profile` call, and the resulting coverage and profile document |
| Native implementation | `dev.mazewall:platform` | Transitive dependency used by Enforcer and Profiler |

Local external Java and Kotlin consumers passed on Ubuntu 26.04.1 x86-64
(kernel `7.3.6-x64v3-xanmod1`, OpenJDK `25.0.5.1+2-1-26.04.1-Ubuntu`,
Kotlin consumer compatibility verified across `2.4.20`–`2.4.21`). The test covered process lockdown and synchronous
profiling from staged Maven artifacts. GitHub Packages distribution for the
preview and further runtime combinations still require qualification.

## Qualified Platform Envelopes Matrix

Feature floors indicate the minimum kernel ABI needed for a mechanism to initialize; they are **not** blanket qualification claims. Every mode is qualified only on the explicitly tested tuples below.

| Mode / Module | Promotion Tier | Kernel / Feature Minimum | Tested Deployment Tuples | Unsupported / Deferred Dimensions |
| --- | --- | --- | --- | --- |
| **Process Lockdown** (`dev.mazewall:enforcer` `ProcessLockdown`) | Preview | Linux `x86_64` (`amd64`), Seccomp-BPF + `SECCOMP_FILTER_FLAG_TSYNC` (Linux 3.17+), `--release 25` / `-Xjdk-release=25` bytecode & stdlib API | Hosted CI `ubuntu-26.04` `x86_64` (packaged `consumerCheck` / quickstarts and privileged kernel suites on JDK 25) and local Ubuntu 26.04.1 `x86_64` (kernels `7.2.11`/`7.3.6`, HotSpot JDK 25, Kotlin `2.4.21`); verified across all 3 `ProcessLockdown.Preset`s (`ProcessLockdownKernelTest` + `-Ddev.mazewall.selfVerify=true`) | Non-Linux OSes; physical/emulated AArch64 runtime qualification (`issue-768`); `RuntimeProfile.NATIVE_IMAGE` on arbitrary HotSpot JIT workloads |
| **Managed Workers** (`:enforcer` `ManagedRuntime`, `ContainedExecutors`) | Preview / Experimental | Linux `x86_64`, Seccomp-BPF (`NO_NEW_PRIVS`) + Landlock ABI v1+ (thread-local `flags = 0L`; ABI v8+ for Portal `TSYNC`), `--release 25` / `-Xjdk-release=25` bytecode & stdlib API. Always install Tier 1 baseline *before* local worker filesystem domains (including manually restricted parked siblings) | Hosted CI `Core Quality and Kernel Validation` (`BASELINE`) & `Confined Helper Kernel` (`CONFINED`, rootful Docker `CAP_CHECKPOINT_RESTORE`) on JDK 25 (including packaged `consumerCheck` / quickstarts on JDK 25); prepared-resource ownership & rollback verified in `PreparedCloseOwnershipTest` + `PreparedOperationNativeTest` | Pre-existing sibling JVM threads under ABI v1–v7 (only Landlock-restricted threads are confined); `NATIVE_IMAGE` profile on dynamic HotSpot `MethodHandle`/CodeHeap workloads |
| **Subprocess Launcher** (`:enforcer` `MazewallProcess`, `@MazewallExperimental`) | Experimental | Linux `x86_64`, Seccomp-BPF + Landlock ABI v1+ (`v4+` required for `AllowTcpConnect`, `v6+` for IPC scoping), `glibc >= 2.34` (`STRICT` requires `posix_spawn_file_actions_addclosefrom_np` + outer `close_range`), `--release 25` / `-Xjdk-release=25` bytecode & stdlib API | Hosted CI `Baseline Privileged Kernel` (`BASELINE`) & `Confined Helper Kernel` (`CONFINED`, rootful Docker `CAP_CHECKPOINT_RESTORE`) on JDK 25 + `MazewallProcessFreshJvmTest` (host tests + kernel matrix `T-01`..`T-11`) | Direct `MazewallProcess` is mutually exclusive with Tier 1 `NO_EXEC_HOTSPOT` on host JVM (use opt-in `SealedProcessSpawner` pre-lockdown for catalog coexistence); `#!` shebangs; L7 hostname/IP/SSRF rules; `prlimit64` quotas; AArch64 (`issue-768`) |
| **Sealed Catalog Spawner** (`:enforcer` `SealedProcessSpawner`, `@MazewallExperimental`) | Experimental | Linux `x86_64`, Landlock ABI v1+ (`v4+` for `AllowTcpConnect`, `v6+` for IPC scoping), `pidfd_open`, `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` (Linux 5.6+), `SOCK_SEQPACKET`, `--release 25` | Unit + BPF + `SealedProcessSpawnerFreshJvmTest` (coexistence with `Preset.MAZEWALL`, `spawnerChannelOpen` attestation, `PR_SET_DUMPABLE=0`, `ScopedPath` traversal denial, `SocketPair` proxy, quotas, timeouts) | Must open before `ProcessLockdown.install(...)`; rejects nested fat-JAR classpath without `helperClasspath(...)`; rejects `Unrestricted`/`UnixSocket`/`BEST_EFFORT_LINUX`; `:portals` worker replenishment and native C/Zig helper swap remain deferred |
| **`USER_NOTIF` Profiler** (`:profiler` `MazewallProfiler`) | Preview | Linux `x86_64`, `SECCOMP_FILTER_FLAG_NEW_LISTENER` (Linux 5.0+), `/proc/self/mem` read (`Yama ptrace_scope <= 1` or `DaemonPtracer`), `--release 25` / `-Xjdk-release=25` bytecode & stdlib API | Hosted CI `Core Quality and Kernel Validation` & packaged `consumerCheck` / quickstarts on JDK 25 + local Ubuntu 26.04.1 `x86_64`, HotSpot JDK 25, Kotlin `2.4.21` (`ProfilerIntegrationTest`, `ProcessWideProfilerIntegrationTest`, `SubprocessUserNotifIntegrationTest`, `BootstrapDirectoryQualificationNativeTest`) — supports in-JVM `USER_NOTIF`, `SUBPROCESS_USER_NOTIF`, and SBOB v0.4.0 YAML export (`toRuntimeProfileYaml`) | Appended `-Xbootclasspath/a:` directories outside JVM loader bypass roots when `captureStackTraces = true` (rejected fail-closed); non-Linux hosts |
| **KernelHound** (`:kernelhound` `ScopedProfiler`, `KernelHound`; optional experimental `SbobKernelHound`, `PortalKernelHound`) | Preview (core) / Experimental (optional SBoB & Portal bridges) | Linux `x86_64`, **Linux 5.13+** (`SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_TSYNC`, Landlock ABI v1+ pre-exec inheritance over FD 3, glibc `posix_spawn_file_actions_addchdir_np`), `--release 25` / `-Xjdk-release=25` bytecode & stdlib API | Local Ubuntu 26.04.1 `x86_64` (kernel `7.3.6`, HotSpot JDK 25) via `:kernelhound:freshJvmTest` (including ABI v1 & v4 pre-exec Landlock seam tests, optional classpath isolation, SBoB escape/coverage tests, Portal loopback capability boundary tests, and multi-class reuse tests) | Non-Linux hosts; Docker/K8s `RuntimeDefault` seccomp profiles; `aarch64` runtime qualification (`issue-768`) |
| **Process Portals** (`:portals:runtime`, `:portals:worker`, `:portals:codegen`) | Experimental | **Direct Portals & `RawPortal`:** Linux `x86_64`, Seccomp `TSYNC` + Landlock ABI v1+ (**Linux 5.13+**; TCP port rules ABI v4+). **Optional root daemon:** Linux 7.0+ / Landlock ABI v8+ (`LANDLOCK_RESTRICT_SELF_TSYNC`) | Hosted CI `:portals:runtime:integrationTest` on Linux 7.x (`ubuntu-26.04` / local Linux 7.2–7.3) | Optional root daemon below Linux 7.0 / Landlock ABI v8; M2/Track 3 HTTP & production RPC features |
| **JVM Enricher / Tier-E eBPF** (`profiler/jvm-enricher`, opt-in `:profiler-jvmti-ebpf`) | Experimental (Deferred to Track 4) | Linux `amd64`, privileged `CAP_BPF` + `CAP_SYS_ADMIN` in initial user namespace, BTF + CO-RE | Standalone `mw-jvm-enricher` (Temurin `25.0.4.1+1-LTS` allowlist) and opt-in `:profiler-jvmti-ebpf` (`policy_eligibility = false`) | Rootless containers / nested Podman; ARM64; GraalVM Native Image |

## Compatibility

- **Preview.** The two quickstarts identify the APIs intended for evaluation.
  Source, binary, and profile-document compatibility may change between alpha
  releases. Release notes will identify changes to the documented workflows.
- **Beta promotion.** Before marking the narrow Enforcer surface beta, check
  its ABI against a released baseline and run external Java and Kotlin consumers
  in CI. From the first beta onward, preserve Java and Kotlin source and binary
  compatibility for the listed beta APIs across subsequent `0.1.x` beta and
  final releases. Document the exact beta surface when that window begins.
- **Experimental.** Worker-scoped Landlock, stacktrace enforcement, Portal
  integrations, and additional profiler backends may change between releases.
  Enforcer and Profiler contain experimental API alongside their preview
  entry points. Treat generated policies as candidates and review their
  coverage before deployment.
- **Internal.** Platform, native bindings, and internal packages carry no
  compatibility promise. Use the documented Enforcer and Profiler entry points.

## Module Dependency Closure (`jdeps` Audit)

Verified with `jdeps --multi-release 25` against the compiled JPMS JARs:

- **`dev.mazewall.platform`**: requires only `java.base`, `java.management`, and `kotlin.stdlib` (zero third-party runtime dependencies).
- **`dev.mazewall.enforcer`**: requires only `dev.mazewall.platform` (`transitive`), `java.base`, `java.logging`, `java.management`, and `kotlin.stdlib` (zero third-party runtime dependencies), plus optional `requires static` edges on `kotlinx.coroutines.core` and `org.jetbrains.annotations`. No `kotlinx.serialization`, `:sbob:schema` (`snakeyaml-engine`), `:profiler`, reflection (`kotlin-reflect`), Jackson, or Netty runtime dependencies enter the enforcer closure.
