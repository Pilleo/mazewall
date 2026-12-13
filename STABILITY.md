# Mazewall API Stability Policy

## Developer preview

The planned `0.1.0-alpha.1` release covers two workflows on **Linux x86-64
with HotSpot JDK 25**, using the classpath and
`--enable-native-access=ALL-UNNAMED`.

| Workflow | Proposed artifact | Preview surface |
|---|---|---|
| Process lockdown | `io.mazewall:enforcer` | `ProcessLockdown.install(Preset, RuntimeProfile)`, the four preset constants, `RuntimeProfile.HOTSPOT_JIT`, and the returned installation depth and architecture |
| Test profiling | `io.mazewall:profiler` | Synchronous `MazewallProfiler.open(ProfileOptions)` with `USER_NOTIF`, its scoped `profile` call, and the resulting coverage and profile document |
| Native implementation | `io.mazewall:platform` | Transitive dependency used by Enforcer and Profiler |

Local external Java and Kotlin consumers passed on Ubuntu 26.04.1 x86-64
(kernel `7.3.6-x64v3-xanmod1`, OpenJDK `25.0.5.1+2-1-26.04.1-Ubuntu`,
Kotlin compiler `2.4.20`). The test covered process lockdown and synchronous
profiling from staged Maven artifacts. GitHub Packages distribution for the
preview and further runtime combinations still require qualification.

## Qualified Platform Envelopes Matrix

Feature floors indicate the minimum kernel ABI needed for a mechanism to initialize; they are **not** blanket qualification claims. Every mode is qualified only on the explicitly tested tuples below.

| Mode / Module | Promotion Tier | Kernel / Feature Minimum | Tested Deployment Tuples | Unsupported / Deferred Dimensions |
| --- | --- | --- | --- | --- |
| **Process Lockdown** (`io.mazewall:enforcer` `ProcessLockdown`, legacy `:lockdown`) | Preview (`:enforcer` / `:lockdown` retiring into `:enforcer` in 0.2.0) | Linux `x86_64` (`amd64`), Seccomp-BPF + `SECCOMP_FILTER_FLAG_TSYNC` (Linux 3.17+), `--release 22` bytecode | Hosted CI `ubuntu-26.04` `x86_64` (JDK 25 + JDK 22 consumer gate) and local Ubuntu 26.04.1 `x86_64` (kernels `7.2.11`/`7.3.6`, HotSpot JDK 22 & 25, Kotlin `2.4.21`); verified across all 4 `ProcessLockdown.Preset`s (`ProcessLockdownKernelTest` + `-Dio.mazewall.selfVerify=true`) | Non-Linux OSes; physical/emulated AArch64 runtime qualification (`issue-768`); `RuntimeProfile.NATIVE_IMAGE` on arbitrary HotSpot JIT workloads |
| **Managed Workers** (`:enforcer` `ManagedRuntime`, `ContainedExecutors`) | Preview / Experimental | Linux `x86_64`, Seccomp-BPF (`NO_NEW_PRIVS`) + Landlock ABI v1+ (thread-local `flags = 0L`; ABI v8+ for Portal `TSYNC`). Always install Tier 1 baseline *before* local worker filesystem domains (including manually restricted parked siblings) | Hosted CI `Core Quality and Kernel Validation` (`BASELINE`) & `Confined Helper Kernel` (`CONFINED`, rootful Docker `CAP_CHECKPOINT_RESTORE`), JDK 25 & 22; prepared-resource ownership & rollback verified in `PreparedCloseOwnershipTest` + `PreparedOperationNativeTest` | Pre-existing sibling JVM threads under ABI v1–v7 (only Landlock-restricted threads are confined); `NATIVE_IMAGE` profile on dynamic HotSpot `MethodHandle`/CodeHeap workloads |
| **`USER_NOTIF` Profiler** (`:profiler` `MazewallProfiler`) | Preview | Linux `x86_64`, `SECCOMP_FILTER_FLAG_NEW_LISTENER` (Linux 5.0+), `/proc/self/mem` read (`Yama ptrace_scope <= 1` or `DaemonPtracer`) | Hosted CI `Core Quality and Kernel Validation` & local Ubuntu 26.04.1 `x86_64`, HotSpot JDK 25 & 22, Kotlin `2.4.21` (`ProfilerIntegrationTest`, `ProcessWideProfilerIntegrationTest`, `BootstrapDirectoryQualificationNativeTest`) | Appended `-Xbootclasspath/a:` directories outside JVM loader bypass roots when `captureStackTraces = true` (rejected fail-closed); non-Linux hosts |
| **Process Portals** (`:portals:runtime`, `:portals:worker`, `:portals:codegen`) | Experimental | Linux `x86_64`, Landlock ABI v8+ (`LANDLOCK_RESTRICT_SELF_TSYNC`) + Seccomp `TSYNC` before worker readiness | Hosted CI `:portals:runtime:integrationTest` on Linux 7.x (`ubuntu-26.04` / local Linux 7.2–7.3) | Kernels below Linux 7.0 / Landlock ABI v8; M2/Track 3 HTTP & production RPC features |
| **Agentless HotSpot / Tier-E eBPF** (`:profiler` `observeHotSpot`) | Experimental (Deferred to Track 4) | Linux `amd64`, privileged `CAP_BPF` + `CAP_SYS_ADMIN` in initial user namespace, BTF + CO-RE | Pinned `otel_hotspot25_observed_v1` (`Linux amd64`, Temurin `25.0.4.1+1-LTS` tiered G1); host Go unit suite (`v0.2.0` SDK) | Rootless containers / nested Podman; `VirtualThread`; ARM64; GraalVM Native Image; general C2 JIT GC method reclamation (`profiler/HOTSPOT_AGENTLESS.md`) |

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

## Legacy standalone Lockdown snapshot

Standalone Lockdown remains available to existing consumers during the
preview migration. Its API includes custom syscall policy construction.
The legacy ABI and publication checks continue to cover the artifact.

- **Artifact:** [`:lockdown`](lockdown/README.md), published as a snapshot under `io.mazewall:mazewall-lockdown` on GitHub Packages. See the [legacy API reference](docs/public-api.md).
- **JPMS module:** `io.mazewall.lockdown` (exports only `io.mazewall.lockdown`)
- **Public package:** `io.mazewall.lockdown`
- **Public API surface:**
  - `Mazewall.installOnProcess(first: ProcessPolicy, vararg more: ProcessPolicy): ProcessInstallation`
  - `ProcessPolicy` presets & immutable customization:
    - `ProcessPolicy.elasticsearch([runtime])` (`execve`, `execveat`, `fork`, `vfork`)
    - `ProcessPolicy.openSearch([runtime])` (`elasticsearch` + `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`)
    - `ProcessPolicy.denyProcessCreation([runtime])` (default `MAZEWALL` preset: `execve`, `execveat`, `memfd_create`, `io_uring_setup`, `io_uring_enter`)
    - `ProcessPolicy.fromPreset(preset: LockdownPreset, [runtime])` (`ELASTICSEARCH`, `OPENSEARCH`, `MAZEWALL`, `MAZEWALL_STRICT`)
    - `ProcessPolicy.block(...)`, `ProcessPolicy.unblock(...)`, `ProcessPolicy.blockedSyscalls()`, `ProcessPolicy.runtimeProfile()`
  - `LockdownPreset` (`defaultBlockedSyscalls()`), `LockdownSyscall`
  - `RuntimeProfile` (`HOTSPOT_JIT`, `NATIVE_IMAGE`)
  - `ProcessInstallation` (`filterDepth`, `architecture`; the supported architecture is `"amd64"`)
  - `MazewallInstallationException`
- **Compatibility checks:**
  - Compiled with Kotlin `explicitApi()` and verified against the checked-in ABI dump (`lockdown/api/lockdown.api`), `verifySupportedApiSurface`, and `verifyLockdownPublication`.
  - Bytecode constructors and internal helpers of `ProcessInstallation` and `ProcessPolicy` are `private` / `@JvmSynthetic`.
- **Legacy qualification targets:**
  - **OS & kernel:** Linux `x86_64` (`amd64`) only, with Seccomp-BPF and `SECCOMP_FILTER_FLAG_TSYNC` enabled. Linux 3.17 introduced TSYNC; that is a feature floor, not a tested deployment matrix.
  - **JVM:** HotSpot JDK 22 and 25 are the release qualification targets (`--release 22` bytecode floor). Use `--enable-native-access=io.mazewall.lockdown` (module path) or `--enable-native-access=ALL-UNNAMED` (classpath). GraalVM Native Image is not a qualified deployment target.
  - **Language compatibility:** Java 22 bytecode floor; independent Kotlin consumers are checked with Kotlin `2.4.21`. Older Kotlin compiler versions are not qualified here.
  - **Filter and verification contract:** Each preset denies its documented syscalls (and non-allowlisted `prctl` options outside `PR_SET_NAME`, `PR_GET_NAME`, `PR_GET_SECCOMP`, `PR_SET_SECCOMP`, `PR_SET_NO_NEW_PRIVS`, `PR_GET_NO_NEW_PRIVS`) with `EPERM`, returns `ENOSYS` for `clone3` (falling back to `clone`), and can be immutably tailored with `ProcessPolicy.block(...)` / `ProcessPolicy.unblock(...)` over `LockdownSyscall` without touching critical JVM coordination syscalls. `fork`/`vfork` are blocked in `ELASTICSEARCH`, `OPENSEARCH`, and `MAZEWALL_STRICT`, and left permitted (with inherited filter) in the `MAZEWALL` (`denyProcessCreation`) preset. Startup verification checks `PR_GET_SECCOMP == 2` plus `getpid()` liveness by default; active denied-syscall probing is opt-in via `-Dio.mazewall.selfVerify=true`.
