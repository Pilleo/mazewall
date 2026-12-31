# Changelog

All notable changes to the supported public release artifacts of Mazewall are documented in this file.

## [Unreleased] — 0.1.0-alpha.1 developer preview

### Added

- Added experimental `MazewallProcess` subprocess confinement APIs (`dev.mazewall.enforcer.api.MazewallProcess`, `ProcessSandboxSpec`, `SandboxedProcess`, `ProcessNetworkPolicy`, `ProcAccess`, `ProcessDegradedPolicy`) guarded by `@MazewallExperimental` + `@ApiStatus.Experimental`.
- Added explicit JPMS `module-info.java` descriptors (`dev.mazewall.platform`, `dev.mazewall.enforcer`, `dev.mazewall.profiler`, `dev.mazewall.portal.runtime`, `dev.mazewall.portal.worker`) and eliminated split packages across modules.
- Added the Enforcer process-lockdown entry point with four curated presets, an explicit runtime profile, and an installation result.
- Added JDK 25 consumer checks for Profiler's published API dependencies and its test-only use beside Enforcer.
- Documented [the preview compatibility policy](STABILITY.md) and [the two quickstarts](README.md#quickstart-process-wide-lockdown).

## Legacy standalone Lockdown snapshot

### Added
- Added standalone [`:lockdown`](lockdown/README.md), published as a snapshot on GitHub Packages as `dev.mazewall:mazewall-lockdown`. It includes a source JAR and the `dev.mazewall.lockdown` JPMS module descriptor, and depends only on `kotlin-stdlib`.
- Added the Java-friendly public API in package `dev.mazewall.lockdown`:
  - `Mazewall.installOnProcess(first, ...more)` for process-wide Seccomp-BPF installation via `SECCOMP_FILTER_FLAG_TSYNC`.
  - Selectable `LockdownPreset` presets (`ELASTICSEARCH`, `OPENSEARCH`, `MAZEWALL`, `MAZEWALL_STRICT`) via `ProcessPolicy.elasticsearch(...)`, `ProcessPolicy.openSearch(...)`, `ProcessPolicy.denyProcessCreation(...)`, and `ProcessPolicy.fromPreset(...)`, plus type-safe immutable syscall customization via `ProcessPolicy.block(...)` and `ProcessPolicy.unblock(...)` over `LockdownSyscall` (including `pidfd_open` / `pidfd_getfd`, excluding critical JVM coordination syscalls) and `PR_SET_NAME` / `PR_GET_NAME` / seccomp / `no_new_privs` `prctl` allowlisting + `clone3 -> ENOSYS`.
  - Explicit `RuntimeProfile` (`HOTSPOT_JIT` vs `NATIVE_IMAGE`) without runtime profile guessing, rejecting conflicting profiles in one call and rejecting irreversible `NATIVE_IMAGE` -> `HOTSPOT_JIT` relaxation.
  - `ProcessInstallation` result value (`filterDepth`, `architecture`) and fail-closed `MazewallInstallationException` (including missing `--enable-native-access`, virtual-thread, and non-Linux hosts without premature FFM initialization).
- Added container `no_new_privs` resilience (`PR_GET_NO_NEW_PRIVS == 1` verification fallback when `PR_SET_NO_NEW_PRIVS` is blocked by an outer seccomp policy, with phase-specific errno diagnostics) and pre-install rejection of `-XX:OnError` / `-XX:OnOutOfMemoryError` when blocking process creation (guiding callers to `-XX:+ExitOnOutOfMemoryError` / `-XX:+CrashOnOutOfMemoryError`).
- Enabled lightweight startup verification (`PR_GET_SECCOMP == 2` + `getpid()` liveness) by default for production safety under strict outer seccomp profiles/IDS, with opt-in `-Ddev.mazewall.selfVerify=true` active denied-syscall probing.
- Fixed shared seccomp internals used by `:lockdown`, including variadic native calls, missing-libc-symbol handling, `prctl` pointer validation, filter stacking, and redundant diagnostics.
- Targeted JDK 22 bytecode (`--release 22` / JVM target 22) using finalized JDK FFM APIs with zero external C libraries or JNI artifacts.
- Enforced ABI, JPMS, dependency, and publication gates via `lockdown/api/lockdown.api`, `verifySupportedApiSurface`, and `verifyLockdownPublication`.
- Added [STABILITY.md](STABILITY.md) and Apache License 2.0 ([LICENSE](LICENSE)) documenting API compatibility.
