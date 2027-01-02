# Guidelines for AI Coding Agents in mazewall-kernelhound

`:kernelhound` owns Layer 1 (`ScopedProfiler`, `ScopedBillOfBehavior`), Layer 2 (`KernelHound`, `IoBoundarySpec`, `IoBoundaryHandle`, `NonBlockingSpec`, `ContentionBudgetSpec`, `SyscallBarrier`, `SyscallFault`), optional `SbobKernelHound` (`compileOnly` / `requires static dev.mazewall.sbob.core` and `dev.mazewall.sbob.schema`), and optional `PortalKernelHound` (`compileOnly` / `requires static dev.mazewall.portal.testing`), plus the out-of-process `TestSupervisorDaemonMain` reactor. It exports only `dev.mazewall.kernelhound.api`.

## Core invariants

- Never install seccomp from a virtual thread (`!Thread.currentThread().isVirtual` required on all install paths); virtual threads contaminate carrier threads.
- Keep `TestSupervisorDaemonMain` confined under pre-exec read-only Landlock by default strictly before `PR_SET_DUMPABLE=0` and `DaemonSecurityAttestation.lockAndInstall(...)` (`installReadOnlyLandlock = false`, `lockNonDumpable = true`, `verifyProcTaskStatus = true`); explicit opt-in `--bpf-only-no-landlock` (`-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`, used only when Landlock ABI < 1) must use `UserNotifDaemonRole.ProfilerDaemonBpfReadOnly` followed by `verifyBpfReadOnlyOpen` (`PR_GET_NO_NEW_PRIVS == 1` and `O_WRONLY` probe `EPERM`) before emitting `MAZEWALL_DAEMON_READY`.
- Preserve fail-closed handling: never swallow `EPERM`/`EACCES` or `java.lang.Error`, never use `kotlin.runCatching` in `src/main`, and keep `when`/`switch` over sealed/enum types exhaustive without `else ->`.
- Treat borrowed file descriptors as non-owning; close only owned descriptors.
- Keep `jdk.jfr`, `kotlinx-coroutines-core`, `org.jetbrains.annotations`, `org.junit.platform.launcher`, `dev.mazewall.sbob.core`, `dev.mazewall.sbob.schema`, `dev.mazewall.portal.runtime`, and `dev.mazewall.portal.testing` optional (`compileOnly` / `requires static`); never force them as runtime dependencies or declare `provides` clauses in `module-info.java`.
- Keep zero `dev.mazewall.sbob.*` imports in `TestObservationRecorder`, `TestInspectorPrewarm*`, and all other non-bridge classes outside `SbobKernelHound`, `SbobCapturedExecution`, `SbobEscapeAssertionError`, and `SbobReconciliationEnforcer`.
- Never import `dev.mazewall.profiler.*` at all; `:kernelhound` depends only on `:platform` and `:enforcer` (sharing `NetworkEndpoint` and socket decoders via `dev.mazewall.platform` and `dev.mazewall.platform.socket`).
- Keep `SbobKernelHound` fail-closed (`allowIoUring(false)` by default, conservative `forbidDnsLookups(true)` when `JVM_EFFECT_NET_CONNECT_TCP` is absent) and reject symlinked or bare-`/` scratch dirs in `PortalKernelHound`.
- Preserve Wave 5 boundaries: pin descendants by `(tgid, startTimeTicks)` and inspect remote FDs uncached; keep `BarrierControl` watchdog releasing `ArrivedHeld` notifications cleanly so tracees never stall; keep zero `dev.mazewall.portal.*` imports in `PortalTwoDomainSupport` and `TestInspectorPrewarm*` (and enforce disjoint `dbPorts` when both domains set `maxDbBytesTransferred`).
- Route the Two-Step TSYNC handshake strictly through `TwoStepTsyncInstaller` + `RawHandshakeSyscallInvoker` (no safepoint-capable calls between `TSYNC` and the `DONE` ack), keeping `SeccompNewListenerGateTest` and `TestProfilerTsyncSafepointAndSymlinkKernelTest` green.
- Keep `forbidNativeLibraryLoads(true)` trapping file-backed `mmap(PROT_EXEC)` outside `${java.home}/` regardless of `.so` extension (catching `jna*.tmp`, deleted `/tmp/ffi*`, `/memfd:*`) while `allowIoUring(true)` exempts `anon_inode:[io_uring]` ring mappings.
- Resolve relative `symlink`/`symlinkat` targets against the absolute `..`-free `linkpath` parent directory (never process CWD), and keep the default `120s` `SAME_THREAD` JUnit method timeout (`junit.jupiter.execution.timeout.testable.method.default`, overridable via `-Dmazewall.kernelhound.testTimeout`; disabled when `-Dmazewall.vtStressIterations` is set without an override) on `:kernelhound` kernel suites.

## Verification

- Unit tests: `./gradlew :kernelhound:test`
- Host quality gate: `./gradlew :kernelhound:unitCheck :kernelhound:detektMain :kernelhound:detektTest :kernelhound:ktlintCheck`
- Kernel suites: `./gradlew :kernelhound:integrationTest :kernelhound:freshJvmTest`
- Single-class kernel iteration: `./gradlew :kernelhound:freshJvmTestFocused --tests <Class>`
- Full module check: `./gradlew :kernelhound:check`
