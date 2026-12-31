# Guidelines for AI Coding Agents in mazewall-testing

`:testing` owns Layer 1 (`ScopedProfiler`, `ScopedBillOfBehavior`), Layer 2 (`TestProfiler`, `IoBoundarySpec`, `IoBoundaryHandle`, `NonBlockingSpec`, `ContentionBudgetSpec`, `SyscallBarrier`, `SyscallFault`), `SbobTestProfiler` (transitive `:sbob:core`), and optional `PortalTestProfiler` (`compileOnly` / `requires static dev.mazewall.portal.testing`), plus the out-of-process `TestSupervisorDaemonMain` reactor. It exports only `dev.mazewall.testing.api`.

## Core invariants

- Never install seccomp from a virtual thread (`!Thread.currentThread().isVirtual` required on all install paths); virtual threads contaminate carrier threads.
- Keep `TestSupervisorDaemonMain` confined under pre-exec read-only Landlock by default strictly before `PR_SET_DUMPABLE=0` and `DaemonSecurityAttestation.lockAndInstall(...)` (`installReadOnlyLandlock = false`, `lockNonDumpable = true`, `verifyProcTaskStatus = true`); explicit opt-in `--bpf-only-no-landlock` (`-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true`, used only when Landlock ABI < 1) must use `UserNotifDaemonRole.ProfilerDaemonBpfReadOnly` followed by `verifyBpfReadOnlyOpen` (`PR_GET_NO_NEW_PRIVS == 1` and `O_WRONLY` probe `EPERM`) before emitting `MAZEWALL_DAEMON_READY`.
- Preserve fail-closed handling: never swallow `EPERM`/`EACCES` or `java.lang.Error`, never use `kotlin.runCatching` in `src/main`, and keep `when`/`switch` over sealed/enum types exhaustive without `else ->`.
- Treat borrowed file descriptors as non-owning; close only owned descriptors.
- Keep `jdk.jfr`, `kotlinx-coroutines-core`, `org.jetbrains.annotations`, `org.junit.platform.launcher`, `dev.mazewall.portal.runtime`, and `dev.mazewall.portal.testing` optional (`compileOnly` / `requires static`); never force them as runtime dependencies or declare `provides` clauses in `module-info.java`.
- Never import `dev.mazewall.profiler.internal.engine.*` or other non-exported `:profiler` packages; share only `dev.mazewall.profiler.api` and `dev.mazewall.profiler.internal.decoder`.
- Keep `SbobTestProfiler` fail-closed (`allowIoUring(false)` by default, conservative `forbidDnsLookups(true)` when `JVM_EFFECT_NET_CONNECT_TCP` is absent) and reject symlinked or bare-`/` scratch dirs in `PortalTestProfiler`.
- Preserve Wave 5 boundaries: pin descendants by `(tgid, startTimeTicks)` and inspect remote FDs uncached; keep `BarrierControl` watchdog releasing `ArrivedHeld` notifications cleanly so tracees never stall; keep zero `dev.mazewall.portal.*` imports in `PortalTwoDomainSupport` and `TestInspectorPrewarm*` (and enforce disjoint `dbPorts` when both domains set `maxDbBytesTransferred`).

## Verification

- Unit tests: `./gradlew :testing:test`
- Host quality gate: `./gradlew :testing:unitCheck :testing:detektMain :testing:detektTest :testing:ktlintCheck`
- Kernel suites: `./gradlew :testing:integrationTest :testing:freshJvmTest`
- Single-class kernel iteration: `./gradlew :testing:freshJvmTestFocused --tests <Class>`
- Full module check: `./gradlew :testing:check`
