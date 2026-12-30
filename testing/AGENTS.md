# Guidelines for AI Coding Agents in mazewall-testing

`:testing` owns Layer 1 (`ScopedProfiler`, `ScopedBillOfBehavior`) and Layer 2 (`TestProfiler`, `IoBoundarySpec`, `NonBlockingSpec`, `ContentionBudgetSpec`, `SyscallBarrier`, `SyscallFault`) OS-boundary testing utilities, plus the out-of-process `TestSupervisorDaemonMain` reactor. It exports only `io.mazewall.testing.api`.

## Core invariants

- Never install seccomp from a virtual thread (`!Thread.currentThread().isVirtual` required on all install paths); virtual threads contaminate carrier threads.
- Keep `TestSupervisorDaemonMain` confined under pre-exec read-only Landlock strictly before `PR_SET_DUMPABLE=0` and `DaemonSecurityAttestation.lockAndInstall(...)` (`installReadOnlyLandlock = false`, `lockNonDumpable = true`, `verifyProcTaskStatus = true`).
- Preserve fail-closed handling: never swallow `EPERM`/`EACCES` or `java.lang.Error`, never use `kotlin.runCatching` in `src/main`, and keep `when`/`switch` over sealed/enum types exhaustive without `else ->`.
- Treat borrowed file descriptors as non-owning; close only owned descriptors.
- Keep `jdk.jfr`, `kotlinx-coroutines-core`, and `org.jetbrains.annotations` optional (`compileOnly` / `requires static`); never force them as runtime dependencies or declare `provides` clauses in `module-info.java`.
- Never import `io.mazewall.profiler.internal.engine.*` or other non-exported `:profiler` packages; share only `io.mazewall.profiler.api` and `io.mazewall.profiler.internal.decoder`.

## Verification

- Unit tests: `./gradlew :testing:test`
- Kernel suites: `./gradlew :testing:integrationTest :testing:freshJvmTest`
- Single-class kernel iteration: `./gradlew :testing:freshJvmTestFocused --tests <Class>`
- Full module check: `./gradlew :testing:check`
