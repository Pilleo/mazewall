# mazewall-testing (`:testing`)

Experimental JUnit/JVM OS-boundary verification library built on `:platform`, `:enforcer`, `:profiler`, and `:sbob:core` (plus optional `:portals:testing`).

- **Layer 1 (`ScopedProfiler`)**: Zero-privilege, in-process TCP conservation and optional `jdk.jfr` socket-write bracketing (`ScopedBillOfBehavior`).
- **Layer 2 (`TestProfiler`)**: Out-of-process multiplexed `seccomp_unotify` supervisor (`TestSupervisorDaemonMain --fd3`) launched under pre-exec read-only Landlock ABI v1+, supporting `assertIoBoundary`, non-lexical `beginIoBoundary` (`IoBoundaryHandle`), descendant subprocess inspection and orphan detection (`inspectDescendantProcesses`, `forbidOrphanedSubprocesses`), multi-class reuse via `resetToIdle()`, `assertNonBlockingThreads`, `assertContentionBudget`, `SyscallBarrier` / `withBarrierControl` (`BarrierControl`, `connectFromStack`, `connectToPort`), and `SyscallFault`.
- **SBoB Reconciliation (`SbobTestProfiler`)**: Compiles static `JvmEffect`, `SbobLibraryManifest`, and `XrayEnforcementReadiness` ceilings (fail-closed `allowIoUring(false)`) and reconciles live syscall observations against `SinkSiteManifest` (`SbobEscapeAssertionError`).
- **Portal Pre-Flight (`PortalTestProfiler`, optional `requires static dev.mazewall.portal.testing`)**: Adapts `PortalLoopbackHarness` and `Capability.ReadFd` `(st_dev, st_ino)` grants into fail-closed `workerBoundarySpec` / `assertWorkerIoBoundary` and two-domain `@PortalCallback` / `@PortalHandle` `assertTwoDomainIoBoundary` / `wrapCallback` checks (`:portals:testing` uses internal Gradle group `dev.mazewall.portal`, published `dev.mazewall:portals-testing`).

See [docs/architecture/scoped-sbob-profiling.md](../docs/architecture/scoped-sbob-profiling.md), [docs/architecture/proposal-testing-profiler.md](../docs/architecture/proposal-testing-profiler.md), and [docs/guides/testing-with-mazewall.md](../docs/guides/testing-with-mazewall.md) for architecture details and usage.
