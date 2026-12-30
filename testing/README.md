# mazewall-testing (`:testing`)

Experimental JUnit/JVM OS-boundary verification library built on `:platform`, `:enforcer`, and `:profiler`.

- **Layer 1 (`ScopedProfiler`)**: Zero-privilege, in-process TCP conservation and optional `jdk.jfr` socket-write bracketing (`ScopedBillOfBehavior`).
- **Layer 2 (`TestProfiler`)**: Out-of-process multiplexed `seccomp_unotify` supervisor (`TestSupervisorDaemonMain`) launched under pre-exec read-only Landlock ABI v1+, supporting `assertIoBoundary`, `assertNonBlocking`, `assertContentionBudget`, `SyscallBarrier`, and `SyscallFault`.

See [docs/architecture/scoped-sbob-profiling.md](../docs/architecture/scoped-sbob-profiling.md), [docs/architecture/proposal-testing-profiler.md](../docs/architecture/proposal-testing-profiler.md), and [docs/guides/testing-with-mazewall.md](../docs/guides/testing-with-mazewall.md) for architecture details and usage.
