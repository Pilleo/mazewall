# mazewall CLI demonstration

This application runs executable positive and negative controls and exits non-zero whenever the observed result differs from the declared expectation. Successful operations, controlled permission refusals, authenticated policy denials, and infrastructure failures are distinct outcomes. An unavailable daemon or unrelated I/O error never counts as a successful block.

## Start here: an owned workspace read

Use JDK 25 on Linux with Seccomp and Landlock available to the JVM. No Clang,
LLVM, or native C toolchain is required to build or run `:demos:cli-demo` or
`:profiler`.

Run the example below. It launches a fresh JVM because its explicitly
installed process baseline is permanent:

```bash
./gradlew :demos:cli-demo:runWorkspaceExample --console=plain
```

It creates private synthetic files, reads `workspace/input.txt` on one restricted
platform worker, and proves that the same worker cannot open a sibling the host
can read. A subsequent approved read still succeeds. Expect these observations:

```text
RESULT: workspace/input.txt = approved input
BOUNDARY: worker sibling read denied; host sibling read and subsequent approved read succeed
CLEANUP: actual worker retired and private fixture removed; process restrictions are not uninstalled
```

The actual file-open failure is labeled `INFERRED_PERMISSION_FAILURE`, not
authenticated kernel provenance. Setup/permission failures fail the command;
there is no unprotected fallback. Shared heap, preopened descriptors and unrelated
executors remain outside the worker body contract.

Read [WorkspaceExample.kt](src/main/kotlin/demo/WorkspaceExample.kt) for the policy,
bootstrap and `readWorkspaceFile(runtime, domain, path)` call, then
[OwnedDemoRuntime.kt](src/main/kotlin/demo/OwnedDemoRuntime.kt) for retained owner,
cancellation and bounded drain handling. The runtime belongs to the application,
not to each read. One worker/one admission is a demonstration limit, not sizing advice.

Result delivery alone does not release an invocation's admission. This synchronous
walkthrough keeps the original handle and waits for both its result and
`executionEnd()` under one ten-second wait deadline before attempting the next
read. End-wait timeout or interruption requests cancellation of that same handle.
Any failed end wait remains a failure, retaining delivered errors as additional
evidence; it cannot pass as an expected denied read. Business interruption is not
relabeled waiter interruption. Complete runtime
drain is still required separately for actual worker/resource retirement.

**Try a change:** in a private copy, change the first approved read's `allowed`
argument to `sibling` without changing the policy. It must fail with the real denied
open, rather than read the host's private sibling. Keep the later explicit denial
control and never widen permissions merely to get a green result.

For executable assertions in an IDE, run
[WorkspaceExampleTest](src/test/kotlin/demo/WorkspaceExampleTest.kt) or
[EnforcementPresentationTest](src/test/kotlin/demo/EnforcementPresentationTest.kt).
Missing-file failures are checked separately from real denied opens. Continue with
the profiling and lifecycle lessons in the [feature tour](../README.md).

## Experimental: external CLI confinement (`MazewallProcess`)

Run the standalone `MazewallProcess` example in a fresh JVM (requires Linux
Seccomp + Landlock; works without `CLONE_NEWUSER` or installing a process-wide
`NO_EXEC` baseline on the host JVM):

```bash
./gradlew :demos:cli-demo:runSubprocessWedgeExample --console=plain
```

[SubprocessWedgeExample.kt](src/main/kotlin/demo/SubprocessWedgeExample.kt) proves
three kernel boundaries against a real child binary under `@OptIn(MazewallExperimental::class)`:

- **Allowed read**: `/bin/cat` reads `workspace/input.txt` inside the declared
  `allowReadOnly(workspace)` root.
- **Denied sibling traversal**: `/bin/cat` fails with `Permission denied` on
  `sibling.txt` outside the workspace while the host JVM still reads it.
- **Denied unlisted binary / shell-out**: `/bin/sh -c` fails to execute `/bin/cat`
  because only the declared `executable` (and explicit `extraExecutables`) receive
  Landlock `EXECUTE` rights.

For executable JUnit assertions, run
[SubprocessWedgeExampleTest](src/test/kotlin/demo/SubprocessWedgeExampleTest.kt).

## Experimental: kernel-level testing profiler (`TestProfiler`)

Run the standalone `TestProfiler` CLI demos in fresh JVMs (requires Linux 5.13+
`x86_64` with `SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_TSYNC`, Landlock ABI v1+,
and `process_vm_readv` permitted; see [Testing with Mazewall](../../docs/guides/testing-with-mazewall.md)):

```bash
./gradlew :demos:cli-demo:runConcurrencyRaceExample --console=plain
./gradlew :demos:cli-demo:runTrickyKernelTestingExample --console=plain
./gradlew :demos:cli-demo:runSbobAndPortalKernelTestingExample --console=plain
./gradlew :demos:cli-demo:runCrossModuleSynergyTestingExample --console=plain
```

- **[ConcurrencyRaceExample.kt](src/main/kotlin/demo/ConcurrencyRaceExample.kt)**
  (`runConcurrencyRaceExample`): reproduces 5/5 lost updates via `SyscallBarrier`, catches
  native FFM `usleep` on a Virtual Thread carrier, and catches mid-transaction external
  network + orphaned async I/O leaks.
- **[TrickyKernelTestingExample.kt](src/main/kotlin/demo/TrickyKernelTestingExample.kt)**
  (`runTrickyKernelTestingExample`): demonstrates four subtle OS-boundary checks —
  unbound 15-char event-loop blocking (`reactor-http-ep`) with `allowBlockingCallsInside`,
  FFM `pthread_mutex_lock` contention under `assertContentionBudget` (contrasted with
  uncontended per-worker mutexes), zero-copy `sendfile` enforcement plus default fail-closed
  file-backed `mmap` blind-spot guard (`Tooling:` hint), and atomic `.tmp` writer crash
  consistency under injected `KernelFaultErrno.ENOSPC`.
- **[SbobAndPortalKernelTestingExample.kt](src/main/kotlin/demo/SbobAndPortalKernelTestingExample.kt)**
  (`runSbobAndPortalKernelTestingExample`): demonstrates `SbobTestProfiler.captureAndReconcile`
  catching an unwaived FFM `openat` blind spot (frozen Java stack + `primaryObservedCoveragePercent`)
  and `PortalTestProfiler.assertWorkerIoBoundary` catching swallowed-`IOException` `/etc/hosts`
  and ambient sibling escapes inside `PortalLoopbackHarness`.
- **[CrossModuleSynergyTestingExample.kt](src/main/kotlin/demo/CrossModuleSynergyTestingExample.kt)**
  (`runCrossModuleSynergyTestingExample`): demonstrates three Wave 5 synergies —
  `withBarrierControlVoid` + `connectFromStack` / `socketWriteFromStack` catching mid-syscall
  cancellation socket leaks (`FD_LEAK_DETECTED`) while clean closes pass, descendant subprocess
  inspection and orphan detection (`inspectDescendantProcesses`, `forbidOrphanedSubprocesses`,
  `ORPHANED_SUBPROCESS`), and Portals v5 two-domain `@PortalCallback` / `@PortalHandle` checks
  (`assertTwoDomainIoBoundary`, `wrapCallback`, `UNCLOSED_PORTAL_HANDLE`).

For executable JUnit presentation assertions covering stages `09.1`
(`ConcurrencyRaceExample`), `09.2` (`TrickyKernelTestingExample`), `09.3`
(`SbobAndPortalKernelTestingExample`), and `09.4` (`CrossModuleSynergyTestingExample`), run
[TestingProfilerPresentationTest](src/test/kotlin/demo/TestingProfilerPresentationTest.kt):

```bash
./gradlew :demos:cli-demo:presentationTest --tests '*TestingProfilerPresentationTest' --console=plain
```

For host-safe API/matcher verification without installing seccomp, see
`TrickyKernelTestingExampleTest` (`src/test/kotlin/demo/TrickyKernelTestingExampleTest.kt`),
`SbobAndPortalKernelTestingExampleTest` (`src/test/kotlin/demo/SbobAndPortalKernelTestingExampleTest.kt`),
and `CrossModuleSynergyTestingExampleTest` (`src/test/kotlin/demo/CrossModuleSynergyTestingExampleTest.kt`).

## Modes

- `unsafe` expects the simulated JNDI exploit to create a marker inside an owned private temporary directory.
- `safe` applies the combined `Policy.NO_EXEC` and `Policy.NO_NETWORK` contract and exercises both process execution and a loopback connection. Before the permanent process baseline, it proves the exact payload command can create its private marker and removes that marker. The network control first verifies the exact loopback destination is reachable. Each prepared worker then completes benign work before attempting the forbidden operation.
- `profile` profiles a synchronous configuration-file read, refuses incomplete evidence, and reruns the same named operation under the compiled policy. Configuration content changes between runs so cached content cannot satisfy the positive control. It also attempts an unprofiled path read.
- `both` and the default `all` run `unsafe` and `safe` only. Profiling requires the explicit `profile` command.

Incomplete profiles are printed as diagnostics and never installed for enforcement. A profile run that cannot produce complete evidence exits with code `2`. Profile artifacts are not written over existing repository files.

The profile demonstration reads files synchronously; it does not demonstrate asynchronous io_uring containment. Permission-looking exceptions retain inferred evidence and never count as authenticated policy-denial proof.

Safe-mode verification expects controlled operation refusal. It checks that the
payload process receives a permission failure without creating its marker, and
that connecting to the previously reachable loopback destination receives a
permission failure. These scenarios may pass with `INFERRED_PERMISSION_FAILURE`,
which remains visible alongside the underlying Java exception in the report.
Passing establishes the controlled operation's observed refusal; it does not
authenticate which kernel policy denied the operation or claim general RCE
isolation. Arbitrary permission-looking exception text is insufficient.

Expect a successful unprotected marker creation, successful benign work on the
restricted workers, and passing process/network refusal results with explicit
evidence and causes. Missing executables, connection refusal, setup failures,
timeouts, interruption, incomplete cleanup, and escaped effects still fail the
command. Profile mode retains its stricter authenticated-denial expectation;
inferred evidence from its unprofiled-path probe remains inconclusive.

Required execution uses `ManagedRuntime.open/prepare/submit` and real invocation handles,
with one dedicated platform worker and one admission per domain. Safe mode explicitly installs
the permanent `NO_EXEC_HOTSPOT` process baseline. Profile mode starts its daemon before opening
a runtime with an explicitly launch-compatible process baseline. Worker policies retain the
demo's existing strict executable-mapping restrictions; these are not a general HotSpot recipe.
Results are awaited for at most ten seconds; timeout or interruption requests cancellation,
not physical termination. The application retains runtime owners through bounded incomplete
drain and retries drain before exit. `executionEnd()` and completed drain account for actual
body/cleanup and worker retirement respectively; closing never uninstalls kernel filters.
Unprotected comparison execution remains separate and runs before the safe-mode baseline.

All attack markers and configuration fixtures are created beneath fresh owner-only temporary roots and removed afterward. The demo does not replace pre-existing files or follow caller-selected symlink targets.

## Running

The existing [development image](../../infra/dev/Containerfile) already installs
Clang and LLVM. To use its nested-seccomp environment instead of configuring host
build tools, run from the repository root with a caller-owned cache directory:

```bash
export MAZEWALL_UID="$(id -u)"
export MAZEWALL_GID="$(id -g)"
export MAZEWALL_CONTAINER_CACHE_DIR="$PWD/build/core-example-container-gradle"
mkdir -p "$MAZEWALL_CONTAINER_CACHE_DIR"
test "$(stat -c '%u' "$MAZEWALL_CONTAINER_CACHE_DIR")" = "$MAZEWALL_UID"
podman compose -f infra/dev/compose.yml up -d --build
podman compose -f infra/dev/compose.yml exec mazewall ./gradlew :demos:cli-demo:runWorkspaceExample --console=plain
```

Individual examples:

```bash
./gradlew :demos:cli-demo:run --args="unsafe"
./gradlew :demos:cli-demo:run --args="safe"
./gradlew :demos:cli-demo:run --args="profile"
```

Exit code `0` means every scenario matched its expectation. Exit code `2` means an attack unexpectedly succeeded, legitimate work failed, or infrastructure prevented a trustworthy conclusion.
