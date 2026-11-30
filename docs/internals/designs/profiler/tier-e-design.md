# Tier E — eBPF Semantic Enrichment: Technical Design Document

The separate [live stack scoping contract](../enforcer/live-stack-scoping.md) has
a native core only; its reviewed guard, bridge and enforcement remain proposed,
unimplemented and unqualified. It does not grant diagnostic streams,
markers, rings or dictionaries authorization authority; Tier E evidence remains
policy-ineligible. Historical results here do not qualify that proposed path.

**Status:** EXPERIMENTAL IMPLEMENTATION (InvocationId stack backend and correctness hardening, 2026-09-13)
**Component:** `:platform`, `:profiler`, `profiler/native/`
**Related:** [profiler-design.md](profiler-design.md) (Tiers P/S/A), [security-considerations.md](../core/security-considerations.md) (Shared-Memory ACE threat model)
**Work packages:** [docs/internals/backlog/implementation/issue-20260825-*tier-e*.md](../../backlog/implementation/)

---

## 1. Summary

> **Status: Implemented contract.**

Tier E adds a **semantic attribution plane** to mazewall profiling. Application code declares
*why* a thread is executing (`PDF_PARSE`, `STRIPE_CLIENT`, …); an eBPF uprobe records that
declaration into BPF task-local storage; a `sys_enter` tracepoint program reads it back at
syscall entry and emits attributed events. The result is a per-syscall answer to
*"which application-level operation caused this?"* — with **no JVM suspension, no
USER_NOTIF round-trips, and no per-syscall Java work**.

### 1.0.1 Collector ownership and cadence

> **Status: Implemented contract.**

`TierECollectorLoop` is the reusable profiler-library owner of collection cadence around one
`TierEProfilerSession`. It does not create a thread or own native producer lifetime; an embedding
integration supplies its execution context and calls `pollOnce()` or `runWhile(...)`. Each poll
copies ring records and performs dictionary joining through the session before the loop considers
idle pacing.

The loop has a continuous default, preserving the historical behavior. Integrations may select a
bounded adaptive policy with an initial delay, maximum delay, and multiplier. Pacing is based on
the number of ring records drained, not on the number of newly resolved syscalls: delayed dictionary
resolution is not evidence that the ring was idle. Any drained record resets the backoff. The loop
reports poll, active-poll, idle-poll, park, accumulated-park, and maximum consecutive-idle metrics.

An empty drain is never a producer barrier. The integration must establish producer closure by its
own lifecycle protocol and provide that fact to `TierECollectorLoop.finish(..., producerClosed)`.
The loop delegates terminal reconciliation to `TierEProfilerSession`; `producerClosed=false` stays
fail-closed and produces incomplete lifecycle evidence. This separation keeps scheduling policy
independent from attribution validity and prevents a quiet ring from being mistaken for completed
evidence.

`bpf_ktime_get_ns` timestamps are identity-adjacent kernel metadata, not automatically collector
latency measurements. `System.nanoTime()` does not promise the same epoch and is never subtracted
from kernel timestamps. The benchmark-only `TierELinuxMonotonicClock` instead uses Linux
`clock_gettime(CLOCK_MONOTONIC)` through the validated raw-syscall boundary, matching the clock
domain of `bpf_ktime_get_ns`. It records bounded logarithmic receipt-age summaries with inclusive
upper bounds for p50/p95/p99, plus sample count, min/mean/max, ring loss, and ready-record metrics.
The clock is disabled by default and is not part of production collector behavior. The rootful
five-fork burst matrix retained zero loss and complete evidence in both dictionary modes; its
receipt ages are host-specific scheduling observations, not a sustained-overload latency contract.
See [tier-e-receipt-latency-20260918.json](../../evidence/tier-e-receipt-latency-20260918.json).

The same matrix confirms that dictionary serialization and lock waiting are not the material
remaining costs on that host. Whole owned-ring draining plus collector joining exceeds exact stack
capture in both dictionary modes, but the whole-drain metric intentionally avoids intrusive
per-record clocks and cannot identify a specific reader operation. The 2026-09-19 five-fork
real-BPF direct-versus-legacy map/decode control retained complete evidence and every paired
95-percent interval included zero. It excludes mapped-record decoding as the material explanation
for the whole-drain aggregate. The remaining aggregate still includes copying, scan cadence, and
scheduling; no performance decision may describe it as unavoidable stack walking until those are
separated from CPU work.

**Implemented contract:** session draining appends collector results directly to its owned batch.
The public `AttributionCollector.accept()` list-returning API remains compatible; its temporary
result list is retained only as a benchmark control. The 2026-09-19 rootful five-fork paired
control retained identical `PASS`/`COMPLETE` decoded evidence for both paths and reduced measured
collector-join allocation from 541 to 474 bytes per ready record in dictionary/full-stream and
from 556 to 464 bytes in dictionary/unique-edge. Its workload-time intervals included zero, so
this is an accepted allocation reduction, not a claimed application-latency improvement. The
remaining 464--474 bytes per record must still be separated into necessary immutable evidence and
avoidable work before attributing Tier E overhead to exact stack walking. See
[`tier-e-collector-append-current-20260919.json`](../../evidence/tier-e-collector-append-current-20260919.json).

### 1.1 InvocationId stack backend (supersedes ContextId)

> **Status: Implemented contract.**

The implementation no longer treats an application label as the canonical attribution. A JVMTI
native-method proxy synchronously captures the current logical Java stack, interns it, allocates a
session-qualified `InvocationId`, and calls:

```c
mazewall_stack_marker(uint64_t invocation_id, uint32_t flags)
```

The marker uprobe writes `{invocation_id, sequence, flags}` to BTF-typed task storage. The raw
`sys_enter` program reads that exact task's value and emits an 88-byte record containing kernel
time, TGID/TID, syscall number, six arguments, invocation ID, sequence, and flags. Userspace joins
the event to the agent dictionary by ID only. Timestamp-nearest correlation and reuse of a previous
stack are forbidden.

**Implemented contract, not yet capacity-qualified.** Both system-wide BPF entry points compare the
current TGID with the immutable session target before reading or writing task storage. On x86_64,
`AUTO` installs `BPF_PROG_TYPE_RAW_TRACEPOINT` programs through `BPF_RAW_TRACEPOINT_OPEN` for
`sys_enter`; the raw context supplies `(pt_regs *, syscall_number)`, and the program copies the six
arguments through the kernel-read helper using the supported x86_64 register layout. This avoids the
CPU-global `perf_event_open` sampling gate before the BPF TGID filter. The legacy per-CPU perf
tracepoint path remains an explicit compatibility mode, not a sustained-capacity backend.

The earlier perf discrepancy is retained evidence: with `perf_event_max_sample_rate=25,750`, a clean
60-second 500/s target workload lost three `openat` calls in both the collector and an independent
counter-only tracepoint program, while `strace` proved the calls executed. A direct-raw diagnostic
run subsequently reconciled all 30,600 declared operations and all 30,600 independent audit entries
in both dictionary modes. A clean repeat also completed full-stream, but unique-edge missed four
operations while its raw audit remained complete and ring loss stayed zero. Direct raw attachment
bypasses the perf sampling mechanism, but these observations alone do not prove that sampling
caused the earlier omissions. Direct raw attachment remains `INCOMPLETE` for capacity promotion
until the remaining gap is classified with reliable attachment and workload-affinity evidence. Every mismatch remains
fail-closed. See [tier-e-perf-tracepoint-sampling-loss-20260921.json](../../evidence/tier-e-perf-tracepoint-sampling-loss-20260921.json)
and [tier-e-direct-raw-tracepoint-follow-up-20260921.json](../../evidence/tier-e-direct-raw-tracepoint-follow-up-20260921.json).

**Implemented benchmark diagnostic.** For a declared `openat` workload, a bounded benchmark-only
map now counts each expected directory descriptor only after the main program has validated the
target, marker attachment, task storage, nonzero invocation, and attachment generation. It is read
alongside the independent raw-entry denominator: a raw count without an exact-admission count is a
marker/admission gap; equal counts with a later missing operation localize the defect downstream.
The map is absent from normal sessions and is not evidence of capacity by itself. One clean
60-second 500/s run retained all 30,600 raw entries and all 30,600 exact-admission entries in both
dictionary modes. It is a diagnostic confirmation, not a multi-fork capacity promotion.

Only events delivered to the current tracepoint program can reserve a ring record for a validated
active invocation. Syscalls outside a native
boundary are counted in a bounded kernel `ambient_inactive` diagnostic rather than being emitted
as fabricated `InvocationId=0` records. This prevents ordinary JVM background activity from
consuming ring capacity or being misclassified as an attribution failure. A missing task pointer,
ring loss, invalid marker update, capture failure, or lifecycle inconsistency remains fail-closed
and makes the evidence incomplete. A declared workload must supply an independent denominator to
distinguish a missing expected attributed syscall from ordinary ambient activity; zero ambient
count is not claimed as complete syscall-attempt coverage.

The JVM API is doing the stack walk, not eBPF. Consequently inlined Java calls are represented by
the logical JVMTI stack rather than a native PC-only unwind. A bounded 129-frame request detects
depth truncation explicitly; capture failure, truncation, argument-read failure, ring loss, marker
failure, scope overflow, and unresolved dictionary IDs all make session integrity incomplete.

The current native interception manifest is HotSpot/OpenJDK-specific because it proxies exact
internal JDK native method names and ABIs. The stack/dictionary protocol and Kotlin session model
are JVM-neutral JVMTI concepts. Supporting OpenJ9 requires a separately tested binding manifest;
silently applying HotSpot signatures to another JVM would be memory-unsafe. The current eBPF
register layouts and syscall numbers are x86_64-only. AArch64 requires a separately verified
program builder before it can be claimed supported.

Virtual threads are first-class Tier E executions on supported JVMs (validated on JDK 25): the
agent obtains the current `jthread`, reads `Thread.isVirtual()` and `Thread.threadId()`, and assigns an opaque,
session-local `ExecutionId`. Every resolved syscall retains both the carrier `TaskIdentity` from
eBPF and the logical `ExecutionContext { ExecutionId, VIRTUAL }` from the exact native boundary;
thread names and raw Java thread IDs are never exported. The JVMTI virtual-thread-end callback
retires the private ID lookup, so a later JVM reuse of a Java thread ID cannot reuse an old logical
execution identity.

The proxy is intentionally exact and therefore pins a virtual thread during the native interval.
Tier E reports the count and total duration of those intervals in `SessionIntegrity`; they are
overhead telemetry, not an attribution shortcut. There is no portable JVMTI mount/unmount event
stream on which to base a non-pinning carrier-to-virtual-thread join. A different current logical
execution observed in a carrier-local nested scope clears attribution and makes the session
incomplete rather than restoring a stale context.

The agent-definition protocol is version 2. Its reader accepts version 1 artifacts for offline
compatibility, but a version 1 event marked virtual has no execution identity and is terminally
`EXECUTION_IDENTITY_UNRESOLVED`, never a resolved virtual attribution.

### 1.1.1 Stack-walk API status and adoption rule

> **Status: Implemented contract.**

`JVMTI GetStackTrace` is the current exact-stack backend. It is a supported JVM TI operation that
returns logical `{jmethodID, BCI}` frames, including the JVM's view of inlined calls; it is safe to
call synchronously from the native binding proxy, but it is not a low-latency API. Method/class
names and descriptors are resolved lazily outside the exact key where possible.

The following are **not** replacements in the current implementation:

* Java `StackWalker` is a current-thread Java API. Calling it from a JNI callback adds a native to
  Java transition and Java frame/object materialization; it does not provide a lower-level,
  syscall-correlated fast path.
* `AsyncGetCallTrace` is an exported HotSpot-private symbol, not a supported JVM TI API. Its
  historical failure modes rule it out for an attribution backend that must report unknown rather
  than attach a wrong stack.
* JDK 25's experimental JFR CPU-time profiler can collect asynchronous sample stacks, but sampling
  is not a one-for-one syscall attribution protocol and cannot replace the explicit
  `InvocationId` handoff.

JEP 435's proposed asynchronous stack-trace API is the intended future direction, but it has not
become a released API. As of 2026-01 the OpenJDK work is explicitly a proof of concept: one design
delivers the result as an asynchronous JFR event with caller `user_data`, and another uses JVMTI
callbacks. Tier E must not depend on either design until it is released and has passed the Tier E
differential suite. At that point, add it as an optional HotSpot backend behind the existing
dictionary model; require zero wrong pairings across compilation, deoptimization, class unloading,
and virtual-thread tests before changing the default.

References: [JVM TI stack-frame specification](https://docs.oracle.com/en/java/javase/25/docs/specs/jvmti.html),
[StackWalker API](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/lang/StackWalker.html),
and [OpenJDK asynchronous stack-walker RFC](https://www.mail-archive.com/serviceability-dev@openjdk.org/msg26652.html).

Definitions are persisted when the target JVM unloads the agent by default. This keeps dictionary
I/O off attributed target threads and permits delayed resolution, but a crash leaves IDs unresolved
and therefore makes the run incomplete. `TierEProfilerSession` also supports an opt-in
`DictionaryBatchSink` for bounded asynchronous publication while preserving the same binary records
and fail-incomplete semantics; the file artifact remains the compatibility and recovery boundary.

The optional `DictionaryBatchSink` is that bounded asynchronous-channel boundary. The encoder keeps
definitions in its bounded queue until a sink returns `Committed`; `RetryableFailure` rolls back the
same batch and preserves byte order and watermark, while `TerminalFailure` and any uncommitted tail
make transport incomplete. Only one batch may be prepared at a time, and `drainEncoded()` remains
the immediate-commit compatibility adapter. The existing unload-time file remains the default source
of definitions, so introducing the sink does not change the native agent wire format.

The privileged differential acceptance gate runs the same timed file-workload body through Tier E
and the existing USER_NOTIF stack oracle. It requires `wrong=0`, `lost=0`, at least five resolved
workload syscalls per iteration, and fails unless Tier E is faster. On the 2026-09-06 Docker gate
(100 iterations), Tier E took 110,216,326 ns and USER_NOTIF took 308,617,796 ns (2.80x speedup).
These numbers are evidence for that environment, not a portable performance guarantee.

### 1.2 No-profiler control measurement

> **Status: Historical evidence.**

The Tier E-vs-USER_NOTIF comparison alone is not a measure of application overhead.  On
2026-09-06, the same file workload (1,000 write/read iterations, JDK 25 Graal, privileged
Docker with host PID namespace, target pinned to CPU 11) was measured from immediately before
the workload body to immediately after it.  JVM launch and Tier E attach time were excluded.

| Mode | Samples | Median workload time | Change from no profiler |
|---|---:|---:|---:|
| No profiler | 7 | 405.7 ms | baseline |
| Tier E (JVMTI native binding + uprobe + eBPF) | 7 | 839.6 ms | +107% (2.07x) |
| Tier S (`USER_NOTIF` oracle) | 3 | 3,158.5 ms | +679% (7.79x) |

All Tier E samples had `wrong=0` and `lost=0`; they produced 5,014 resolved observations per
run.  Tier E was 3.76x faster than the median USER_NOTIF sample, but it is **not low-overhead
yet** for syscall-dense work.  The Tier E samples ranged from 670.4 ms to 1,847.1 ms, so these
are diagnostic host measurements rather than a performance commitment.  The remaining work in
WP-12 is still required before making service-level throughput or latency claims.

### 1.3 Performance roadmap

The following order preserves Tier E's core guarantee: no observation may be assigned a stack
unless that exact logical stack has been proven at the corresponding native boundary.

1. **[Implemented] Reuse exact raw-stack keys in full-stream mode.** After every synchronous `GetStackTrace`, a
   stable `(jmethodID, BCI)[]` key can reuse an existing `StackTraceId` while the session still
   allocates a fresh `InvocationId` and emits every syscall. This removes repeated method-name,
   descriptor, and class-signature resolution without changing full-stream cardinality. Cache
   entries must retain weak class guards and be invalidated after class unloading.
2. **[Implemented baseline] Make the unavoidable capture path cheaper.** Reuse native frame and
   raw-key buffers per thread where the current proxy path permits. This reduces agent-side
   allocation, hashing, and locking, but cannot remove the HotSpot logical stack walk that proves
   the key. The 2026-09-19 calibrated capture study found no supported optimization candidate:
   `GetStackTrace` remained dominant, warmed hits already used the allocation-free `RawStackView`,
   and every enabled-versus-disabled timing interval included zero. Production phase clocks are
   now actually disabled when measurement is off; that is a benchmark-correctness fix, not a
   claimed application-latency gain.
3. **[Required hardening] Offer an explicit reduced-payload coverage mode.** A coverage-only report may request only a
   syscall number and canonical stack edge, avoiding six-register argument capture where callers
   do not need representative arguments. It must not claim a full stream. Unknown/unmarked
   activity must remain visible as an integrity failure, either as events or as a clearly reported
   aggregate counter.
4. **[Implemented contract] Prefer a validated lower-cost marker transport.** On x86_64 an `AUTO`
   attachment selects the verified versioned USDT marker and retains the same per-thread state
   transitions and binary/attachment verification as the plain-uprobe compatibility path.
5. **[Required hardening: correctness supersedes historical cost rejection] Scoped tracepoint attachment.**
   Per-platform-TID perf tracepoints require full JVM/carrier lifecycle tracking, and the prior
   rootful five-pair node-noise probe observed mixed unrelated-workload deltas from `-59.27%` to
   `+11.05%`, with a `-5.17%` median. That result rejected the change as a performance optimization,
   not as a correctness repair. The later `strace`-proven upstream sampling loss means the
   CPU-global path is no longer eligible as a production sustained-capacity backend; lifecycle-scoped
   attachment must now be evaluated for correctness first. See
   [tier-e-node-noise-rootful-decision-20260920.json](../../evidence/tier-e-node-noise-rootful-decision-20260920.json).
6. **[Historical evidence: rejected default] Readiness-driven ring collection.** Polling the ring
   map descriptor after an empty drain preserved complete evidence and zero loss, but the
   fifteen-fork decision reached only 11.34% median collector-process CPU improvement in
   full-stream mode and 12.53% in unique-edge mode. Neither mode met the predeclared 15% confidence
   gate, and unique-edge also missed the receipt-p99 gate. Continuous polling therefore remains the
   production default; readiness-driven collection remains an explicit experimental policy.

Rejected shortcuts: Java `StackWalker`, `AsyncGetCallTrace`, a timestamp join, a per-method shadow
stack, and skipping `GetStackTrace` based only on prior history. Each either adds cost, lacks a
supported correctness contract, or cannot prove that a repeated raw key represents the current
logical stack.

The end state is deliberately shaped for later reimplementation inside Kubescape's
node-agent:

```text
Java code                         Linux kernel / eBPF
─────────────────────────────     ────────────────────────────────────
MazewallContext.run(PDF_PARSE)
    │ FFM downcall
    ▼
mazewall_context_marker(42)       uprobe fires synchronously
                                  bpf_task_storage_set(current, 42)
    │
    ├─ Files.readString(...)
    ▼
openat("/tmp/in.pdf")             sys_enter raw tracepoint
                                  ctx = task_storage[current]   → 42
                                  ringbuf: { tid, openat, ctx=42 }
```

## 2. Position in the Tier Taxonomy

> **Status: Implemented contract.**

| Tier | Mechanism | Privilege | Output | Completeness |
|---|---|---|---|---|
| P | eBPF tracepoints / strace descendant | host root / rootful container | raw syscall stream | complete, unattributed |
| S | Out-of-process `USER_NOTIF` supervisor | unprivileged target | exact syscalls + JVM stacks | complete, slow, suspends tracee |
| A | Iterative deny-and-retry | zero privilege | Landlock paths + syscalls | converges over N runs |
| **E** | **JVMTI logical stack → InvocationId uprobe → task storage → `sys_enter`** | **privileged collector; target agent stays unprivileged** | **syscall + canonical Java stack ID** | **complete only when every explicit integrity counter is zero** |

Tier E does not replace policy-grade Tier S. It is a profiling/attribution backend: exact logical
stacks for covered native bindings, with explicit UNKNOWN/incomplete results outside that coverage.

## 2.3 Current implementation contracts (2026-09-13)

> **Status: Implemented contract.**

The current Tier E implementation is in `:profiler` under
`io.mazewall.profiler.tierE`; the historical `tier-e-proto` and `ebpf-prototype`
paths are not active modules. The following contracts are executable in the current
source tree:

- `TierEClientSession` applies a 30-second receive deadline after `accept()`. A
  `SocketTimeoutException` is an idle event that rechecks shutdown state; hard I/O
  errors still end the client session.
- `ProbeMain` owns `--probe`, `--probe-stdin`, and `--probe-cmdfile`. The production
  `TierEKotlinDaemon` entry point has no probe-only command modes.
- `TierEBpfProgramBuilder` reserves map slot 5 for a bounded LRU context metric map.
  Context counts are diagnostic snapshots exposed by `TierEbpfEngine` and formatted
  in deterministic context-id order; they never authorize or suppress attribution.
- `BpfRingBufferReader` maps only the metadata page as `PROT_READ|PROT_WRITE` and
  maps the data alias as `PROT_READ`. Its regression tests exercise BUSY, DISCARD,
  wraparound, acquire/release cursor movement, and concurrent reservations.
- `TierEProfilerSession` routes an opt-in `DictionaryBatchSink` through
  `prepareBatch()`, sink delivery, and commit/rollback; `drainEncoded()` remains
  the immediate-commit compatibility adapter. `DictionaryBatchPublisherTest`
  covers retry, reconnect, terminal failure, daemon crash, abandoned batches,
  and opaque batch identity.
- `TierEEndToEndIntegrationTest` runs the native agent and real session together
  and verifies a failed dictionary write is retried with identical bytes before
  terminal finish. `TierEDaemonNativeWorkflowIntegrationTest` covers rootful
  daemon attach, status, detach, and shutdown around an agent-loaded workload.
  The retained rootful fixture evidence additionally proves that session-bound
  MZSE v2 admission, both full-stream and unique-edge dictionary retry paths,
  and the daemon-owned lifecycle complete without skips. See
  [tier-e-production-runtime-rootful-20260920.json](../../evidence/tier-e-production-runtime-rootful-20260920.json).
- `lifecycle_identity_stress_fixture` repeats fork/exec identity transitions;
  Kotlin `InvocationReplayMachineTest` covers detach, exec, PID reuse, sequence
  gaps, callback suppression, and validated re-entry. These fixtures reject stale
  identities before replay restoration.

## 2.4 Performance and lifetime evidence

The native agent's exact stack path reports `GetStackTrace`, aggregate raw-key lookup, raw hashing,
full raw-key equality, symbolization-generation validation, weak-class-guard validation,
canonical-cache lock wait, and logical-frame metadata resolution separately. Marker set, admission
clear, exact set, exit clear, collector work, serialization, and publication remain separate
dimensions. The optional `benchmark-phases` agent option emits those totals and cache hit/miss
counts without changing definitions. When it is absent, phase clock reads and atomic counter
updates are omitted rather than merely discarded. The paired `tier-e-capture-timing` scope rotates
enabled and disabled variants so instrumentation perturbation is measured instead of assumed.
Logical metadata is immutable after insertion and keyed by
method identity plus symbolization epoch; every value carries a weak declaring-class
guard and is rejected when the class is unloaded. The cache is bounded at 4096 entries.
Class load, retransformation, and redefinition advance the epoch, preventing cross-version
method collapse. A live Java retransformation fixture and full-stream/unique-edge
warmed benchmark fixtures run in `profiler/native` CTest.

## 2.5 Protocol fixture contract

The committed JSON transcripts under `profiler/src/test/resources/protocol/` are the
wire compatibility boundary for the current framed control daemon. They replay through
`ControlProtocol` and `ControlSessionMachine` and compare the exact rendered reply bytes.
The fixtures cover successful attach/status/detach/shutdown, `BUSY`, `ALREADY_BOUND`,
`MARKER_BUILD_ID_UNREADABLE`, `NOT_MAPPED_IN_TARGET`, and terminal `STATE` failures.
Any future wire-visible change must update these fixtures in the same change.

## 2.6 Privileged fixture boundary

> **Status: Implemented contract.**

The native CTest suite includes the seccomp denied-attempt boundary fixture, which
reports `attempt_missed=1 observed_sys_enter=0 verdict=INCOMPLETE`. This is deliberately
not an exact Tier E observation: attempts denied before the selected `sys_enter` path
are outside the capture domain. Rootful Docker is authoritative for local privileged
BPF, seccomp, and runtime fixtures; CI retention is a separate delivery concern.
Rootless Podman remains an environment limitation and must be recorded as `INCOMPLETE`,
never converted into a passing kernel claim.

### 2.1 Optional unique-edge emission

> **Status: Implemented contract.**

`TierEEmissionMode.FULL_STREAM` is the default.  The opt-in
`UNIQUE_STACK_SYSCALL` mode still proves the complete logical stack at every proxied native
boundary using the JVMTI `(jmethodID, BCI)` sequence, but it reuses a canonical stack context
after an exact match. The kernel coverage map is diagnostic only: it reserves and submits every
ring observation. Collector-owned acknowledgement is the only suppression boundary, so a failed
downstream write leaves a later identical observation eligible for retry.

This mode is a unique-edge coverage report: arguments are representative of the first retained
observation, event counts are unavailable, and it must not claim `FULL_STREAM` completeness.
Unmarked syscalls, failed stack capture, argument-read failures, and ring loss remain explicit
incomplete evidence.  It is never an enforcement or policy-generation input.

**Implemented contract: benchmark coverage discovery.** The additive
`tier-e-coverage-discovery` scope evaluates a workload-declared corpus independently of event
completeness. `TierECoverageOracle` declares 72 named call paths into `openat`: 24 common paths
executed 3,000 times each, 24 infrequent paths executed 124 times each, and 24 singleton paths.
The total is 75,000 measured operations. Seeded schedules are identical across flavours in a
fork and change between forks. Singletons span the measured interval, including its endpoints.
Warm-up operations have separate descriptors and do not execute the measured named paths.

The child atomically publishes the descriptor-to-path schedule before its workload gate opens.
Only complete, exactly resolved records in the session's acknowledged retained output recover
coverage. Missing repetitions can coexist with `coverage_verdict=PASS`; missing paths produce
`INCOMPLETE`, incorrect attribution produces `FAILED`, and unavailable oracle evidence produces
`UNVERIFIED`. Existing operation-oracle and whole-session verdicts remain unchanged. Coverage
results never establish completeness for an unknown application's future paths or arguments,
and `policy_eligibility` remains false.

For the split fixture, an exact recovered-edge set may pass coverage even when
the terminal report and coverage manifest consistently say `INCOMPLETE` (for
example, deliberate ring loss). The verifier rejects unknown, duplicate,
missing, or malformed edges and contradictory terminal/manifest dimensions.
Both files must independently contain a nonblank registration ID and positive
session epoch before their session identities can match; two absent values
never establish a bound session. The
[Kotlin identity replay receipt](../../evidence/tier-e-kotlin-boundary-20260925/README.md)
preserves all 30 retained fault-arm coverage verdicts after this check.
Coverage never upgrades transport completeness, lifecycle validity, or policy
eligibility: whole-session acceptance still requires complete terminal evidence.

**Implemented contract: split-privilege coverage artifact.** A rootful operator-owned collector
may enable `TIER_E_COVERAGE_MANIFEST=1` only for benchmark fixtures. After terminal dictionary
resolution and collector-owned acknowledgement, it atomically writes
`<registration>-<session>.tier-e-coverage.json` below `TIER_E_EVIDENCE_ROOT`. The separate
artifact binds its registration/session identity, target-oracle checksum, canonical terminal
report checksum, all terminal dimensions, and bounded exact acknowledged edges. Each edge is
the normalized workload frame identity plus the oracle-selected syscall number and capture
flags; it never uses `InvocationId`. The target writes the declarative oracle before the workload
gate opens, but never reports recovered coverage. Missing or unreadable artifacts are
`UNVERIFIED`; missing declared edges are `INCOMPLETE`; contradictory rows are `FAILED`. Normal
deployments emit neither this file nor its additional collector work.

After `./gradlew :profiler:installDist`, run
`profiler/build/install/tier-e-daemon/bin/tier-e-tools fixture-run profiler/config/tier-e/smoke.json "$PWD" "$PWD/build/tier-e-smoke"`
for the bounded 72-edge rootful smoke. It runs the target non-root and the collector privileged, and retains the
target oracle, collector manifest, terminal report, dictionary envelope, logs, and verdict. The
default smoke uses one operation per path; `TIER_E_SPLIT_COVERAGE_OPERATIONS=75000` explicitly
selects the paced sustained stress schedule and must retain its own incomplete evidence if a
bounded retention limit is reached.

**Historical rootful split-topology evidence, 2026-09-22.** Five rotated 75,000-operation
forks per flavour used seeds 23063–23067. Both dictionary modes recovered all 72 declared
paths in every fork with complete terminal dimensions; dictionary/full-stream retained about
225,000 syscall records, whereas unique-edge retained 224 representatives. The default
100,000-record collector cap truncated the first stress attempt (59/72 paths), so the
benchmark-only runner provisioned 250,000 records under the unchanged 64 MiB byte budget.
Both inline flavours were incomplete in all ten sustained forks because their encoded native
terminal snapshot exceeded the 64 MiB bound; no MZSE file was published. The terminal reason
is `ARTIFACT_UNAVAILABLE`, with `transport_completeness=false`, not session mismatch. The
[per-fork report](../../evidence/tier-e-split-coverage-20260922/report.md) retains raw logs,
oracles, manifests, checksums, and every dimension. These paced results qualify observed
coverage only; they are not an application-slowdown or full-history comparison. Production
dictionary/full-stream, 100,000-record default, and `policy_eligibility=false` remain unchanged.
The registered-artifact negative fixture also retains rootful missing, malformed, symlinked,
unclosed, and wrong-session cases. Each is incomplete with failed transport, attribution, and
lifecycle dimensions; none upgrades to policy eligibility. This does not yet establish stale-PID,
PID-reuse, delayed-closure, or split-topology application-overhead qualifications.

`profiler/build/install/tier-e-daemon/bin/tier-e-tools coverage-run smoke "$PWD" "$PWD/build/tier-e-coverage"`
runs a reduced corpus retaining all 72
paths. The `full` argument runs five rotated forks of baseline, dictionary/full-stream,
dictionary/unique-edge, inline/full-stream, and inline/unique-edge at 1,250 operations/s. The
workload JVM starts on its assigned CPU; benchmark attachment setup targets that CPU before
the collector moves to its separate CPU. Effective affinities are recorded. This corrects the
older benchmark's leader-only post-start pinning, which did not establish Java-thread affinity.
Record-count capacity is derived from declared operation bounds; the existing retained-byte
budget remains enforced.

Artifacts retain per-fork coverage and event verdicts, frequency-specific recall, discovery
observation times measured from workload-gate release (including warm-up and any dictionary
publication delay), full decoded stacks, manifests, logs, and checksums. Discovery is observed
after retention; records first resolved during terminal finish use the subsequent report time
as an upper bound. These are not exact syscall timestamps or exact acknowledgement timestamps.
The paced workload duration is not an unpaced application-slowdown measurement. Child CPU and
peak RSS cover the baseline JVM or the Tier E collector JVM, not the combined Tier E process
tree. Native definition accounting, encoded publication bytes, and process RSS remain separate.
Failed preflight publication is reported from its explicit diagnostic even when the legacy
`failed_publications` counter, which only counts exceptions, remains zero.
Stack comparisons preserve every
frame, descriptor, BCI, capture quality, and capture flag, while normalizing process-local
loader tags and hidden-class address suffixes without merging distinct identities within a
run. Version qualification is the identical immutable bundle and JDK for this workload, which
does not perform redefinition. It is not a general cross-redefinition identity guarantee.

**Historical evidence correction.** The earlier minimal attachment controls counted
74,930/75,000 operations with perf compatibility and 74,955/75,000 with direct raw tracepoints.
These discrepancies do not conclusively establish a host/kernel delivery defect. Runtime
counters were unavailable, marker instrumentation and collector activity remained present,
and workload-thread affinity was not proven by leader-only pinning. Those runs remain
incomplete diagnostic evidence, not grounds for changing production attachment defaults.

**Historical host evidence: coverage selection, 2026-09-21.** The retained five-seed matrix
completed all 25 children. Both dictionary modes recovered 72/72 paths, including every
singleton, in every seed, with matching decoded stacks, zero missing expected operations and
zero ring loss. Dictionary/unique-edge reduced child-process peak RSS by a paired mean 12.97%
(95% bootstrap interval 9.93--15.12% lower); its CPU interval included zero. It is an appropriate
coverage-only option for this corpus, not a demonstrated CPU optimization. Dictionary/full-stream
remains the default. Both inline modes passed the small smoke but recovered 0/72 paths in every
full-corpus fork: their proposed terminal encoded snapshot exceeded 64 MiB before serialization,
leaving ring observations unresolved. Collector deduplication cannot repair that upstream
publication failure. These are workload-specific results, not unknown-application completeness
or unpaced slowdown claims. See the [retained coverage report](../../evidence/tier-e-coverage-discovery-20260921/report.md)
for raw artifacts, per-fork verdict dimensions, resource limitations and exact commands.

**Required hardening: bounded inline publication.** Do not qualify inline for this session size
or increase its limit from this result. A future change must preserve bounded memory and
dependency-complete acknowledged publication. The historical kernel-aggregation proposal required
demonstrate ring-transport loss of distinct edges and specify bounded map exhaustion, canonical
identity, retry ordering, acknowledgement, and terminal closure. It cannot recover observations
absent before its handler runs.

**Historical pre-experiment decision: kernel aggregation.** Do not replace the ring for the coverage
experiment. Any future aggregate must distinguish canonical stack identity from per-invocation
identity, retain unresolved identity dependencies until an exact userspace join, and mark
bounded-map exhaustion as incomplete rather than evicting unseen edges silently. Aggregation
must not suppress an unacknowledged representative: failed delivery requires an eligible retry,
and terminal closure requires both producer quiescence and acknowledged dependency-complete
output. The current independent oracle must demonstrate better rare-path recovery before this
additional protocol is considered. Collector-owned acknowledgement remains authoritative.

### 2.1.0 Hybrid coverage recovery (experimental implementation, 2026-09-23)

> **Status: Experimental, rootful correctness/fault-qualified on the 72-operation oracle;
> default promotion rejected.** Five development and fifteen decision forks per
> dictionary mode/marker configuration recovered 72/72 paths; fifteen paired
> fault forks per dictionary emission mode recovered every deliberately dropped
> singleton with ring transport and history incomplete. Final paired resource
> gates failed: both modes' receipt-p99 bounds exceed their allowances and
> full-stream's combined-CPU bound exceeds 1.25. The measured decision
> therefore rejects default promotion, while preserving the experimental opt-in.
> Forty hybrid-only sustained 75,000-operation forks recovered all 72 paths,
> including every singleton (historical host correctness). A real guest-host
> PID-reuse incarnation is now qualified for a controlled watcher-pause window
> with a negative collector verdict, and same-guest long matched v1/v2/hybrid
> controls are qualified as diagnostic paired measurements only: their
> profiler-only CPU values are not directly comparable to the short host
> calibrated gates above, which remain failed. Dictionary/full-stream remains the default and
> `policy_eligibility=false`. See the [retained qualification evidence](../../evidence/tier-e-hybrid-20260923/README.md),
> the [guest-host PID-reuse evidence](../../evidence/tier-e-real-host-pid-reuse-20260924/README.md),
> and the [same-guest long matched control evidence](../../evidence/tier-e-long-matched-controls/README.md).

An opt-in hybrid mode preserves an exact stack/syscall edge in a bounded kernel
map when its ring event cannot be delivered. The ring stream is unchanged:
every ring event is still attempted exactly as today, and recovery never
suppresses kernel events or promises lower producer CPU.

- **Marker v2.** `mazewall_stack_marker_v2(invocation_id, stack_trace_id, flags)`
  with a versioned `stack_marker_v2` USDT probe (`8@%rdi 8@%rsi 4@%edx`).
  One marker version is selected per session (`TierEOptions.markerVersion`,
  default `V1`; daemon `TIER_E_MARKER_VERSION=v1|v2`, fail-closed on unknown).
  Registered experimental v2 sessions require a bounded agent-startup proof
  of the selected v2 version, session tag, and process start time before BPF
  engine construction or successful ATTACH. A missing or v1-selected proof
  rejects workload admission, separately from symbol/USDT-note validation;
  the proof is target-authored profiling evidence, not adversarial attestation.
  The native scope carries the canonical stack id for nested return and
  validated re-entry; both identities are cleared before profiler JVM work,
  callback suppression, capture failure, detach, and exec invalidation.
- **32-byte task storage.** The v2 value adds `stack_trace_id u64 @24` behind a
  distinct `mazewall_invocation_state_v2` BTF type. The 88-byte ring record is
  unchanged. Disabled sessions keep the existing 24-byte layout and program.
- **Bounded retained-edge map.** One ordinary non-LRU hash per experimental
  session, default 4,096 entries, keyed by session epoch (`u64`, zero-extended
  session tag), canonical stack id (`u64`), syscall number, and capture flags.
  The 24-byte key binds the immutable edge; the 96-byte value extends the
  88-byte ring fields with attachment generation and reserved zero.
  Insertion runs after exact admission and before ring reservation with
  insert-if-absent semantics; other failures increment an explicit counter.
  No eviction or deletion exists during the session.
- **Scanning.** A dedicated map reader runs independently of ring draining;
  live sweeps start every 100 ms, read at most 256 entries per batch, and
  transfer immutable, bounded pages to the serialized collector owner.
  Repeated keys are not requeued. The reader is joined before the exclusive
  final scan after producer quiescence and ring drain.
- **Validation and acknowledgement.** Candidates become immutable
  `CoverageCandidate` records validated against session, target process,
  attachment generation, accepted flags, and dictionary definitions without
  replaying task state. Ring-derived and
  map-derived coverage share collector-owned acknowledgement: `SHADOW` compares
  without committing, `RECOVER` commits only after retained-output retention.
  Full-stream ring events are never suppressed by map acknowledgement.
- **Evidence.** Additive `recovery_evidence` in session integrity and the
  terminal report: capacity, entries, insertion failures, pending candidates,
  recovered edges, acknowledgement retries, scan batches/latency, discovery
  source, and bounded dependency-relative latency histograms. Ring transport and event-history
  verdicts stay authoritative; a recovered singleton keeps them incomplete.

The userspace collector treats a resolved unique edge as an **emission candidate**, not as an
already emitted record. The candidate has three legal states: `CANDIDATE` (eligible for output),
`RETRYABLE` (the downstream sink rejected or did not retain it), and `ACKNOWLEDGED` (the sink
confirmed retention). Only `ACKNOWLEDGED` edges enter the deduplication set; a failed first emit
therefore leaves a later identical observation eligible for retry. The Tier E session acknowledges
records only after retaining them in its immutable result, while direct collector integrations must
call the acknowledgement boundary after their sink succeeds.

The collector is organized as three independent responsibilities: an invocation/dictionary joiner
holds delayed observations by explicit invocation ID, an integrity accumulator owns loss and
completeness dimensions, and a unique-edge gate owns acknowledgement-based suppression. None of
these components performs timestamp matching or restores state from an older invocation.
Unique-edge candidates also carry an opaque, session-local `EmissionToken`; acknowledgement consumes
only the exact outstanding token (or the exact object returned by the compatibility API), so a
reconstructed, duplicated, or foreign record cannot commit dedupe state.

Dictionary transport has an independent transactional lifecycle: `PREPARED` batches remain owned
by the pending queue, `COMMITTED` batches are removed and advance the watermark, and
`ROLLED_BACK` batches remain byte-identical and retryable. Only one batch may be in flight; an
unresolved in-flight batch at session termination is incomplete evidence, never an implicit commit.
The legacy `drainEncoded()` adapter commits immediately for compatibility, while new sinks must
use prepare/commit/rollback to make write failure observable.

### 2.1.1 Stack-definition transport flavours

> **Status: Implemented contract.**

`TierEStackTransport.DICTIONARY` is the default. It writes raw `MZSD v2`: each immutable
canonical stack definition appears once and successful invocations reference its
`StackTraceId`. `INLINE_PER_INVOCATION` is an opt-in diagnostic transport. It writes `MZSD v3`
and repeats the full immutable stack payload beside each successful invocation. Failed captures
continue to use the ordinary invocation failure record, so they remain explicit and are never
fabricated as an inline exact stack.

The collector normalizes both transports into the same `StackDefinition` and
`InvocationDefinition` model before joining ring observations. `InvocationId` stays an execution
identity, never a canonical-stack or unique-edge identity. MZSD v1 and v2 remain readable; a v3
reader rejects an inline record whose embedded stack ID conflicts with the invocation reference.

The native `benchmark-phases` option reports capture phases plus `serialization_ns` and
`publication_bytes` for dictionary/full-stream, dictionary/unique-edge, inline/full-stream, and
inline/unique-edge runs. These are host-specific comparison measurements, not universal latency
guarantees or a replacement for the existing regression gate. USDT is not a transport flavour;
it is the preferred validated x86_64 marker backend for an `AUTO` attachment request.

### 2.1.2 Trustworthy flavour benchmark contract

> **Status: Implemented contract.**

The rootful benchmark records a controlled-workload verdict separately from whole-session evidence.
`workload_correctness=PASS` requires the shared operation/checksum contract, an exact workload stack
and controlled unlink relationship for Tier E, no wrong exact workload stack, no ring loss and no
unexplained resolution status. Background `NO_ACTIVE_INVOCATION` records are retained as an explicit
count and make whole-session evidence `INCOMPLETE` when applicable; they do not silently convert
into either a pass or a false workload failure. Every result records `policy_eligibility=false`.

In unique-edge mode, missing resolved records are not treated as suppression. The collector emits
benchmark-only audit decisions for `CANDIDATE`, `ACKNOWLEDGED`, and `SUPPRESSED`; every declared
operation must have exactly one explicit terminal `ACKNOWLEDGED` or `SUPPRESSED` decision. A
candidate without acknowledgement is incomplete, and a missing decision is a missing operation.

Each run emits metadata, fork-start, fork-output, batch samples and an explicit terminal record.
Phase totals belong to the fork record, while samples contain only batch workload duration. The
benchmark rotates fork order, pins workload and collector to distinct physical cores, and supports
the full baseline/Tier E/USER_NOTIF comparison, paired cache comparison, and terminal-versus-live
publication comparison. Artifacts retain source revision, dirty state, JDK, OS, affinity, timeout,
raw child output, publication and retained-state counters.

For sustained collector diagnostics, non-empty ring drains additionally feed a fixed-memory
logarithmic histogram. `records_per_drain_p50_upper`, `records_per_drain_p95_upper`, and
`records_per_drain_p99_upper` are inclusive power-of-two bucket upper bounds, not exact order
statistics or retained per-drain samples. The bounded summary is emitted only with benchmark
phase accounting and never moves clocks, histogram retention, decoding, dictionary joining, or
sink I/O onto a capture thread. A rootful unique-edge diagnostic populated `<=31`, `<=63`, and
`<=511` records respectively, but its explicit task-storage-unavailable observations made whole
session evidence incomplete; it is therefore diagnostic evidence rather than a capacity claim.
See [tier-e-drain-distribution-diagnostic-20260920.json](../../evidence/tier-e-drain-distribution-diagnostic-20260920.json).
Without that benchmark-only diagnostic option, missing task storage remains the aggregate
`kernel_task_storage_unavailable` counter: it neither fabricates a zero-invocation observation nor
invalidates independently reconciled admitted workload events. The rootful production-shape
unique-edge confirmation retained complete evidence for all 10,600 declared operations while
reporting 412 aggregate unavailable observations. This is a scoped observation about non-admitted
ambient activity, not a claim of complete syscall-attempt coverage or a sustained-capacity ceiling.
See [tier-e-sustained-capacity-unique-edge-confirmation-20260920.json](../../evidence/tier-e-sustained-capacity-unique-edge-confirmation-20260920.json).

Calibration starts at 100 operations and doubles to at most 65,536. One shared count is selected
for every mode in a comparison block, frozen in both benchmark metadata and the run manifest before
decision forks start, and never shortened after measurement begins. Selection targets a 100 ms
fastest batch while bounding the predicted slowest batch to 15 seconds, retained bytes to 48 MiB,
and retained records to 75,000. If those constraints conflict, the largest safe doubled count is
used and `calibration_target=unmet` is explicit. `smoke` runs one fork and three measured batches,
`development` runs five rotated forks and ten batches, and `decision` runs fifteen rotated forks
and ten batches with paired bootstrap 95% intervals.

`TierECollectorLoopPolicy.READINESS_DRIVEN` is an experimental collector policy. After an empty
drain it polls the BPF ring-map descriptor for at most 10 ms, retries `EINTR` against a monotonic
deadline, treats descriptor error/hangup/invalid states as terminal, and rechecks shutdown after
timeouts. A readiness wakeup requests another drain; it is never producer-closure evidence.
Metrics distinguish waits, ready wakeups, timeouts, spurious wakeups, waited nanoseconds, receipt
age, CPU, loss, and terminal completeness. The 2026-09-19 decision rejected promotion, so
continuous collection remains the compatibility and production default.

The shared-openat oracle publishes its target root and directory-FD manifest by atomic pathname
replacement. The collector may wait for the manifest path, but never reads a directly appended
file; this prevents an attach-side parser from observing a partially written `fd=` record during a
large benchmark setup.

Benchmark preparation is separately cached by a content fingerprint over the native source,
profiler runtime source, Gradle inputs, compiler, CMake, JDK, and selected marker transport. A
reused CMake tree or `installDist` runtime must have the same fingerprint as the staged agent and
may only reduce preparation time; it must not alter workload configuration, result provenance, or
the measured process. Each staged bundle is copied from that immutable cache, checksummed again,
and given a new manifest before it is mounted read-only into the benchmark container. Missing or
malformed cache metadata is terminal preparation failure, never a reason to reuse an unverified
binary.

`scripts/run_tier_e_checks.sh` provides named verification lanes with retained per-stage logs:
`focused` runs the combined benchmark/lifecycle Kotlin filters in one Gradle invocation, `native`
runs deterministic CTest fixtures, `kernel-smoke` runs one rootful marker/BPF matrix, and `delivery`
runs the full profiler suite, native checks, and backlog validation. Fast lanes establish only local
correctness; performance and backend decisions still require the separately retained rootful paired
measurements.

Every rootful runner invocation also owns an immutable `run_id` shared by the manifest and
`runner-events.jsonl`. The event stream records build, bundle verification, and benchmark stage
transitions. The runner records `PASSED` only after it validates exactly one successful benchmark
terminal record, exactly one summary, at least one completed fork, and a sample count equal to the
summary count; otherwise its exit trap retains a `FAILED` or `CANCELLED` terminal event.
Sustained-capacity decision runs additionally require zero dirty **benchmark inputs** before their
first pilot stage: runtime/native/build files and the benchmark harness itself. Unrelated document
edits remain separately counted in the manifest but do not invalidate a content-addressed bundle.
A dirty benchmark input records `benchmark_input_dirty_decision_rejected` and exits before building
or launching a privileged workload. Smoke and diagnostic runs retain their provenance and remain
usable only as scoped evidence, never as a capacity decision.
The retained cancellation fixture sends `TERM` during bundle preparation and proves the runner
emits `CANCELLED` after its `bundle_build:STARTED` event while leaving no Tier E container active.
The rootful runner additionally retains a JSON manifest with the source dirty-tree fingerprint,
native-agent checksum, container image ID, kernel, CPU topology, arguments, deadlines, and raw-log
paths. It compiles as the local user, then performs privileged measurement from a read-only source
mount with writable scratch space only.

### 2.1.3 JDK-qualified capture-profile admission

> **Status: Implemented contract and historical rootful evidence.**

`full` remains the default exact-capture profile and is represented by omitting a native-agent
profile option. `TierECaptureProfile` is the single Kotlin configuration boundary: it validates
the finite manifest names, rejects empty, duplicate, and unknown selections, sorts valid members
in manifest order, and renders a bounded `capture-bindings=name+name` option. The legacy
`capture-profile=jdk25-unix-openat0` spelling remains readable for compatibility and selects only
the JDK 25 `sun.nio.fs.UnixNativeDispatcher.openat0` binding. The agent installs proxy bindings
during startup but keeps every narrowed profile closed until `VM_INIT` confirms
`java.specification.version == "25"` through a profiler-owned JNI lookup. A failed validation leaves
the selected bindings excluded rather than fabricating an exact stack or restoring a prior context.
Each finite manifest binding has admitted and excluded diagnostic counters. They report declared
capture-domain scope only; they never authorize attribution, alter marker transitions, or turn an
out-of-domain syscall attempt into an observed event.

Historical rootful evidence from 2026-09-18 retains this profile as an opt-in domain reduction.
Across fifteen paired JVM forks with the exact `openat` oracle, dictionary/full-stream had median
boundary times of `1,980,379 ns` for `full` and `1,640,671 ns` for `jdk25-unix-openat0`; the paired
full-minus-narrowed effect was `312,152 ns` per measured batch (bootstrap 95% interval
`[278,892, 404,393] ns`). This does not make `jdk25-unix-openat0` the default or prove a lower
full-domain capture cost: it admits fewer native boundaries by contract. The complete evidence,
including provenance and all verdict dimensions, is retained in
[tier-e-capture-profile-matrix-20260918.json](../../evidence/tier-e-capture-profile-matrix-20260918.json).

Paired profile statistics include a fork only when both the full and narrowed arms report
`workload_correctness=PASS`, complete whole-session evidence, and valid admitted-capture joins.
Excluded pairs are retained with machine-readable reasons; they never contribute to a median or
confidence interval. Expected exclusions of bindings outside the narrowed profile do not count as
missing dictionary definitions: validity requires every **admitted** capture to join exactly, with no
capture/admission failure, outcome mismatch, or unrecorded definition.

The retained rootful artifact
[`tier-e-capture-profile-20260917.jsonl`](../../evidence/tier-e-capture-profile-20260917.jsonl)
and adjacent [manifest](../../evidence/tier-e-capture-profile-20260917.manifest.json) were produced
at clean commit `051be6ab61530864e702c4e4bd3c8fc9968137b1` on kernel `7.2.4-x64v3-xanmod1`, JDK
`25.0.4`, and pinned CPUs `0,2`. Five rotated forks with three warm-ups and ten measured batches
each had `PASS`, complete Tier E evidence, valid admitted captures, zero loss, and zero attribution
failures for both arms. The baseline was independently workload-verified and correctly marked
`BASELINE_VERIFIED` / `NOT_APPLICABLE` for Tier E session evidence. The paired full-minus-narrowed
median was `221,849 ns` per 100-operation batch (bootstrap 95% interval `15,981..767,531 ns`), so
this workload shows a positive narrowed-profile saving. It is host- and binding-domain-specific
evidence, not a general Tier E performance guarantee or a policy decision.

The existing snapshot transport remains the default. Incremental dictionary transport is deferred
until stack-diverse, class-churn and long-session live-publication measurements prove that repeated
snapshot serialization is a material cost. The decision record
`issue-20260917-000001-defer-incremental-tier-e-dictionary-publication.md` defines the evidence
required before that protocol work starts.

The retained rootful paired-cache artifact `tier-e-cache-paired-20260917.jsonl` validates the
corrected benchmark contract across 450 samples. Cache-enabled medians were lower for all four
Tier E flavours and all five-pair bootstrap intervals excluded zero. Dictionary/full-stream with
canonical cache reuse remains the performance default; the report keeps the host/workload limits
of that conclusion explicit.

The corrected paired publication artifact
`docs/internals/evidence/tier-e-publication-paired-20260918.json` compares terminal against
100 ms live snapshots for all dictionary and inline flavours. It rotates the two publication
arms inside every JVM fork, excludes invalid pairs, and reports live-minus-terminal bootstrap
intervals. All four five-pair intervals include zero, so live publication has no demonstrated
workload-time benefit on this host and terminal publication remains the default. This is evidence
against a premature publication-mode change or incremental dictionary transport, not a claim that
live publication is never useful for a stack-diverse, class-churn, or long-running workload.

The stack-diverse follow-up
`docs/internals/evidence/tier-e-publication-stack-diverse-20260918.json` varies the exact Java
call depth from zero through fifteen while preserving the same openat operation oracle. A
dictionary unique-edge fork observed 28 validated cache misses and 7,787 hits. Live dictionary
publication produced five snapshots and roughly 0.9--1.0 MB per fork, compared with one roughly
0.35 MB terminal snapshot; the corresponding serialization totals remain about 0.9--1.0 ms. Only
dictionary unique-edge had a five-pair interval excluding zero, while the other three transport /
emission combinations remained inconclusive. Therefore this result neither promotes live
publication globally nor justifies incremental dictionary transport. Class-churn and long-session
evidence remain required before revisiting that decision.

The class-churn follow-up
`docs/internals/evidence/tier-e-publication-class-churn-20260918.json` creates a fresh disposable
child-loader proxy class for every sixty-fourth operation while preserving the same exact openat
oracle. Dictionary unique-edge observed 34 cache misses and 7,781 hits per fork without retention
exhaustion or failed publication. Live dictionary snapshots serialized about 1.0--1.3 MB across
five to six publications, compared with one 0.37 MB terminal snapshot. All four paired intervals
include zero under this generation-churn workload. Class churn is therefore measured and does not
justify incremental transport; a genuinely long-session measurement remains required.

The long-session follow-up
`docs/internals/evidence/tier-e-dictionary-publication-long-session-20260918.json` runs five
stack-diverse dictionary-only rotations with three warm-ups, ten 500-operation measured batches,
and five paired terminal/live forks. Live publication created 10--16 snapshots and serialized
roughly 5.9--11.7 MB per fork in 6--17 ms, compared with one 1.41 MB terminal snapshot in
approximately 0.8--1.1 ms. Both live-minus-terminal intervals include zero, with no failed
publication or retained-state exhaustion. Stack diversity, class churn, and long-session evidence
therefore all reject a premature incremental-dictionary transport change; terminal snapshots remain
the default and live publication remains opt-in.

The corrected full rootful comparison is retained as
`docs/internals/evidence/tier-e-full-matrix-20260917.jsonl`, with its provenance in the adjacent
manifest and its interpretation in
`docs/internals/evidence/tier-e-flavour-and-cache-report-20260917.md`. It contains five rotated
forks and 350 measured batches. On this native-call-heavy oracle workload, dictionary/full-stream
had the lowest Tier E median at 1.854 ms per 100-operation batch; inline and unique-edge showed no
demonstrated speed advantage. Paired cache A/B measurements showed a positive saving for every
Tier E flavour, so canonical cache reuse remains enabled. USER_NOTIF remained roughly three orders
of magnitude slower. These are host- and workload-specific observations, not universal overhead
guarantees or a policy decision.

The bounded rootful USER_NOTIF latency diagnostic retained in
`docs/internals/evidence/tier-e-user-notif-latency-20260917.md` found that the earlier 21 ms
per-operation result came from delayed admission of completed off-reactor preparation, not JVM
stack retrieval. A temporary 1 ms poll bound reduced the observed median from 21.51 ms to
3.56 ms in the matched no-stack diagnostic. The stack-enabled counterpart was 4.07 ms and
measured 40.5 microseconds in listener-side stack capture.

The implemented reactor contract now uses one session-owned nonblocking `eventfd` as a third poll
descriptor. A preparation future signals it after completing; the reactor drains the counter and
alone advances the notification to its single reply lease. Completing preparation also immediately
drives the newly armed control exchange through its first nonblocking send before waiting for the
controller acknowledgement; otherwise the consumed wakeup would leave that send dormant until the
deadline. Pending work therefore waits for an actual descriptor readiness event or its deadline,
never a fixed completion-poll interval. Worker threads cannot send kernel replies. The rootful
five-fork measurement retained in
`docs/internals/evidence/tier-e-eventfd-full-matrix-20260917.md` validates the corrected path:
every Tier E variant had a complete, oracle-matched run; USER_NOTIF matched the same controlled
operations but retained bounded-observation loss as incomplete whole-session evidence. Its measured
cost is dominated by profiling lifecycle and broad notification work, not the narrowly measured
stack-capture phase. The earlier one-fork figures remain historical diagnosis only.

Capture-domain limitations are recorded separately from observed events. A denied or otherwise
out-of-domain syscall attempt increments `outOfDomainAttempts` and makes the session incomplete;
it is never converted into a fabricated exact `sys_enter` observation.
The machine-readable classifications are `observed_sys_enter` and `attempt_missed`. Final evidence
exposes separate verdict dimensions for capture-domain validity, transport completeness, attribution
coverage, dictionary integrity, and lifecycle validity.

### 2.2 Capture-domain and attribution state machine

Tier E is a **capture-domain contract**, not an all-syscall attempt oracle.

- Capture input: records that reach the selected kernel path `raw_tp/sys_enter` while the session is
  RUNNING and TGID-aliased to the target process.
- Explicit blind spots: any syscall-attempt that never reaches this path (including blocked seccomp
  attempts in `RAW_ADVISING`/seccomp-denied windows) is not recorded as an exact attributed event.
  These attempts must emit boundary-limitation metadata (`attempt_missed`) rather than pretend coverage.
- Session boundary states are explicit and terminally safe:

```text
RUNNING_SESSION
  ├─ marker_enter (supported path)            ──► EXACT_ACTIVE
  ├─ unsupported wrapper→java callback start     ──► INACTIVE_FOR_CALLBACK
  ├─ callback→java→supported re-entry validation  ──► EXACT_REENTRY
  ├─ marker_exit / detach / callback end          ──► RUNNING_SESSION
  ├─ supported capture failure                    ──► INACTIVE_FOR_CALLBACK
  ├─ detach while callback active                  ──► INACTIVE_FOR_CALLBACK (clear state)
  └─ session TERMINATED                            ──► DEAD
```

`INACTIVE_FOR_CALLBACK` suppresses exact attribution and marks evidence as `UNKNOWN`
(`causal-uncertain` when classification is inherited from in-flight unsupported transition).
`INACTIVE_FOR_CALLBACK` is entered before any callback-driven JVM work and must not restore a prior exact
invocation until a validated re-entry boundary is observed.

### 2.2.1 Terminal producer-quiescence barrier

> **Status: Implemented contract.**

An empty ring-buffer drain is not a producer barrier: a `sys_enter` program that observed the old
marker attachment can be preempted before reserving or submitting its record. Terminal shutdown
therefore performs the following ordered transition:

```text
detach marker admission
  -> wait for target sys_enter in-flight counter to reach zero
  -> drain committed ring records
  -> read loss and diagnostic counters
  -> close capture and finalize retained evidence
```

The BPF program increments a per-CPU in-flight counter after target-TGID admission but before it
reads `marker_attached`. Every path after that increment, including detached-marker, missing task
storage, inactive invocation, reservation failure, and successful submission, reaches one shared
decrement epilogue. This ordering closes the detach/preemption race: a handler that saw an old
attachment cannot begin producing after userspace has accepted quiescence.

The wait is bounded. It proves drain safety only: timeout, interruption, unavailable counter state,
or any other missing proof leaves lifecycle validity incomplete and invalidates attribution. Even a
successful zero count never upgrades an empty drain into complete terminal evidence, because the
native producer can still create later definitions after marker admission is detached. An externally
observed target-process exit is the independent producer-closure proof required for complete
lifecycle evidence.

## 2.7 Retained implementation evidence

> **Status: Historical evidence.**

The current hardening evidence is indexed by
[`tier-e-architecture-hardening-20260913.json`](../../evidence/tier-e-architecture-hardening-20260913.json).
The final local privileged run is retained in
[`tier-e-rootful-final-gate-20260913.json`](../../evidence/tier-e-rootful-final-gate-20260913.json)
and records commit `50e148591179f94e58012c8a714e05057342068f`, the supported kernel and
container image, both native-backed integration reports, benchmark gating, and all six
verdict dimensions. The lifecycle stress fixture and transport fault-injection details are
retained in [`tier-e-lifecycle-identity-stress-20260913.json`](../../evidence/tier-e-lifecycle-identity-stress-20260913.json)
and [`tier-e-transport-fault-injection-20260913.json`](../../evidence/tier-e-transport-fault-injection-20260913.json).
Rootless Podman remains explicitly `INCOMPLETE` and is not used to support a privileged claim.
The calibrated workload contract, fifteen-fork readiness rejection, three workload capture-phase
studies, raw JSONL, manifests, runner events, logs, hashes, and verdict dimensions are retained in
[`tier-e-calibrated-readiness-and-capture-20260919.json`](../../evidence/tier-e-calibrated-readiness-and-capture-20260919.json).

## 3. Invariants (non-negotiable, enforced by review and where possible by types)

> **Status: Implemented contract.**

1. **Profiling/enrichment/detection hints only.** Never an enforcement input.
   Enforcement remains seccomp/Landlock + `USER_NOTIF`/`ADDFD`.
2. **Stack metadata is tracee-controlled and therefore forgeable.** Invocation and dictionary
   records are `UNTRUSTED ATTRIBUTION METADATA` and are never policy inputs.
3. **Fail UNKNOWN, never guess.** Missing registration, storage-create failure, ring-buffer
   drop, pre-attach window, or detach/invalid-context transition — every uncertain case
   yields `UNKNOWN`, never "nearest context" or timestamp inference.
4. **Virtual-thread ownership is explicit.** A resolved Tier E event carries an opaque logical
   execution identity separate from its carrier task. A mismatch fails unknown; no seccomp filter
   is installed on a carrier.
5. **One BPF map set per session epoch.** Maps are never recycled across sessions. Task
   local storage is scoped per-map instance, so a fresh session observes no stale values.
6. **No bpffs pinning in v1.** The daemon owns all map/link FDs. Daemon death detaches
   everything.
7. **Session death is terminal.** `RUNNING → DEAD` only; no reconnect-and-splice. A new
   connection is a new epoch with a fresh map set.
8. **No policy generation from Tier E.** `toPolicy()` must not exist. Ring-buffer drops make
   the stream incomplete by construction; BoB compilation remains USER_NOTIF-oracle-only.
   The existing `ProfileCollector` KDoc ("Implementations must not compile policies
   themselves") already encodes this.
9. **Ring-buffer loss marks observations incomplete.** A per-syscall drop counter is
   mandatory; any drop ⇒ `drainComplete = false` in the collector drain.
10. **Capture-domain separation.** Syscall-attempt coverage is explicit to the `sys_enter` observed
    path; denied attempts can only be surfaced as boundary limitation metadata, not exact events.
11. **Attribution lifecycle safety.** Once boundary state leaves exact attribution (`INACTIVE_FOR_CALLBACK`
    or `DEAD`), exact attribution must not resume via cache reuse, stale context memory, or process-identity
    overlap.

## 4. Historical architecture (superseded)

> **Status: Implemented contract.**

> The ContextId/USDT material below records earlier design iterations. For the implemented stack
> backend, substitute `InvocationId` for `ContextId`, `mazewall_stack_marker` for the context probe,
> and the native JVMTI dictionary described in §1.1. The current implementation resolves a validated
> x86_64 USDT note for `AUTO` attachment and retains the plain symbol uprobe as an explicit and
> compatibility fallback.

### 4.1 The handoff primitive

> **Status: Implemented contract.**

The context transition itself is made observable to eBPF via a synchronous native call:

```text
libmazewall_context.so
    void mazewall_context_marker(uint64_t invocation_id) { /* intentionally empty */ }
```

Native raw-stack cache identity includes a monotonic symbolization epoch advanced by JVMTI class
load/retransform/redefinition notifications. Weak class guards remove entries after unload, and the
epoch is included in both canonical lookup and logical-stack interning. This prevents a redefined
method from collapsing into an older stack while keeping the v2 definition record unchanged; all
symbol names and frames are copied into immutable dictionary records before the weak guard can expire.

* Java calls it through an FFM downcall from inside `MazewallContext.withContext { }`
  (enter) and its `finally` block (restore).
* An eBPF uprobe attached at the exported symbol's file offset fires **synchronously on the
  calling Linux task** before the call returns (breakpoint trap runs the BPF program first).
* The BPF program writes the value into `BPF_MAP_TYPE_TASK_STORAGE` keyed on
  `bpf_get_current_task_btf()`.
* At `sys_enter`, a second program reads the same task's storage and emits an attributed
  ring-buffer record.

Because both programs run **on the same task**, and a task executes on exactly one CPU at
any instant, the write and all subsequent reads are serialized by construction. There is no
userspace/kernel memory-ordering proof to make — this is the property that eliminated the
previous mmap-slot design (§6).

### 4.1.1 Marker ABI: validated Mazewall USDT with plain-uprobe compatibility

> **Status: Implemented contract.** On x86_64, `AUTO` prefers a validated versioned Mazewall USDT
> note. Explicit `UPROBE` remains available, explicit `USDT` remains fail-closed, and invalid or
> unavailable note metadata makes `AUTO` record a plain-uprobe compatibility fallback.

> **Current contract (2026-09-18):** USDT changes only the marker probe site. Stack capture, BPF
> task storage, selected `raw_tp/sys_enter`, ring draining, dictionary transport, collector joining,
> acknowledgement, and terminal integrity are unchanged. Both marker transports execute
> `mazewall_stack_marker(uint64_t invocation_id, uint32_t flags)`. The enabled x86_64 native
> artifact emits exactly one `mazewall:stack_marker_v1` `NT_STAPSDT` note with arguments
> `8@%rdi 4@%esi` and semaphore `0`; `%esi` is required because `flags` is a 32-bit ABI argument.
> The daemon reads one bounded ELF descriptor, discovers `NT_STAPSDT` entries from both `PT_NOTE`
> segments and `SHT_NOTE` sections (GNU-linked `.note.stapsdt` is commonly section-table-only),
> deduplicates shared ranges, requires exactly one matching ELF64 little-endian note, maps its
> virtual address through `PT_LOAD`, and attaches at that validated probe instruction; it does not
> compare it with the plain exported function entry, because an SDT probe may follow its prologue.
> Missing, malformed, duplicate, unsupported, or
> mismatched metadata is terminal attach failure with no plain-uprobe fallback. `sys/sdt.h` is
> build-only under opt-in `MAZEWALL_ENABLE_TIER_E_USDT`; no runtime libbpf dependency is used.
> Other architectures are unsupported until their emitted note ABI and BPF argument contract are
> proven. Historical `1,324 ns` plain and `596 ns` USDT figures are not a current performance
> claim and cannot authorize a default switch.

> **Rootful decision evidence (2026-09-18):** a CPU-pinned, rotated 15-fork `syscall_dense`
> comparison completed all dictionary/inline and full-stream/unique-edge pairs on the current
> lifecycle implementation. The 60 paired uprobe/USDT observations had identical workload verdicts,
> complete normal-session evidence, and zero selected loss or wrong attribution. Median matched
> workload savings for USDT were `100,816 ns` (dictionary/full), `101,247 ns`
> (dictionary/unique), `97,432 ns` (inline/full), and `98,334 ns` (inline/unique); median marker
> set-plus-clear savings were `403` to `409 ns` per transition. Separate rootful callback and
> active-terminal matrices prove the same lifecycle contract: callback re-entry is exact only after
> a nested validated boundary, while active terminal shutdown remains explicitly incomplete.
> This authorizes the x86_64 `AUTO` preference. Non-x86_64 ABI validation remains required.

> **Production-selection proof (2026-09-18):** the dedicated five-fork dictionary/full-stream
> matrix records both the requested and selected marker backend. `AUTO` selected validated USDT in
> every fork; AUTO, explicit USDT, and explicit Uprobe each completed the same 1,300 exact workload
> operations per fork with zero missing, wrong, or lost observations. The paired AUTO-minus-USDT
> workload effect was `-65,297 ns` per 1,000 operations with a bootstrap 95% interval of
> `[-684,957, 549,101] ns`, which includes zero as expected for the same selected backend. The
> five-pair Uprobe-minus-USDT interval also includes zero and is therefore not used as a speed
> claim. The 15-fork transport matrix remains the marker-speed evidence. See
> [`tier-e-production-marker-selection-20260918.json`](../../evidence/tier-e-production-marker-selection-20260918.json).

> **Decision (2026-09-18):** Tier E uses a Mazewall **USDT probe** as the preferred validated
> x86_64 `AUTO` marker backend, with the underlying attribution mechanism remaining uprobe → BPF
> task storage. The plain symbol uprobe is retained for explicit selection and recorded AUTO fallback.

Historical, superseded one-argument prototype interface:

```text
Provider: mazewall          Probe: context_switch(uint64_t invocation_id)

void mazewall_context_marker(uint64_t invocation_id) {
    DTRACE_PROBE1(mazewall, context_switch, invocation_id);   /* sys/sdt.h */
}
```

The remaining prototype rationale below is historical evidence only; it must not override the
current two-argument contract above.

Rationale (full review in Appendix A):

* **The marker becomes an ABI described by the binary itself.** Probe address, provider,
  name, and argument locations live in `.note.stapsdt`; the daemon verifies
  `mazewall:context_switch` exists *in the exact library mapped by the target* before
  declaring a session RUNNING. Missing probe ⇒ loud `ATTACH_FAILED`, never silently
  everything-UNKNOWN (sharpens §11 risk 4).
* **Argument portability:** `bpf_usdt_readarg()` resolves argument location per arch/ABI,
  eliminating hand-written register access (§11 risk 7) in the USDT variant.
* **Single-probe semantics:** one `context_switch` probe carries full state
  (`task_storage[current] = invocation_id`). Java nesting logic already knows restore values;
  BPF needs no stack. Enter/exit probe pairs are explicitly rejected.
* **Extension vocabulary:** later probes (`async_submit(operationId, contextId, …)`) give
  the future async/io_uring extension a request-keyed storage shape without inventing a new
  bridge (Appendix A.3).
* **Not adopted for v1:** USDT semaphores ("is-enabled"). Our v1 arguments cost nothing to
  prepare. Revisit when probes carry expensive-to-build metadata.
* **FFM downcall is still required** — USDT does not remove the Java→native hop; G1
  benchmarking applies identically to both variants.

Build-order contract (WP-03): **G0a** proves the plain exported-symbol uprobe end-to-end;
**G0b** swaps attachment to `usdt/<path>:mazewall:context_switch` (libbpf ≥ 0.8) and must
reproduce G0a byte-for-byte; **G1** benchmarks both variants.

> **Sign-off (2026-08-25, operator):** the Kotlin control plane ships **uprobe-first**
> under this clause's escape hatch — G0a/G0b parity is already recorded in Appendix B —
> with the `.note.stapsdt` parser as a focused follow-up before USDT becomes the default
> attach mode there. Dependency impact
(ask-first rule): `systemtap-sdt-devel` (`sys/sdt.h`) enters the *prototype build toolchain*
only; libbpf remains prototype-only. WP-14 must either parse `.note.stapsdt` itself or
justify a plain-uprobe fallback with recorded parity evidence before shipping without libbpf.

### 4.2 Data model

> **Status: Implemented contract.**

A context is a positive 64-bit session-local identity (`io.mazewall.profiler.attribution.InvocationId`):

```text
0x00000000        UNKNOWN (fail-unknown sentinel)
0x00000001..      operator-assigned semantic scopes
```

Attribution provenance is recorded separately as `AttributionKind`:
`NONE | EXPLICIT_CONTEXT | AGENT_CONTEXT | USER_NOTIF_ORACLE`.

Wire form everywhere (BTF struct fields, ring buffer records, future control protocol):
encoded as 8-byte little-endian values, plus explicit zero handling for inactive invocation state,
no varint, no nullable representation.

### 4.3 Kernel-side sketch

> **Status: Implemented contract.**

```c
struct context_event {
    __u64 ktime_ns;
    __u32 tgid;
    __u32 tid;
    __s32 syscall_nr;
    __u64 invocation_id;      /* InvocationId wire form */
};

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
__type(value, __u64);
} context_storage SEC(".maps");

SEC("uprobe")                     /* attach: marker symbol offset */
int BPF_UPROBE(on_marker, __u64 invocation_id)
{
    __u64 v = invocation_id;
    bpf_task_storage_get(&context_storage,
                         (struct task_struct *)bpf_get_current_task_btf(),
                         &v, BPF_LOCAL_STORAGE_GET_F_CREATE);
    return 0;
}

SEC("raw_tp/sys_enter")
int BPF_PROG(on_sys_enter, struct pt_regs *regs, long id)
{
    /* TGID/cgroup filter first; then: */
    __u64 *ctx = bpf_task_storage_get(&context_storage,
                             (struct task_struct *)bpf_get_current_task_btf(),
                             NULL, 0);
    if (!ctx || *ctx == 0) { unknown_counter(id); return 0; }   /* invariant 3 */
    reserve ringbuf … commit;
}
```

Notes verified against kernel sources/docs (see §7): `sys_enter`'s second raw argument **is**
the syscall number, so no CO-RE dereference of `pt_regs->orig_ax` is required for v1;
arch-specific register access (`di` on x86_64, `x0` on arm64) is needed only inside the
uprobe program to read the marker argument when using classic (non-BTF) uprobe context —
compile-time per-arch selection.

### 4.4 Component layout

> **Status: Implemented contract.**

```text
ebpf-prototype/                 unwired until Gate G2 passes
├── bpf/mazewall_context.bpf.c  uprobe + sys_enter programs, maps, ringbuf
├── daemon/                     privileged C sidecar: load, attach, session control
└── client/                     throwaway test client (pre-FFM)

:platform                       io.mazewall.profiler.attribution.InvocationId, AttributionKind
                                ffi additions (later PRs): marker downcall bind,
                                ringbuf mmap reader, bpf()/perf_event_open downcalls

:profiler                       LiveEbpfCollector : ProfileCollector (post-G2)
                                ProfileObservation gains optional context fields
```

### 4.5 Attach mechanics (FFM-feasible path, used by the PR-15 migration)

> **Status: Implemented contract.**

Uprobes are a dynamic PMU since Linux 4.17. Without libbpf:

1. Read PMU type from `/sys/bus/event_source/devices/uprobe/type`.
2. `perf_event_open(attr)` with `attr.config1 = uprobe_path`, `attr.config2 =
   probe_offset`, pid filter scoped to the target JVM.
3. `bpf(BPF_LINK_CREATE, …)` with `link_type = BPF_PERF_EVENT_LINK_TYPE`,
   `target_fd = perf_fd`.

`probe_offset` is resolved from the ELF symbol table of the exact file mapped by the JVM,
verified via `/proc/<pid>/maps` inode match plus `NT_GNU_BUILD_ID` comparison. A mismatch
is a loud attach failure (benign direction: without attachment every event is UNKNOWN).

## 5. Trust Model

> **Status: Implemented contract.**

> **Tier E context metadata is supplied by the observed JVM and is not trustworthy after
> compromise of that JVM.**

* Any ACE inside the target can call the marker with an arbitrary id and forge its own
  labels. This is acceptable because Tier E feeds detection/observability only (invariant 1).
* **Self-labeling only:** a uprobe fires on the process that executed the marker; task
  storage updates *that task*. No mechanism exists by which process A labels process B's
  syscalls. Unlike the rejected shared-array design, there is no writable cross-process
  surface at all.
* **Control socket** (`/run/mazewall/context.sock`, WP-04) is metadata-plane only:
  filesystem ownership + restrictive perms, `SO_PEERCRED` validation at accept time,
  duplicate-session rejection. It can never alter another process's attribution.
* **Daemon death:** links and maps die with the daemon's FDs (no pins). Breakpoints are
  restored; markers become inert plain calls. Storage entries persist until task exit but
  belong to a dead map object and are unreachable. Post-death events do not exist; the
  consumer sees session DEAD (invariant 7).
* **Detach while live:** callback-induced detach clears attribution state immediately; the collector
  emits `UNKNOWN` until a validated re-entry boundary occurs, preventing stale resume within the
  same callback window.

## 6. Rejected Alternative: mmap'd Context Slots ("Tier E Fast")

> **Status: Historical evidence.**

The original design wrote `(generation << 32) | contextId` into a `BPF_F_MMAPABLE` array
slot from userspace, keyed by host TID resolved across PID namespaces. It was rejected for
the correctness path because:

1. **Cross-model memory ordering.** The JMM gives no guarantees to an eBPF reader; LKMM and
   hardware semantics govern the actual race. A release fence is not a proof; the kernel
   documentation itself warns that direct pointers into array-map values require explicit
   synchronization under concurrent access. On ARM64 a late-visible store could attribute a
   syscall to the *previous* scope — a confident lie, violating invariant 3's spirit.
2. **Identity joining machinery.** Container↔host TID translation (NSpid scans), slot
   allocation/exhaustion, generation counters, SCM_RIGHTS map-FD export, thread-exit cleanup
   — all existed solely to compensate for the indirect keying.
3. **Forgeability surface.** The whole array FD lived in the client; a malicious client
   could scribble other clients' slots.

It is recorded as **Tier E Fast — deferred optimization, not an implementation target**.
Reviving it requires: a formally reviewed cross-userspace/kernel release/acquire protocol,
mandatory ARM64 CI, and a written proof that wrong attribution cannot occur under
concurrent userspace/kernel access.

## 7. Verified Kernel Facts (floor: Linux 5.15 LTS)

> **Status: Historical evidence.**

| Fact | Since | Source |
|---|---|---|
| `bpf_task_storage_get/delete` helpers | 5.11 (LSM-only), tracing/kprobe/perf-event/raw_tp/tracepoint/tracing progs ~5.12 | Song Liu series, netdev 2021-02; eBPF docs helper page lists `BPF_PROG_TYPE_KPROBE` |
| Task storage auto-freed at task destruction | 5.11+ (`bpf_task_storage_free` in `__put_task_struct`) | same series |
| Uprobe dynamic PMU via `perf_event_open` (`config1`=path, `config2`=offset, pid filter meaningful) | 4.17 | `perf_event_open(2)`; LWN 740832 |
| Raw tracepoint `sys_enter` args: `(pt_regs*, long nr)` — nr directly available | 4.16 | kernel `bpf_trace.c`; tracepoint format |
| `bpf_get_current_task_btf()` trusted current pointer | 5.11 | kernel sources |
| Storage allocation refused for dying tasks (`usage == 0`) → treat as UNKNOWN | 5.12+ | same series (refcount guard) |
| BPF ring buffer (used for event delivery) | 5.8 | kernel docs |
| `BPF_F_MMAPABLE` (deferred Tier E Fast only) | 5.5 | kernel docs |
| Recursive task-storage deadlock guard (helper fails over instead of hanging) | 5.12 | same series |

CI/test environments must run rootful containers (Podman/Docker with `--privileged` or
equivalent caps) — identical ceiling to Tier P, documented in profiler-design.md §Tier P.

## 8. Gates

> **Status: Implemented contract.**

| Gate | Definition | Blocking |
|---|---|---|
| **G0** | Deterministic pairing: **G0a** single platform thread, no agent/containers/concurrency — `marker(42)`→`context==42`, `marker(7)`→`context==7` via plain uprobe; **G0b** identical results with USDT attach. 100% repeatable. | PR-03 |
| **G1** | Marker latency measured at realistic transition rates for **both** variants (µs-class uprobe cost quantified; skip-if-unchanged optimization evaluated). Numbers recorded as design doc addendum. | PR-03 |
| **G2** | Zero wrong pairings under stress: thread churn (≥100k create/destroy), nesting, executor reuse, deliberate pre-attach/post-detach windows. UNKNOWN and dropped reported separately; incorrect == 0. | PR-05 |
| **G3** | Oracle parity matrix (WP-10): Tier E vs `USER_NOTIF` oracle across 7 workload classes; incorrect attribution == 0. | PR-10 |

## 9. Work Packages

> **Status: Required hardening.**

See backlog registry: `docs/internals/backlog/implementation/issue-20260825-*-tier-e-wp-*.md`.

| WP | Roadmap step | Issue |
|---|---|---|
| — | Master tracker | issue-…-tier-e-initiative.md |
| WP-01 | In-memory `MazewallContext` API + guards | issue-…-wp-01-mazewall-context-api.md |
| WP-02 | Standalone C eBPF syscall collector | issue-…-wp-02-collector-prototype.md |
| WP-03 | Marker `.so` + uprobe + task-storage PoC (G0/G1) | issue-…-wp-03-marker-uprobe-poc.md |
| WP-04 | Session lifecycle & trust protocol | issue-…-wp-04-lifecycle-trust.md |
| WP-05 | Concurrency stress suite (G2) | issue-…-wp-05-concurrency-stress.md |
| WP-06 | Noise budget & UNKNOWN counters | issue-…-wp-06-noise-budget.md |
| WP-07 | Container metadata association | issue-…-wp-07-container-metadata.md |
| WP-08 | FFM bridge client | issue-…-wp-08-ffm-bridge-client.md |
| WP-09 | `LiveEbpfCollector` integration | issue-…-wp-09-live-collector.md |
| WP-10 | Oracle comparison suite (G3) | issue-…-wp-10-oracle-comparison.md |
| WP-11 | Limited Java agent | issue-…-wp-11-java-agent.md |
| WP-12 | Performance harness | issue-…-wp-12-perf-harness.md |
| WP-13 | Sampling enrichment | issue-…-wp-13-sampling-enrichment.md |
| WP-14 | FFM loader/control-plane migration | issue-…-wp-14-ffm-migration.md |
| WP-15 | Kubescape integration PoC | issue-…-wp-15-kubescape-poc.md |

Dependency chain: WP-01 → WP-02 → WP-03 → WP-04 → WP-05 → {WP-06, WP-07} → WP-08 → WP-09 →
WP-10 → {WP-11 → WP-12}, WP-13; WP-14 after WP-10; WP-15 last. WP-02..05 live in
`ebpf-prototype/` and must not touch Gradle wiring.

## 10. Reuse Map (existing components, do not re-implement)

> **Status: Implemented contract.**

| Need | Existing component |
|---|---|
| Strategy-neutral collection + drop accounting | `ProfileCollector`, `CollectorDrain`, `ObservationMerger` (`:profiler .../collector/`) |
| Reserved integration seam | `EbpfCollector` stub ("live attach not implemented; would need a privileged sidecar") — Tier E *is* that sidecar |
| Privilege ceiling probe | `EbpfCapability.probe()` (`:profiler EbpfLoad.kt`) |
| SCM_RIGHTS over AF_UNIX (both directions) | `SupervisorSocketUtils`, `SocketManager.receiveDescriptor`, `FileDescriptor.adopt` (`:platform`) |
| Raw syscalls incl. `gettid`, `mmap`, socket set, `pidfd_*` | `SyscallInvoker` (`:platform ffi/internal`) |
| Daemon reactor state-machine pattern | `UnixListenDaemonMachine`, `SeccompDaemonEngine/Machine/Handler` (`:platform platform/daemon`) |
| Event identity model | `ProfileObservation.correlation(tgid, tid, ktimeNs)` |
| FFM memory discipline | `ManagedSegment`, `NativeArena`, `SegmentPool`, `LayoutValidator` (`:platform ffi/memory`) |

Non-refactor rule: leave the `TraceEvent` / `SyscallEvent` / `ProfileObservation` trio as-is
(wire shape vs neutral model separation is intentional).

## 11. Risks & Honest Limitations

> **Status: Implemented contract.**

| # | Risk | Direction | Mitigation |
|---|---|---|---|
| 1 | Marker latency: classic x86 uprobe ≈ trap + out-of-line step (µs-class), fires once per transition | measurable | G1 microbenchmark; optional skip-if-unchanged guard (ThreadLocal compare before downcall — semantics-preserving). If unacceptable ⇒ evidence for Tier E Fast, not for keeping two backends alive |
| 2 | Pre-attach window: scopes entered before attach emit UNKNOWN | fail-unknown | documented accepted behavior |
| 3 | Mid-scope detach can leave stale invocation state (see §5) | bounded/invalid-state control | session-epoch boundary transitions clear attribution state on callback path |
| 4 | Wrong-binary misfire (probing stale `.so` copy) | benign (silent UNKNOWN) but confusing | `/proc/<pid>/maps` inode + build-id verification, loud failure |
| 5 | Virtual threads: carrier-local nesting is observed with a different logical execution | unacceptable | clear the marker and registry; count a scope failure; never restore the prior invocation |
| 6 | Task-storage creation failure under pressure | fail-unknown | count and emit nothing |
| 7 | Arch-specific argument registers (x86_64 `di` / arm64 `x0`) | minor | eliminated in the USDT variant (`bpf_usdt_readarg`); compile-time per-arch BPF source remains the plain-uprobe bring-up fallback |
| 8 | Ring-buffer drops | data loss, never corruption | drop counter per nr; `drainComplete=false`; never compile BoB |

## 12. Open Questions

> **Status: Required hardening.**

1. **Public surface placement for `MazewallContext`** (WP-01): new tiny published module vs
   public API nested in an existing artifact. Decide during WP-01 review; default is no new
   module.
2. **Kubescape node-agent kernel baseline** (WP-15): confirm 5.15 floor matches the
   supported matrix of the deployment target before promising compatibility.
3. **UNKNOWN sampling policy** (WP-13): whether sampled UNKNOWN events (1-in-N) justify
   their ring-buffer cost; decide with WP-06 numbers in hand.

---

## Appendix A. External Reference Review: Oracle, *"From kernel to user-space tracing"* (A. Maguire, 2022-11-15)

> **Status: Historical evidence.**

Reviewed 2026-08-25. Source: blogs.oracle.com/linux/from-kernel-to-user-space-tracing;
sample code: github.com/oracle-samples/linux-blog-sample-code (branch
`kernel-to-userspace-tracing`). License of any borrowed snippet must be verified before use
(reference-only by default).

### A.1 What it confirms about our design

> **Status: Historical evidence.**

* Uprobe mechanics: registration records the instruction at the target offset and plants a
  breakpoint (x86_64 INT3) into **every VMA mapped from that inode**; the handler runs
  synchronously on the faulting task before the instruction executes (trap → handler →
  single-step/XOL). Independent confirmation of our §4.1 synchronous-ordering claim.
* Attach ergonomics: libbpf ≥ 0.8 supports attach-by-function-name and binary-name lookup
  (no hand-computed offsets) — matches our prototype-phase plan (WP-03).
* uretprobes patch return addresses (dispatcher trampoline). We deliberately avoid them:
  our exit path re-fires the same state-carrying probe instead. Their added fragility buys
  us nothing.

### A.2 USDT adoption decision

> **Status: Historical evidence.**

See §4.1.1. The current experiment uses the existing dependency-free dynamic-uprobe engine, a
bounded `.note.stapsdt` parser, and no fallback from requested USDT to plain uprobe. It is not
the production marker ABI. Earlier references to libbpf `attach_usdt`, `context_switch`, or a
one-argument marker are historical only. Semaphores remain rejected because the marker arguments
already exist at the native boundary.

### A.3 Future async extension vocabulary (not v1 scope)

> **Status: Historical evidence.**

The synchronous tier keys context by task; asynchronous work (io_uring et al.) must key by
request identity. USDT gives us the emission side without new machinery:

```text
mazewall:async_submit(u64 operation_id, u64 invocation_id)
    → BPF: async_context[operation_id] = context_id
io_uring submit/complete tracepoints
    → recover request → context mapping at completion time
```

This preserves the invariant split: *synchronous execution → task storage; asynchronous
execution → request-keyed map*. Any such probe set is a separate future initiative gated on
the same fail-unknown rules; nothing in this document commits Tier E v1 to it.

## Appendix B. Gate Results (kernel 7.1.4-xanmod1 x86_64, rootful container, 2026-08-25)

> **Status: Historical evidence.**

| Gate | Result | Evidence |
|---|---|---|
| G0a | PASSED (3 runs) | Deterministic pairing via plain symbol uprobe: phases 42×5 → 7×3, silence after reset |
| G0b | PASSED | Identical event patterns through `usdt/…:mazewall:context_switch`; wrong-binary guard demonstrated (`stapsdt` notes present only in USDT artifact) |
| G1 | RECORDED | 10 M transitions per configuration, single-line results |

### B.1 G1 latency numbers

> **Status: Historical evidence.**

| Configuration | ns / transition |
|---|---|
| Plain uprobe, detached | 3.0 |
| Plain uprobe, attached | **1 324** |
| USDT, detached | 3.3 |
| USDT, attached | **596** |

* Attached USDT is ≈2.2× cheaper than attached plain uprobe on this kernel — empirical
  support for the §4.1.1 decision to make USDT the production ABI.
* Both variants confirm the µs-class prediction (§11 risk 1). Enter+exit costs
  ≈1.2–2.6 µs per scope: negligible for request-scale code with tens of scopes; material
  for tight inner loops ⇒ the skip-if-unchanged guard (WP-08) and "scope at boundaries,
  not inside loops" guidance are mandatory, not optional polish.
* Ring-buffer saturation under benchmark load was not exercised (the timed loop performs
  no syscalls; only 3 gate-wait events were observed, `dropped=0`). Drop-rate behavior
  under concurrent syscall pressure is measured separately in WP-06.
* Environment caveat: numbers are from one host/kernel; CI reruns on target kernels before
  any external claim (no public commitments per WP-12 policy).

### B.2 Harness notes

> **Status: Historical evidence.**

* Bench process holds on a gate file after dlopen+warmup so attachment precedes timing;
  first-run defect (attached rounds measuring detached cost due to loader flag rejection)
  was caught by the sanity expectation "attached ≫ detached" and fixed.
* The G0b silent-park failure (attach succeeding against a library the target had never
  mapped) motivated the harness rule: hard-fail unless `/proc/<pid>/maps` shows the marker
  library before attaching.

Reviewed 2026-08-25. Source: blogs.oracle.com/linux/from-kernel-to-user-space-tracing;
sample code: github.com/oracle-samples/linux-blog-sample-code (branch
`kernel-to-userspace-tracing`). License of any borrowed snippet must be verified before use
(reference-only by default).

---

## Appendix C. JVMTI native-method event backend (investigated, not enabled)

> **Status: Historical evidence.**

JVM TI `MethodEntry` and `MethodExit` are generated for Java methods **including native
methods**. This makes a generic native-boundary backend technically possible without an
OpenJDK-specific `NativeMethodBind` proxy manifest:

```text
MethodEntry(native Java method)
  → synchronously GetStackTrace + intern InvocationId + marker(id)
native code runs; sys_enter records id
MethodExit(native Java method)
  → marker(parent-or-zero)
```

This is exact at the same Java-to-native boundary as the binding-proxy backend. In particular,
the captured stack is a JVM logical stack, so inlined Java frames are represented by JVM TI
rather than guessed from a native PC. Native method exits are delivered on both normal and
exceptional returns, allowing the scope to be cleared without timestamp correlation.

It is intentionally not a supported Tier E backend today. JVM TI only exposes the event switch
globally: the callback must receive every Java method entry/exit before it can reject
non-native methods. The JVM TI specification explicitly warns that enabling these events can
significantly degrade performance and recommends bytecode instrumentation for performance
critical use ([JVM TI 25 — Method Entry and Method Exit](https://docs.oracle.com/en/java/javase/25/docs/specs/jvmti.html)).

The local controlled workload measured that cost directly. For ten file write/read iterations,
the generic event implementation captured 20,287 native entries and produced 180 resolved
syscalls with zero wrong attribution and zero kernel loss, but took **742,987,879 ns**. The
equivalent USER_NOTIF oracle took **264,645,705 ns**. It is therefore about 2.8× slower than
the oracle here, while the native-binding proxy remains faster than the oracle. These are
environment-specific measurements, but enough to reject MethodEntry/MethodExit as the default.

This remains useful future work in three situations:

1. a diagnostic-only, explicitly slow fallback where JVM-neutral native-boundary coverage is
   more valuable than throughput;
2. a correctness oracle for a generated-wrapper backend; and
3. a development aid for discovering missing binding-manifest entries.

The viable generic fast direction is **selective instrumentation of native call boundaries**:
rewrite or generate wrappers only around native invocations, invoke the same marker around the
call in a `try/finally`, and retain the current `InvocationId → dictionary` protocol. Such a
backend must be separately designed and benchmarked; it cannot be substituted by enabling
global MethodEntry/MethodExit events.

### C.1 PID namespace requirement for kernel gates

> **Status: Implemented contract.**

`bpf_get_current_pid_tgid()` uses the kernel's initial PID namespace identity. Consequently the
TGID installed in the BPF target map must be the target's host PID. A collector running in a
separate PID namespace cannot pass its namespace-local `Process.pid()` and expect target
matches. The privileged Docker gate must run with `--pid=host` (or receive the host PID from the
container runtime); otherwise both marker and syscall programs correctly reject the target and
the result is zero observations. This is a fail-unknown condition, never a reason to remove the
TGID guard.

## Appendix D. Updated Tier E hardening contracts

> **Status: Required hardening.**

### D.0 Benchmark correctness vocabulary

> **Status: Implemented contract.**

Benchmark artifacts report `workload_correctness` as `PASS`, `FAILED`, or `UNVERIFIED`.
`PASS` requires a benchmark-only, independent operation oracle that maps every declared
operation to exactly one observed syscall and validates its invocation, execution identity,
and version-qualified logical stack. Aggregate resolved-event counts and matching stack names
are useful diagnostics but are not an operation oracle.

The legacy shared file workload supplies only a batch-scoped expected `unlink` count. Ring
records intentionally retain syscall arguments, not dereferenced pathname bytes, so it cannot
map an `unlink` to a particular declared pathname. Its benchmark results remain `UNVERIFIED`,
never `PASS`; a missing, extra, wrong, duplicate, or unclassified operation is `FAILED`.

The application-shaped `filesystem_metadata`, `buffered_file_io`, and `loopback_socket`
workloads additionally emit a deterministic batch checksum and a terminal workload frame. Tier E
may report `PASS` for that controlled workload only when both are retained; checksum equality is
compared across every matched arm and the terminal frame proves the profiled child completed its
declared batch. This is deliberately narrower than a per-syscall pathname identity oracle.
USER_NOTIF has no equivalent operation-identity mapping for those workloads and remains
`UNVERIFIED`. Whole-session evidence is reported independently and does not become policy input.

The rootful fifteen-fork application matrix retained `PASS` controlled-workload correctness and
complete Tier E terminal evidence for all three application shapes. Its purpose is to retain a
semantic floor and workload-specific operating guidance, not to claim a universal slowdown or pick
a marker transport where the paired interval includes zero. The retained raw summaries and
intervals are in
[tier-e-application-semantic-rootful-smoke-20260919.json](../../evidence/tier-e-application-semantic-rootful-smoke-20260919.json).
The runner also retains `attach_ns`, `workload_ns`, and `terminal_ns` for Tier E, plus
`profile_session_ns` and `profile_overhead_ns` for USER_NOTIF. These are phase measurements,
not a causal explanation; deeper USER_NOTIF readiness/receive/ack instrumentation remains
required before changing its reactor or acknowledgement schedule.

The privileged `write-oracle-workload` is the correctness fixture. It writes to `/dev/null`
through the supported `UnixFileDispatcherImpl.write0` proxy and encodes a run-local operation
identifier in the `write(2)` byte-count argument. The collector matches this value before any
unique-edge retention decision. In full-stream mode it requires one resolved record with the
workload stack, invocation identity, and execution identity for every declared operation. In
unique-edge mode it records the same identity checks for every collector delivery decision and
requires an explicit acknowledged representative or post-acknowledgement suppression for every
declared operation. Nonmatching, unresolved, duplicate, or missing decisions are classified
independently and do not satisfy the fixture denominator.

The current USER_NOTIF filter selects `openat` for this workload but does not select its
subsequent `write`. Its artifact therefore records `operation_oracle_available=false` and
`operation_oracle_reason=write_not_selected_by_user_notif`; it remains a timing and
stack-capture comparison, not a corresponding operation-identity proof. A USER_NOTIF oracle
requires a separately selected syscall with an argument-visible operation identifier.

#### Workload-rate evidence (historical host evidence)

The saved rootful workload-rate matrix runs the same shared `openat` operation manifest through
all seven modes for three deterministic schedules: `syscall_dense`, `mixed_cpu_io`, and
`bursty_io`. Each schedule retains operation identifiers, syscall arguments, phase boundaries,
and checksum semantics; its CPU work occurs after the observed `openat`, so it changes workload
shape without weakening attribution or the oracle denominator. Each profile uses three warm-up
batches, ten measured batches, fifteen rotated JVM forks, two distinct pinned physical CPUs, and
separate build/lifecycle timing from workload timing.

The earlier full-profile component matrix is retained as historical evidence but is invalid for
cost attribution: it read `System.nanoTime()` inside every ring-record scan, slice, decode,
append, and consumer-publication step. Its component totals therefore include measurement
overhead and must not guide optimization. Current phase reporting uses one clock boundary around
the complete drain only; detailed reader subphases are deliberately reported as zero
(`unmeasured`) rather than fabricated. This correction preserves the ownership and exact-oracle
contracts while preventing a future benchmark from silently reintroducing clock reads into the
record loop.

A separate paired direct-versus-legacy ring-decode matrix retained all seven benchmark controls and
rotated the two decoder arms for each Tier E mode. It proved complete exact workload evidence for
`156,000` expected Tier E operations with zero loss, but did not support a direct-decode default:
dictionary/full-stream's legacy-minus-direct interval was `[-233,193, 47,813] ns` per measured
batch and crosses zero. Inline/full-stream did favor direct decode on this host, but inline is not
the default transport. Therefore legacy byte decoding remains the session default; direct decoding
is benchmark-only until default-mode evidence supports it. The retained result is
[tier-e-ring-decode-ab-rejection-20260918.json](../../evidence/tier-e-ring-decode-ab-rejection-20260918.json).

A production-aligned follow-up repeated the decoder decision with the current
`REUSE_CONSECUTIVE` task identity across fifteen rotated rootful forks. All `120` Tier E children
retained complete evidence. Direct decoding saved a paired median `0.86--0.91 MiB` of measured
drain allocation and `22.8--60.9 ms` of local drain time per fork, but all four end-to-end workload
intervals crossed zero and their medians slightly favored legacy decoding. Paired total CPU medians
also favored legacy by `10--60 ms` per fork. The local copy reduction is real, but it does not
justify a production default change; legacy decoding remains the default and direct decoding
remains diagnostic. The focused decoder scope now excludes USER_NOTIF because it does not execute
the ring decoder. See
[tier-e-ring-decode-production-decision-20260919.json](../../evidence/tier-e-ring-decode-production-decision-20260919.json).

The follow-up paired direct-decoder argument-list experiment separately compared the ordinary
immutable-factory construction with the former lambda-plus-defensive-copy construction. Five
rotated rootful forks used `AUTO`, which selected validated USDT for every profiled child, and
retained complete exact workload evidence with zero wrong operations and zero observed ring loss.
Its lambda-copy-minus-immutable-factory interval was `[-203,973, 486,319] ns` per measured batch,
so it crosses zero. The immutable factory is retained for straightforward immutable ownership, but
it is not a claimed throughput optimization. Future decoder work must target a measured dominant
cost, rather than repeating this allocation hypothesis. The retained rejection is
[tier-e-ring-argument-list-ab-rejection-20260918.json](../../evidence/tier-e-ring-argument-list-ab-rejection-20260918.json).

A separate fixed-input decoder diagnostic avoids live-ring timing entirely: it prepares one
88-byte record in a confined arena, times whole decoder loops outside the hot operation, stores
decoded events in a bounded static sink, and rotates three variants across five pinned JVM forks.
All 150 samples retained the same nonzero checksum. The complete direct decoder measured
`23.2 ns/op`, compared with `2.0 ns/op` for scalar reads and `5.6 ns/op` for immutable event
construction. These controls are deliberately non-additive because their JIT and escape shapes
differ, but they establish that pure JVM-side decoding cannot explain the microsecond-scale live
ring-drain phase. Further work must therefore measure mapped-ring polling, callback dispatch, and
collector scheduling as whole operations; it must not claim an argument-list or event-allocation
optimization without new paired live-path evidence. The diagnostic is retained in
[tier-e-ring-decoder-microbenchmark-20260918.json](../../evidence/tier-e-ring-decoder-microbenchmark-20260918.json).

The follow-up mapped-ring drain diagnostic uses the production two-mapping reader contract with
test-owned deterministic mappings. Producer publication occurs before each timed whole-drain call,
so the result includes acquire/release cursor handling, mapped traversal, decode, owned-event
creation, and consumer-position publication, but excludes BPF execution, wakeups, callback
dispatch, and collector scheduling. Across five CPU-pinned forks with three warm-ups and ten
samples per shape, median empty polling was `21.0 ns/drain`, one ready 88-byte record was
`82.9 ns/drain`, and sixteen ready records were `488.6 ns/drain` (`30.5 ns/record`). The latter
two values are not additive with the fixed-input decoder control, but together they rule out
deterministic reader traversal as an explanation for the prior microsecond-scale live
`ring_drain` phase. Any remaining investigation must measure kernel-to-user wakeup, callback
dispatch, and collector scheduling as an integrated boundary; this diagnostic must not be used
as an end-to-end throughput or BPF-performance claim. The raw result checksum and methodology are
retained in [tier-e-ring-mapped-drain-microbenchmark-20260918.json](../../evidence/tier-e-ring-mapped-drain-microbenchmark-20260918.json).

The corrected rootful live measurement retains the gap that the deterministic controls cannot
explain. Five rotated, CPU-pinned explicit-uprobe forks produced complete evidence for all twenty
Tier E children and recorded `3,900` ready records per fork. Whole drain median cost was
`23.4 us/record` for dictionary/full-stream, `27.6 us/record` for dictionary/unique-edge,
`21.5 us/record` for inline/full-stream, and `29.7 us/record` for inline/unique-edge; the
collector join was only `8.0--11.1 us/record`. This is a real live-map boundary cost, but it is
not yet attributable to a specific unavoidable mechanism: the deterministic two-mapping reader
is still tens of nanoseconds per record. No allocation, lock, publication, or transport
optimization is justified from this result. The next diagnostic must compare identical reader
work over real BPF mappings with test-owned mappings, then separately measure native segment
access and kernel-produced cache behavior. The correction and raw-artifact checksum are retained
in [tier-e-whole-drain-measurement-correction-20260918.json](../../evidence/tier-e-whole-drain-measurement-correction-20260918.json).

The corrected five-fork direct-versus-legacy live decoder matrix isolates one avoidable local
cost without supporting a production default change. Direct decoding lowered median whole-drain
time by `14.9 us/record` for dictionary/full-stream, `3.2 us/record` for dictionary/unique-edge,
`10.1 us/record` for inline/full-stream, and `10.9 us/record` for inline/unique-edge. However,
paired whole-workload medians for direct-minus-legacy were respectively `+21.3 ms`, `+13.8 ms`,
`+11.8 ms`, and `+8.7 ms`, and individual fork effects crossed direction. The collector-local
gain therefore does not establish an application-level benefit. `LEGACY_BYTES` remains the
default and `DIRECT` remains a validated diagnostic/control path; no decoded evidence changed in
either arm. The retained evidence is
[tier-e-live-ring-decode-ab-20260918.json](../../evidence/tier-e-live-ring-decode-ab-20260918.json).

A subsequent benchmark-only idle-poll pacing matrix shows that collector spin cadence is also an
avoidable application cost. With a `50 us` or `250 us` post-poll delay, dictionary batches grew
from roughly `2--11` to `244--975` ready records per poll, while all twenty profiled forks
retained zero observed loss and complete evidence. Paired workload medians improved by
approximately `18--20 ms` for dictionary/full-stream and `5--12 ms` for dictionary/unique-edge.
This is not a production-default decision: the matrix does not establish end-to-end observation
latency, sustained long-session behavior, or a safe adaptive policy. The delay remains
benchmark-only until those contracts are measured. The retained artifact is
[tier-e-poll-backoff-20260918.json](../../evidence/tier-e-poll-backoff-20260918.json).

The reusable `TierECollectorLoop` was subsequently measured in the same rootful environment with
five paired forks and a bounded adaptive arm (`1 us` initial, doubled to `50 us`, reset by each
drained record). All forty profiled runs retained `PASS` workload correctness, complete evidence,
zero loss, and zero missing or wrong declared operations. Adaptive pacing reduced median empty
drains from `780` to `15` in dictionary/full-stream and from `779` to `17` in dictionary/unique-edge,
with only `129 us` of cumulative scheduled park time in either mode. It did **not** produce a stable
workload improvement: the paired median relative to continuous polling was `+7.806 ms` for
full-stream and `-4.856 ms` for unique-edge, with mixed per-fork signs. Adaptive pacing therefore
remains opt-in. The result does not measure end-to-end observation latency, sustained overload, or
adaptive long-session behavior and cannot promote a production default. The retained artifact is
[tier-e-adaptive-poll-20260918.json](../../evidence/tier-e-adaptive-poll-20260918.json).

The later sustained collector contract uses a monotonic open-loop producer: it never catches up
in a burst after delay, records requested and achieved rate separately, and classifies an
intentional overload as `INCOMPLETE` and performance-ineligible even when a short run happens to
lose no records. It also rejects retained-result drops and pending-observation budget or queue
drops independently of kernel ring loss; no dropped collector-side evidence may enter a capacity
comparison. Each retained sustained fork records its configured ring capacity and retained-record
limit alongside the requested and achieved rate, preventing comparisons across silently changed
capacity settings. `run_tier_e_sustained_capacity.sh` stops its ordered pilot at the first
ineligible stage and writes the preceding loss-free ceiling into `capacity-manifest.json`; its
five-fork 50/75/90% decision stages are explicit opt-in work, never an implicit extension of a
smoke run. A rootful fifteen-fork, ten-batch near-capacity run at 1,000 boundaries/s retained
complete evidence for both continuous and bounded-adaptive collector policies. It validates the
load generator and terminal accounting; it does not promote either policy because that matrix does
not include the readiness-policy CPU and receipt-latency acceptance dimensions. See
[tier-e-sustained-collector-load-contract-rootful-smoke-20260919.json](../../evidence/tier-e-sustained-collector-load-contract-rootful-smoke-20260919.json).

**Incomplete rootful evidence.** A later fresh 10-second pilot at the same nominal 1,000
operations/s completed full-stream but missed four unique-edge operation-oracle observations despite
zero reported ring and retained-state drops. It is explicitly excluded from capacity and performance
claims; the runner preserves it as incomplete evidence and does not infer a loss-free ceiling. See
[tier-e-sustained-capacity-incomplete-20260920.json](../../evidence/tier-e-sustained-capacity-incomplete-20260920.json).

**Implemented correction, diagnostic evidence.** The incomplete pilot ran in a two-CPU (`0,2`)
container while Tier E had attached its marker and tracepoint programs only to CPU 0. A
counter-only, benchmark-only second `raw_syscalls/sys_enter` program was added to count each
declared shared-`openat` directory descriptor without emitting ring records. It independently
reproduced the same missing contiguous descriptor groups as the primary path, and ruled out
`openat2` as an alternate syscall. The engine now attaches the marker, selected `sys_enter`, exec,
and audit programs on every allowed online CPU. A subsequent source-dirty rootful five-fork,
10-second, 1,000-operations/s confirmation retained all 106,000 declared audit observations and
all 106,000 attributed operations across dictionary/full-stream and dictionary/unique-edge, with
zero audit duplicates and zero `openat2` substitutions. This diagnostic establishes repeatability
and the failure mechanism but is not a capacity decision; clean multi-fork evidence is still
required. See
[tier-e-cpu-local-attachment-diagnostic-20260921.json](../../evidence/tier-e-cpu-local-attachment-diagnostic-20260921.json).

**Historical evidence.** A follow-up rootful fifteen-fork, ten-batch near-capacity matrix enabled
the benchmark-only monotonic receipt clock for the same 1,000-boundaries/s producer. All four
dictionary policy/mode arms retained complete evidence for 15,000 operations each. Adaptive
polling reduced median poll counts from `258,177` to `7,850` in full-stream and from `240,517` to
`7,508` in unique-edge; its bounded receipt p99 was `16.78 ms` and `8.39 ms`, respectively,
versus `33.55 ms` for continuous polling. These power-of-two histogram bounds are scheduling
observations, not application blocking times. The matrix did not retain collector CPU or paired
confidence intervals, and it compares adaptive polling rather than the separately rejected
readiness policy, so continuous polling remains the production default. See
[tier-e-sustained-receipt-rootful-decision-20260920.json](../../evidence/tier-e-sustained-receipt-rootful-decision-20260920.json).

**Historical evidence.** A clean-source rootful fifteen-fork capture-profile decision compared
full capture with the opt-in `jdk25-unix-openat0` domain on the same syscall-dense application
oracle. Both arms matched all 1,300 declared operations per fork, retained complete dictionary and
lifecycle evidence, and produced the same normalized decoded workload-frame digest in all 15
pairs. The digest compares every oracle-selected record's complete workload-owned frame chain,
including class, method, descriptor, kind, quality, multiplicity, and ordering. It deliberately
normalizes stack/invocation/class-loader instance IDs, bytecode locations, and JDK implementation
frames because those values are not reproducible across isolated JVM compilation histories; each
session's immutable MZSD dictionary remains the authority for its complete exact stack.

Full capture admitted 300 native boundaries per measured batch while the selected profile admitted
100. The paired full-minus-selected median was `309.568 us` per batch (bootstrap 95% interval
`293.817..340.736 us`), or approximately `1.548 us` for each of the 200 additionally admitted
boundaries in this specific workload. This is operational guidance for the declared capture domain,
not a universal per-boundary cost, application slowdown, or a default change. Full capture remains
the safest default. A selected profile covers only its declared binding set, and excluded bindings
remain explicit capture-domain omissions. See
[tier-e-capture-profile-semantic-rootful-decision-20260920.json](../../evidence/tier-e-capture-profile-semantic-rootful-decision-20260920.json).

**Historical rejected experiment.** A rootful loopback-socket smoke pair evaluated the reviewed
network binding profile against full capture. Both arms completed their declared domains with zero
reported loss, but the normalized decoded logical-stack digests differed even after both were
limited to the canonical network binding set. The narrowed arm excluded only 24 of 4,230 admitted
boundaries (0.57%), below the performance decision threshold in any case. It is therefore rejected
as neither semantically equivalent nor materially cheaper; `full` remains the production default.
The run used a dirty source tree and one fork, so it is retained as a rejection artifact rather than
a general performance result. See
[tier-e-capture-profile-loopback-rejection-20260920.json](../../evidence/tier-e-capture-profile-loopback-rejection-20260920.json).

The 2026-09-18 rootful matrices retained 270 profiled forks with complete evidence, exact
operation-oracle matching, zero observed loss, and `policy_eligibility=false`. On that host,
exact Tier E measured approximately 7.3--9.3k profiled operations/s for `syscall_dense`,
11.0--13.7k for `mixed_cpu_io`, and 13.9--15.0k for `bursty_io`; USER_NOTIF measured roughly
0.8--1.0k, 1.6k, and 2.1k respectively. These are per-profile rate points, not whole-application
slowdown claims. No exact Tier E mode sustained 100k profiled boundaries/s, so that target is
recorded as `INCOMPLETE` rather than extrapolated.

Dictionary/full-stream remains the default transport. The same matrix found no global
dictionary-versus-inline throughput winner: the direct interval crossed zero for mixed and bursty
profiles. `syscall_dense` showed a host-specific inline/full-stream advantage, but that isolated
result does not justify a transport-default change. The evidence and raw-artifact checksums are
retained in [`tier-e-workload-rate-matrix-20260918.json`](../../evidence/tier-e-workload-rate-matrix-20260918.json).

#### Calibrated cross-backend comparison (historical host evidence)

A separate rootful five-fork comparison used the same verified shared-`openat` operations for
baseline, both dictionary modes, and both USER_NOTIF modes. Each operation performed 1,500,000
deterministic CPU rounds after its verified syscall, giving a roughly 100 ms unprofiled batch on
this host. The runner used three warm-up batches, ten measured 1,000-operation batches per fork,
rotated mode order, two pinned physical CPUs, and an exact operation oracle. All 20 profiled forks
were `PASS` with complete evidence, zero observed loss, zero oracle mismatches, and
`policy_eligibility=false`.

For this workload, dictionary/full-stream added a median 148.1 ms per 1,000 operations over the
matched baseline (95% bootstrap interval 146.9--152.5 ms); dictionary/unique-edge added 146.4 ms
(142.1--161.0 ms). The unique-edge-minus-full-stream interval was -1.8 ms
([-5.4, 12.2] ms), so it does not establish a dictionary-mode performance winner. USER_NOTIF
without stack capture was 29.0 ms faster than dictionary/full-stream
([-36.4, -14.3] ms); stack-enabled USER_NOTIF was 28.2 ms faster
([-28.7, -6.5] ms). Those direct intervals exclude zero on this host. The additional
stack-enabled-minus-no-stack USER_NOTIF effect crossed zero, so this workload cannot isolate a
reliable stack-retrieval increment for USER_NOTIF.

The corrected collector-allocation control then isolated the owned userspace work without changing
the workload, Tier E transport, marker, or CPU-pinning contract. Its initial component probe was
rejected because it looked up `ManagementFactory`'s `ThreadMXBean` after every measured phase and
therefore charged probe work to the phase itself. The accepted control caches that service once and
retains `PASS` workload correctness plus complete session evidence for all twenty outputs. Median
append-target allocation is `247.83 B/ready record` for owned event-to-attribution conversion,
`234.95 B` for collector resolution, `1.33--1.78 B` for freezing the retained batch, and
`587.08--588.23 B` for the aggregate collector-join boundary; live ring draining is separately
`669.58--672.94 B/ready record`. The component values are intentionally not summed into the
aggregate: aggregate join also includes batch construction and loop bookkeeping, while freezing is
outside that boundary. This identifies concrete representation and live-map-drain targets, but the
five paired workload intervals still include zero, so it is not an application-latency claim. The
artifact is [tier-e-component-allocation-current-20260919.json](../../evidence/tier-e-component-allocation-current-20260919.json).

The ring event's public boxed `args` view is cached on first access rather than allocated during
event decoding. Production collection transfers the owned primitive argument array directly into
immutable attribution state and does not read that compatibility view, so this removes an otherwise
unused allocation without weakening ownership or changing the `args` API. The paired rootful
eager-versus-lazy control retained complete exact evidence for every Tier E output and reduced
median ring-drain allocation from `441.04 B` to `407.31 B/ready record` (`33.73 B` saved). Its
workload interval `[-56,092, 108,002] ns` includes zero, so this is an accepted allocation
reduction, not a throughput claim. The retained artifact is
[tier-e-ring-argument-view-current-20260919.json](../../evidence/tier-e-ring-argument-view-current-20260919.json).

Tier E also keeps one immutable `TaskIdentity` for the most recently observed TID and reuses it
only while that TID remains unchanged. The collector is serialized, the process incarnation is
session-bound, and a TID transition constructs a new identity immediately; the cache therefore
cannot carry attribution across tasks and retains one bounded object only. The five-fork paired
rootful control retained complete exact evidence for every Tier E output and reduced owned
event-to-attribution conversion from `247.87 B` to `215.88 B/ready record` (`31.99 B` saved).
The mixed-TID lifecycle test proves reference reuse for one TID and distinct identities across a
TID transition. The workload interval `[-141,025, 45,401] ns` includes zero, so this is an
accepted allocation reduction, not a throughput claim. The retained artifact is
[tier-e-task-identity-current-20260919.json](../../evidence/tier-e-task-identity-current-20260919.json).

A paired queued-versus-direct-known dictionary-join control rejected bypassing the pending join
structures when definitions are already present. Although all rootful outputs retained complete
exact evidence, direct joining increased collector-resolution allocation from `234.99 B` to
`258.97 B/ready record` and aggregate collector-join allocation from `592.70 B` to `614.08 B`.
Its workload interval `[-298,031, 11,301] ns` also crosses zero. The queued join remains the
production default; future work must not revive this shortcut without new contrary evidence. The
retained rejection is [tier-e-known-join-rejection-20260919.json](../../evidence/tier-e-known-join-rejection-20260919.json).

This is a benchmark result, not a whole-application slowdown estimate and not a reason to replace
Tier E's asynchronous attribution and delivery contract. Dictionary/full-stream remains the
default. Inline transport is deliberately excluded from this long-run comparison: its terminal
snapshot exceeded the independently enforced 64 MiB retained-state cap and therefore produced
explicit incomplete evidence rather than a valid performance sample. Full provenance, raw artifact
checksums, paired intervals, and verdict dimensions are retained in
[`tier-e-calibrated-cross-backend-matrix-20260918.json`](../../evidence/tier-e-calibrated-cross-backend-matrix-20260918.json).

#### Uprobe versus USDT marker transport (historical host evidence)

The calibrated workload also ran a separate five-fork, rootful paired marker-transport matrix.
It compared Uprobe and USDT for both dictionary modes, retained the baseline and USER_NOTIF
controls, and required complete exact-operation evidence for every profiled fork. All 20 Tier E
forks passed with zero oracle mismatch and zero observed loss. Uprobe minus USDT was a median
8.1 ms per 1,000 operations for dictionary/full-stream (95% bootstrap interval
7.3--14.8 ms) and 5.1 ms for dictionary/unique-edge (4.0--7.7 ms). Both intervals exclude zero,
so USDT is a measured optimization candidate on this host.

USDT has since passed the equivalent rootful detach, callback-suppression, terminal-drain, and
forced-capture-failure fixtures for both dictionary modes. Detach and terminal shutdown correctly
reported incomplete evidence; callback suppression did not resurrect the outer exact attribution.
The capture-failure fixture recorded one failed capture and no exact event for that invocation while
the original workload completed; evidence remained incomplete. Rootful exec-transition evidence now
covers both Uprobe and USDT: the successful-exec tracepoint clears the 24-byte task-storage marker,
post-exec syscalls are explicitly inactive, and no stale exact event is retained. Production `AUTO`
selects USDT when its versioned note validates and falls back to Uprobe only for compatibility;
an explicit USDT request fails closed on note-validation failure. The benchmark harness keeps Uprobe
as its explicit control arm, not as the production default. The rootful benchmark image must compile `#include <sys/sdt.h>`;
its check intentionally supports distribution-specific multiarch header placement. The native bundle
reconfigures CMake on every build, preventing a failed optional USDT-header probe from poisoning a
later retry after an image rebuild. The retained results are
[`tier-e-usdt-marker-transport-matrix-20260918.json`](../../evidence/tier-e-usdt-marker-transport-matrix-20260918.json)
and [`tier-e-usdt-lifecycle-smokes-20260918.json`](../../evidence/tier-e-usdt-lifecycle-smokes-20260918.json).

### D.1 Live dictionary publication

> **Status: Implemented contract.** The current implementation provides opt-in live
> publication, the MZSE envelope, and transactional dictionary batches. The dependency
> completeness and durability rules below define the conditions for treating a live snapshot
> as terminal evidence; any property not covered by retained evidence remains required hardening.

Live publication is opt-in. It has four distinct guarantees:

1. **Atomic visibility:** the producer writes a temporary sibling and atomically replaces
   the configured path only after the complete snapshot bytes are written.
2. **Coherent contents:** the bytes represent one immutable, dependency-complete committed
   dictionary prefix through watermark `W`. Every invocation in that prefix has its required
   stack and execution definitions in the same prefix.
3. **Producer closure:** a terminal publication explicitly acknowledges that no later
   definitions will be produced for the session.
4. **Durability:** the default guarantee covers process failure and atomic pathname visibility.
   Host-power durability requires an opt-in file synchronization and containing-directory
   synchronization step; it is not paid for on every live publication by default.

The live path uses a versioned outer `MZSE` envelope around unchanged raw MZSD bytes:

```text
magic            4 bytes: ASCII MZSE
version          u16 LE: 1
flags            u16 LE: bit 0 means producer closed
publication_id   u64 LE
watermark        u64 LE
payload_length   u64 LE
payload          payload_length bytes containing unchanged MZSD v2 or v3 data
```

Raw MZSD v1/v2 files remain readable as legacy snapshots; v3 is used only by the opt-in
inline-per-invocation transport. A raw or open MZSE snapshot is a
recoverable prefix only; it is not proof of terminal dictionary completeness. The reader
opens one descriptor and parses both envelope metadata and payload from that descriptor. It
does not combine metadata from one pathname lookup with bytes from a later lookup.

One publication owner serializes snapshots and rejects publication-id regression. The owner
captures immutable references to the committed prefix under a short definitions lock, then
encodes and writes outside that lock. Dirty-generation tracking skips unchanged publications;
bounded coalescing reduces repeated full rewrites while retaining an explicit final
publication. Dictionary batches retain their opaque identity across retries, and failed or
ambiguous delivery never advances the watermark.

**Experimental native live admission, 2026-09-23.** In an opt-in v2 hybrid
session (`TIER_E_LIVE_SNAPSHOT_ADMISSION=1`), the split collector also opens
the agent's existing MZSE v2 snapshot every 100 ms via one bounded no-follow
descriptor. Absence before the first publication is normal; disappearance
after admission, foreign sessions, publication-id or watermark regression,
same-ID content conflict, omitted stack dependencies, and definition collisions
mark dictionary/recovery evidence incomplete. A complete prefix is validated
before its new immutable definitions join the serialized collector; identical
snapshots are idempotent. The reader charges bounded transient snapshot bytes
and retained stack/invocation state to the collector budget, independently
from the native and kernel-map budgets. Even a live snapshot marked closed is
not an independently proven process-closure barrier. Terminal target-exit,
quiescence, and closed-artifact checks remain mandatory.

Five rootful matched forks for repeated-stack, stack-diverse, and class-churn
profiles passed in both dictionary emission modes for terminal and opt-in live
native admission. Five further sustained, controlled ring-drop forks per mode
compared live admission to terminal-only dictionary resolution: all recovered
72/72 paths with complete recovery evidence, while event history remained
incomplete. Live median maximum dictionary waiting was 0.25 s (full-stream)
and 0.24 s (unique-edge), compared with 62.34 s and 62.41 s for terminal-only;
dependency-relative p99 discovery stayed well under 500 ms in both arms.
See [live admission evidence](../../evidence/tier-e-native-live-admission-20260923/README.md).

### D.2 Symbol lifetime and epochs

> **Status: Implemented contract.** `SymbolizationGeneration` brackets supported replacement,
> rejects unproven external replacement, and revalidates capture leases. Additional JVM-specific
> lifecycle coverage remains required hardening.

`SymbolizationGeneration` denotes a stable installed-definition interval. A capture is admitted
only while its generation is stable, and the lease is revalidated after stack capture, raw-key
lookup, and logical metadata copying. Equality of two epoch samples is necessary but
insufficient while a class replacement may still be in progress.

The required state machine is:

```text
STABLE
  -> REPLACEMENT_IN_PROGRESS
  -> STABLE(next generation)

STABLE
  -> EXTERNAL_REPLACEMENT_UNPROVEN
  -> validated resynchronization or new session
```

Initial class loading becomes stable only after its post-install lifecycle signal. A
transformation initiated through the supported cooperative path brackets the complete
operation, including the transformation call's return. A replacement initiated elsewhere
causes conservative unresolved or `CAUSAL_UNCERTAIN` captures until a validated
resynchronization boundary; capture threads never wait for replacement completion.

Cache identity includes method identity, installed symbolization generation, and raw location.
Hash lookup selects candidates, but complete raw-key equality decides identity. Metadata copying
holds a strong local declaring-class reference until all required strings and frame data are
copied into immutable records. Weak guards are retained only for later cache validation and
must never be used to dereference an unloaded class.

No transition may restore an older exact invocation implicitly. Re-entry requires a validated
new generation and an explicit re-entry event.

### D.3 Control protocol and receive boundaries

> **Status: Implemented contract.** Version-1 replies are frozen by fixtures and this section
> defines the framing and timeout contract precisely.

The control protocol is not an unframed line stream. Version 1 uses a two-byte unsigned
big-endian length prefix followed by Java modified-UTF bytes, as emitted by
`DataOutputStream.writeUTF` and consumed by `DataInputStream.readUTF`. One decoded frame
contains one command line; one response frame contains one rendered reply. The maximum
encoded frame length is 65,535 bytes.

The receiver distinguishes these conditions:

- **Idle timeout:** no frame has started; recheck shutdown and keep the client session alive.
- **Partial-header timeout:** retire the client without restarting framing.
- **Partial-payload timeout:** retire the client without restarting framing.
- **Whole-frame deadline:** bound total time from the first header byte to the final payload
  byte, so periodic bytes cannot hold the session indefinitely.
- **Hard socket error:** preserve existing fail-closed session retirement.

The default idle timeout and whole-frame deadline are each 30 seconds. The decoder tracks
header bytes, declared payload length, payload bytes, frame start time, and terminal reason.
The current decoder does not preserve resumable partial-frame state, so a partial-frame timeout
retires the client rather than interpreting the next byte as a new frame. Any wire-visible
change requires a new protocol version and updated golden transcripts.

## Tier E contract status and boundaries

> **Status: Implemented contract.** This section is the normative summary for the current
> architecture. Requirements explicitly marked `Required hardening` elsewhere remain planned
> until their implementation evidence is retained.

Tier E is an exact attribution system for a bounded capture domain, not an oracle for every
syscall attempt. Exact attribution is valid only when the native boundary has admitted a
stable symbolization generation, the logical stack has been copied into immutable metadata,
and the corresponding invocation identity is joined without inference.

The following outcomes are distinct and must not be collapsed:

- `UNKNOWN`: no valid active invocation or no exact attribution available.
- `CAUSAL_UNCERTAIN`: re-entrancy, callback suppression, or an unproven lifecycle boundary
  prevents causal attribution.
- Capture failure: the exact native stack or required arguments could not be captured.
- Transport loss: a definition, event, acknowledgement, or snapshot could not be delivered.
- Out-of-domain attempt: an attempt did not reach the selected `sys_enter` path.

Tier E observes records reaching the selected `raw_tp/sys_enter` path for the target process.
Seccomp-denied or otherwise out-of-domain attempts are represented as boundary diagnostics,
never fabricated exact events. Attribution, event retention, dictionary resolution, and
downstream acknowledgement are separate state transitions. Any incomplete dimension keeps
the final evidence incomplete and prevents policy use.

The complete flow is:

```text
native boundary
  -> symbolization generation admission
  -> exact stack capture
  -> immutable definition publication
  -> marker/ring event
  -> owned userspace record
  -> invocation/dictionary join
  -> downstream acknowledgement
  -> immutable final evidence
```

## Resource ownership and bounded admission

> **Status: Required hardening.** Ring records, transactional batches, and pending observations
> now have explicit ownership and bounded local budgets. A single cross-component budget covering
> every cache and snapshot buffer remains the next hardening step.

Before the consumer position advances, every record retained asynchronously is copied into
collector-owned storage. Delayed dictionary joins never retain a view into reusable mapped
ring memory. Ring draining remains independent of dictionary parsing, snapshot serialization,
sink I/O, and downstream acknowledgement.

Capture threads never wait for dictionary queue space, snapshot publication, or acknowledgement.
Admission failure is recorded explicitly and cannot leave an older invocation active; the
original native operation continues when the instrumentation failure is recoverable.

The retained-state budget accounts for all of the following together:

```text
dictionary staging
+ pending observations
+ prepared batches
+ outstanding emission tokens
+ snapshot buffers
+ metadata caches
```

The default bounded staging budget is 64 MiB. Exhaustion records explicit loss and incomplete
evidence rather than silently evicting state needed for an exact positive attribution. An
abandoned in-flight dictionary batch remains uncommitted and cannot advance the watermark.

Ownership lifecycle:

```text
mapped record
  -> copied owned record
  -> delayed join
  -> resolved observation
  -> immutable retained result
```

## Native-call preservation contract

> **Status: Implemented contract for current proxy cleanup paths.** This contract applies to
> every native-method proxy; future binding additions require the same failure-injection tests.

Profiler instrumentation is observational around the original operation. It must preserve:

- the original native return value;
- any pending application exception;
- applicable `errno` values;
- execution of the original operation when profiler admission failure is recoverable; and
- explicit re-entrant attribution boundaries.

Profiler cleanup must not use blanket `ExceptionClear()` or erase an application exception.
JNI work that is invalid while an exception is pending is avoided or completed before the
original operation. Profiler-worker syscalls do not inherit application attribution; in
`FULL_STREAM` they remain retained as unmarked activity rather than being silently removed.

## Performance targets and evidence contract

> **Status: Implemented measurement contract; optimization targets remain required hardening.**
> These are measurable acceptance targets, not claims about every host or JDK.

Warmed exact-cache hits should perform no profiler-owned heap allocation, string formatting,
or file I/O. Scratch storage is depth-aware for nested native calls, and virtual-thread
temporary storage is tied to the protected native execution. Snapshot serialization and sink
I/O run away from capture threads.

Benchmark evidence reports phase totals and:

- cache hits and misses;
- capture-side lock wait;
- snapshot bytes and publication latency;
- pending-observation high-water marks; and
- dictionary-resolution latency.

Measurements compare publication disabled/enabled, instrumentation disabled/enabled,
dictionary/inline-per-invocation transport, full-stream/unique-edge modes, warmed execution, and
class-loading/retransformation churn.
The existing host measurements remain historical evidence. A 25% regression threshold applies
to each measured phase and mode total, and logical stack bytes must remain identical before and
after an optimization.

USDT is the preferred x86_64 `AUTO` marker backend after end-to-end evidence proved identical
ordering, identity, failure behavior, and wire output with a measured improvement. The current
artifact proves the versioned marker ABI:
`mazewall:stack_marker_v1(8@%rdi, 4@%esi)`, with semaphore `0`. An explicit USDT request
fails closed when that note is absent or invalid. The additive `AUTO` request may select the
plain uprobe only after recording the note-validation failure as a compatibility fallback. USDT
does not remove ring drain or any later Tier E pipeline
stage. Manual ring notification suppression and removal of failure-path clearing transitions
are not accepted optimizations.

## Requirements and evidence matrix

> **Status: Implemented contract.** The matrix is the audit index; a `planned` row is not
> represented as an implemented guarantee.

| Contract | Status | Design section | Current implementation or fixture | Required evidence | Evidence artifact | Verdict dimension |
|---|---|---|---|---|---|---|
| Capture-domain boundary | implemented | 2.2, Contract status | `CaptureDomain`, seccomp boundary fixture | observed `sys_enter` versus `attempt_missed` artifact | `tier-e-rootful-final-gate-20260913.json` | `capture_domain_validity` |
| Stable installed symbolization generation | implemented | D.2 | native `SymbolizationGeneration`, redefinition fixture, lifecycle stress fixture | replacement, unload/redefinition, and stale-identity rejection | `tier-e-lifecycle-identity-stress-20260913.json` | `lifecycle_validity`, `attribution_coverage` |
| Strong metadata lifetime | implemented baseline | D.2 | native metadata resolver and weak cache guards | unload race with no invalid method dereference | `tier-e-rootful-final-gate-20260913.json` | `dictionary_integrity` |
| Coherent live snapshot and terminal closure | implemented baseline | D.1 | `AgentDefinitionFile`, live definition publication, `TierEEndToEndIntegrationTest` | MZSE bytes, watermark, publication ID, closure acknowledgement | `tier-e-rootful-final-gate-20260913.json` | `transport_completeness`, `dictionary_integrity` |
| Non-blocking bounded admission | implemented baseline | Resource ownership | encoder, `DictionaryBatchPublisher`, retained-result limits | stopped-consumer overload, retry, terminal, and abandoned-batch evidence | `tier-e-transport-fault-injection-20260913.json` | `transport_completeness` |
| Owned ring records | implemented | Resource ownership | `BpfRingBufferReader`, event decoder | delayed join across ring wraparound | `tier-e-rootful-final-gate-20260913.json` | `attribution_coverage`, `dictionary_integrity` |
| Native outcome preservation | planned for full binding audit | Native-call contract | invocation proxy and cleanup path | return, exception, `errno`, and re-entry fixture for every binding | not yet retained | `lifecycle_validity` |
| Version-1 framing | implemented | D.3 | `ControlProtocol`, `TierEClientSession`, golden transcripts | partial-frame, deadline, and hard-error transcript | `tier-e-rootful-final-gate-20260913.json` | `transport_completeness`, `lifecycle_validity` |
| Exact-stack performance | implemented measurement gate | Performance targets | native phase benchmark, baseline, 25% threshold checker | raw samples, phase medians, stack-byte comparison | `tier-e-rootful-final-gate-20260913.json` | `runtime_overhead` |

Each evidence artifact records the source commit, command, environment, raw output location,
fixture result, and the six machine-readable dimensions:
`capture_domain_validity`, `transport_completeness`, `attribution_coverage`,
`dictionary_integrity`, `lifecycle_validity`, and `runtime_overhead`.

---

## Current architecture-review contract (normative override)

This section is the current contract for Tier E. Earlier descriptions that mention
`ContextId`, `MazewallContext`, or `ebpf-prototype/` are historical material and do
not describe the active implementation.

### Contract status labels

Each requirement in this section is one of:

- **Implemented contract**: present in the repository and covered by focused tests.
- **Required hardening**: an approved requirement that still needs an implementation or durable fixture.
- **Historical evidence**: a retained measurement or decision, not a current guarantee.

### Boundaries and guarantees

**Implemented contract.** Tier E observes selected `raw_tp/sys_enter` events, not every
syscall attempt. Exact attribution is valid only for a proven native-boundary stack.
`UNKNOWN`, `CAUSAL_UNCERTAIN`, capture failure, transport loss, and out-of-domain
attempts are distinct evidence outcomes. Tier E evidence is never policy input;
`policy_eligibility` is always `false`.

Attribution, event retention, dictionary resolution, and transport acknowledgement
are separate concerns:

```text
native boundary
  -> symbolization generation admission
  -> exact stack capture
  -> immutable definition publication
  -> marker/ring event
  -> owned userspace record
  -> invocation/dictionary join
  -> downstream acknowledgement
  -> immutable final evidence
```

Fail-closed behavior means an incomplete run remains incomplete. No empty ring, valid
file, or zero out-of-domain counter is by itself a producer barrier or proof of
complete syscall-attempt coverage.

Terminal collection requires an explicit producer-quiescence fact. `TierEProfilerSession.finish`
defaults that fact to false: it first detaches marker admission, drains only the records already
owned by the collector, and records lifecycle-invalid evidence unless its caller has independently
proved the target producer has stopped (for example, a successful target-process exit). An empty
final ring drain is never upgraded into that proof.

### Active native and eBPF path

**Implemented contract.** The active path is the native-method proxy, exact JVMTI
stack capture, immutable dictionary records, per-invocation `InvocationId`, marker
uprobe, BPF task storage, selected `raw_tp/sys_enter`, and collector-owned
resolution. The kernel coverage map in unique-edge mode is diagnostic only. It never
suppresses, reserves, or submits ring observations. Unique-edge suppression changes
only after the collector receives successful downstream acknowledgement.

The task-storage value is exactly 24 bytes:

```text
invocation_id  u64 @ 0
sequence       u64 @ 8
flags          u32 @ 16
reserved       u32 @ 20
```

The ring record is exactly 88 bytes:

```text
ktime_ns       u64 @ 0
 tgid          u32 @ 8
tid            u32 @ 12
syscall_nr     s32 @ 16
flags          u32 @ 20
invocation_id  u64 @ 24
sequence       u64 @ 32
args[6]        u64 @ 40
```

The event flags are `MARKER_ACTIVE`, `CAUSAL_UNCERTAIN`, `CAPTURE_FAILED`, and
`OUT_OF_DOMAIN`. Unknown flag bits are evidence-invalid rather than silently ignored.
The selected raw tracepoint only observes events reaching the selected `sys_enter`
path; seccomp-denied attempts outside that path are represented as an explicit
capture-domain limitation, never as fabricated exact events.

A marker update looks up the session and task-storage value, verifies the target
process, and updates the value returned by `bpf_task_storage_get`. The initialization
argument applies only when storage is first created. A clear transition writes zero
invocation and flags while advancing the marker-state version only after a successful
update. Failed lookup or update leaves attribution conservative. Removing marker
attachment prevents later `sys_enter` events from restoring an old exact invocation.
Inactive task-storage observations increment the bounded `ambientInactiveObservations`
diagnostic and exit before ring submission. They are aggregate unknown diagnostics, not
retained per-syscall `UNKNOWN` records; retaining all inactive process traffic would
erase Tier E's native-boundary observation limit and consume the ring with noise.

**Benchmark-only correlation diagnostic.** `benchmarkEmitTaskStorageUnavailableEvents`
is disabled by default and may be enabled only with benchmark phase accounting. For this
diagnostic shape, a target `sys_enter` that cannot look up task storage increments the same
bounded task-storage-unavailable counter and emits the unchanged 88-byte record with
`invocation_id=0`, `sequence=0`, and
`FLAG_TASK_STORAGE_UNAVAILABLE`. Userspace classifies that record as an explicit
`NO_ACTIVE_INVOCATION` outcome. This mode exists to distinguish an oracle-visible boundary
gap from ring loss or collector suppression; its evidence is intentionally incomplete and
never contributes to production performance or sustained-capacity decisions. Static builder
tests require every instruction to be reachable for default, unique-edge, and this diagnostic
program shape before a rootful verifier run.

**Expanded marker-loss diagnostic.** The benchmark-only marker-loss switch is also disabled by
default. It emits otherwise unchanged zero-attribution records for the bounded, post-target-gate
paths `TASK_STORAGE_UNAVAILABLE`, `DETACHED`, `STALE_GENERATION`, `INACTIVE_INVOCATION`, and
`MARKER_STATE_UNAVAILABLE`. These records carry observed syscall arguments so the independent
operation oracle can determine whether a declared workload operation reached a known
post-admission loss branch. They intentionally produce incomplete session evidence and therefore
are not capacity, correctness, or performance evidence for the production shape. A rootful
15-fork diagnostic run on 2026-09-21 reconciled all 159,000 declared operations while retaining
this intentionally incomplete evidence. That result narrows the earlier intermittent missing
operation to a path before those diagnostic branches or to timing altered by the diagnostic
program; it does not establish a root cause or justify a production behavior change.

**Ring-loss accounting.** Every ring reservation failure increments the dedicated loss-counter
slot, never the exact-admission slot. The two counters answer different questions: lower exact
admissions indicate that no exact ring record was admitted, while nonzero loss indicates that an
otherwise eligible record could not reserve ring capacity. Capacity evidence must retain both
values and may not infer one from the other.

**Diagnostic shadow oracle.** Rootful benchmark fixtures may attach `strace` to the paused target
after Tier E attachment and before workload release, recording `openat`, `openat2`, and `close`
to a retained artifact. This facility is benchmark-only and intentionally excluded from timing,
capacity, and production evidence: ptrace changes scheduling and syscall cost. It is used only to
separate an application operation oracle from an independently observed kernel syscall trace.
The trace attachment itself has a start-up boundary, so a trace count is not accepted as an exact
operation denominator unless the fixture proves that its post-attach phase began after tracer
readiness. In particular, a mismatch between declared application operations and traced opens is
evidence that the workload oracle requires stronger phase synchronization, not proof of BPF loss.
The readiness-proven 2026-09-21 rootful 1,000-operations/s sustained diagnostic retained all
10,600 payload opens, 31,800 exact admissions, zero ring loss, and complete evidence in both
dictionary emission modes. It is a passing diagnostic sample, not a capacity certification: earlier
intermittent samples without the shadow oracle missed declared operations before exact admission,
so a capacity ceiling remains unproven until the shadow oracle captures a failing cluster or an
independent deterministic cause is established.

The sustained-capacity runner therefore measures normal samples without ptrace. If a pilot runner
fails or produces ineligible evidence, it may automatically perform one separately labelled
one-fork shadow replay with the same rate, duration, retention limit, collector policy, and
workload configuration. The replay is retained under a `-shadow` artifact path and records its
own terminal result; it never advances the loss-free capacity ceiling, even if it passes. Operators
may disable this diagnostic replay with `MAZEWALL_TIER_E_SUSTAINED_SHADOW_ON_FAILURE=false` when
ptrace is unavailable.

The first automated run on 2026-09-21 exercised that distinction: its ordinary untraced
unique-edge sample missed 30 declared operations before exact admission, with zero ring loss and
no marker-loss classification. Its subsequent readiness-proven shadow replay completed both
dictionary modes and traced all 10,600 payload opens. A passing replay cannot retroactively
validate the failed normal sample, so the runner retained `loss_free_ceiling_rate_per_second=0`.
This is the required fail-closed result while the discrepancy remains timing-sensitive.

### Symbolization generation and cache safety

**Implemented contract.** `SymbolizationGeneration` represents a stable installed-
definition interval. Equality of before/after samples is necessary but insufficient
during replacement. Initial class loading closes only after a post-install lifecycle
signal. Agent-cooperative retransformation brackets the complete operation, including
return. Unbracketed external replacement yields conservative unresolved attribution;
capture threads never wait for transformation completion.

The state machine is:

```text
STABLE
  -> REPLACEMENT_IN_PROGRESS
  -> STABLE(next generation)

STABLE
  -> EXTERNAL_REPLACEMENT_UNPROVEN
  -> validated resynchronization or new session
```

Cache keys include method identity, installed generation, and raw location. Strong
local JVM references are used only while copying metadata. Weak guards validate
retained entries and are never used to dereference unloaded classes. No transition
may restore an older exact invocation implicitly.

### MZSE publication and replay

**Implemented contract.** Raw `MZSD v2` dictionary bytes remain backward-compatible; raw
`MZSD v3` carries the opt-in inline-per-invocation records. MZSE version 1 remains readable.
A session-bound MZSE version 2 has this exact envelope:

```text
magic            4 bytes: MZSE
version          u16 LE: 2
flags            u16 LE
session_epoch    u64 LE
publication_id   u64 LE
watermark        u64 LE
payload_length   u64 LE
payload          unchanged MZSD v2 dictionary bytes or MZSD v3 inline bytes
```

The native MZSE watermark is the highest `InvocationId` represented by the
committed definition set, or zero when there are no invocations. Concurrent
captures may complete out of order, so this bound does not promise that every
lower invocation ID is present. The separate dictionary batch protocol has a
`StackTraceId` watermark. A reader admits a live snapshot only when its session identity is
unbound for legacy compatibility or matches the expected session. A same-ID
same-content replay is `DUPLICATE_IDENTICAL`; a new identity is `NEW`; a same-ID
content mismatch is `CONFLICTING` and is terminal dictionary inconsistency.
Declared lengths, record counts, supported flags, integer overflow, payload bounds,
and trailing bytes are validated before allocation.

A publication owner performs atomic pathname replacement from a complete temporary
file. Readers parse metadata and payload from one opened descriptor. One owner
prevents generation regression; serialization occurs outside capture-side locks.
Dirty-generation tracking and coalescing avoid repeated unchanged snapshots. The
optional outer live envelope does not change MZSD bytes. Process-failure durability
is the default; file and directory synchronization is opt-in host durability.
Ambiguous remote delivery is terminally incomplete unless the sink explicitly
provides no-visible-effect or idempotent-receiver semantics.

### Ownership and finite retention

**Implemented contract.** Ring records are copied into collector-owned storage before
consumer advancement. Delayed dictionary joins never retain mapped ring views. Ring
drain is independent from dictionary parsing, serialization, sink I/O, and
acknowledgement. Capture threads never wait for queue space, publication, or
acknowledgement.

**Required hardening.** One bounded budget covers dictionary staging, pending
observations, prepared batches, emission tokens, snapshot buffers, and metadata
caches. The default budget is 64 MiB. Exhaustion produces explicit incomplete
evidence, not silent eviction. Abandoned in-flight dictionary batches remain
uncommitted and cannot advance the watermark; their exact bytes remain available for
terminal accounting until cleanup.

The ownership lifecycle is:

```text
mapped record
  -> copied owned record
  -> delayed join
  -> resolved observation
  -> immutable retained result
```

Conditional capacity calculations are calculations, not measurements: 64 MiB divided
by an 88-byte payload is approximately 762,600 payloads, which fills in about 12.7
minutes at 1,000/s, 76 seconds at 10,000/s, or 7.6 seconds at 100,000/s before
metadata and container overhead.

### Native-call preservation

**Implemented contract.** A profiler proxy preserves the native return value, pending
application exceptions, and applicable `errno`. If profiler admission or exact
capture fails, the original operation continues when recoverable. Cleanup must not
erase application failures. Blanket `ExceptionClear()` is prohibited; only
profiler-owned exceptions may be cleared after ownership is proven. Re-entrant
callbacks enter an explicit inactive or uncertain boundary and cannot inherit stale
exact attribution.

### Control protocol

**Implemented contract.** Protocol version 1 is a two-byte length-prefixed Java
modified-UTF frame, containing one command line per request and one rendered reply
per response. The maximum encoded frame length is 65,535 bytes. The idle timeout
between frames is 30 seconds and the whole-frame deadline is 30 seconds.

Idle timeout before a frame is different from partial-header timeout, partial-payload
timeout, hard socket failure, and shutdown polling. A partial-frame timeout retires
the client because the current decoder cannot resume from an unknown byte offset.
`EAGAIN` and `EWOULDBLOCK` are idle-session events that recheck shutdown state;
hard socket errors retain hard-error behavior.

### Performance targets and evidence

**Implemented contract.** A warmed metadata-cache hit is available to both full-stream
and unique-edge modes. It validates the complete raw key, symbolization generation, and
weak class guard before returning a canonical immutable stack definition; every boundary
still receives a fresh invocation and execution identity. The canonical cache is bounded
to 4,096 entries and eviction removes acceleration state only.

**Implemented contract.** Logical-stack interning uses a hash-to-candidate index followed
by full frame equality, preserving monotonic IDs and collision safety. Publication snapshots
retain shared immutable stack records under the definitions lock, then encode and atomically
replace the file outside that lock. Opt-in live snapshots coalesce for 100 ms on one publisher
worker and terminal finish joins the worker before publishing closure.

The native agent enforces a default 64 MiB retained-state ceiling for immutable-definition,
canonical-cache, metadata-cache, interning-index admission, and temporary-publication-buffer
growth. Container-capacity accounting and execution-identity map charging remain required
hardening before this can be treated as a complete native-process memory limit.

The rootful `tier-e-retention-exhaustion` fixture is the complementary overload contract. On
2026-09-19 it admitted 300,900 ready records, retained and resolved the bounded 100,000-record
prefix, and reported 200,900 explicit losses with `whole_session_evidence=INCOMPLETE`. Native
retained state peaked at 19,349,747 bytes with zero native-retention exhaustion. This is a
successful fail-closed saturation result, not a complete long-session throughput measurement:
production correctness scopes continue to require zero observed loss. The retained result is
[`tier-e-retention-exhaustion-20260919.json`](../../evidence/tier-e-retention-exhaustion-20260919.json).
An internal agent option permits a smaller test budget only. Exhaustion stops exact definition
admission, leaves the proxied native operation intact, and is retained as incomplete evidence.
The collector's independently enforced budget is reported separately because it runs in another
process.

The Release benchmark runner performs three warm-ups and ten measured samples per scenario.
The matched-flavour runner executes five rotated JVM forks for no agent, dictionary full-stream,
dictionary unique-edge, inline full-stream, and inline unique-edge with identical batch arguments.
It records workload-batch distributions separately from serialization and shutdown publication.
The separate `tier-e-lifecycle` scope executes only dictionary full-stream and unique-edge for both
Uprobe and USDT. It is the fast rootful correctness path for detach, callback, capture-failure, and
exec-transition fixtures; it intentionally excludes baseline and USER_NOTIF controls because those
belong to matched performance comparison, not marker-lifecycle proof.
Native-agent-only evidence is labelled as such; privileged end-to-end overhead remains a separate
rootful fixture because it includes BPF and collector costs. Allocation and RSS instrumentation,
class churn, retransformation, and per-operation tail latency remain required hardening.

**Implemented measurement contract:** `MAZEWALL_TIER_E_PERF_RECORD=true` retains external
`perf.data` and a resolved `perf-report.txt`. The rootful runner records the call-graph mode and
profiling-only JVM options in its manifest, then populates a build-ID cache from the exact bundled
native agent before rendering the report. `RelWithDebInfo` bundles are cache-isolated from default
`Release` bundles, so symbol-rich diagnostics cannot be mistaken for production artifacts.

The 2026-09-19 rootful symbol-rich diagnostic used frame pointers with three warm-ups, one
100-batch fork, and the production marker-selection matrix. It retained `PASS` workload
correctness and `COMPLETE` Tier E evidence. It resolves HotSpot's JVMTI frame walk
(`vframe::sender`, 1.07% of sampled cycles) and the largest native leaves: marker publication
(0.13%), canonical-stack lookup (0.12%), exact-capture wrapper (0.08%), scope construction
(0.07%), and raw-stack equality (0.05%). Definition serialization was 0.01% in that warmed
trace. This establishes CPU priorities: publication is not the first optimization target. It does
not yet decompose JVM or collector allocation, and it is not a five-fork overhead comparison;
those limits remain explicit in the retained external-perf evidence.

**Implemented allocation measurement contract:** an opt-in rootful runner mode records an external
temporary `perf probe` at libc `malloc(size=%di:s64)`. It is mutually exclusive with CPU sampling,
removes the tracepoint on every exit path, and decodes the retained trace only after temporarily
restoring its format definition. The decoded lower-bound stream is summarized by PID, then joined
to the immutable `target_pid` emitted in each benchmark fork record. Unmatched helper processes
remain explicit. This is an external observer: it does not add JFR, JVMTI callbacks, or any other
target-JVM diagnostic work.

The 2026-09-19 five-fork production-marker measurement matched all 20 worker processes with
`PASS` workload correctness and `COMPLETE` Tier E evidence. Relative to baseline's 210 malloc
calls, each Tier E arm made 270 calls per 1,000 operations. Requested-byte deltas were stable:
AUTO 6,672.2 bytes, explicit USDT 6,673.8 bytes, and uprobe 6,682.6 bytes. The measurement is
explicitly a libc-`malloc` lower bound, not retained-memory accounting and not an attribution of
JVM heap-object classes. It rules out observed allocator work as the dominant overhead and
confirms that all validated marker transports have allocation-equivalent behavior.

The legacy-bytes benchmark control recorded 430.1 ms exact-stack capture, 1,717.7 ms whole ring
draining, 424.7 ms collector joining, 2.9 ms serialization, and 2.8 microseconds of lock waiting
across 15,000 operations. Payload/decode and whole-drain values from that control are not
production-direct timings: the direct decoder intentionally avoids intrusive per-record clocks.
They must not be used to assign production overhead to copying, decoding, scanning, or scheduling.

The real-BPF ring-decode control separately retained production-direct whole-drain diagnostics:
726.8 ms draining and 408.3 ms joining for 39,000 ready records, with 10,550 collector polls.
The legacy companion had 1,020.2 ms draining, 396.9 ms joining, and 3,779 polls. Since every
paired workload interval included zero and poll cadence differs materially, these values remain
diagnostic aggregates rather than a basis for a production refactor or an unavoidable-stack-walk
claim.

The 2026-09-19 five-fork immutable-factory versus lambda-copy argument control likewise retained
complete evidence but its paired interval included zero (`-363,579..64,242 ns`). Argument
ownership is therefore not a supported application-latency optimization target; the accepted
lazy compatibility view remains an allocation improvement only.

The 2026-09-19 five-fork capture-domain control held the workload fixed while comparing full
exact capture to the validated `jdk25-unix-openat0` domain. Full capture added a median
350,642 ns per 100-operation batch (95-percent interval `123,379..566,421 ns`), establishing a
supported cost for capture-domain breadth. It is evidence for the exact-capture component only:
collector cadence and unsymbolized JVM/JIT work remain separately unallocated.

Its native phase counters make the exact component concrete: full capture admitted 39,080 raw
stacks and spent 140.6 ms in `GetStackTrace` (about 3.6 microseconds per admission), versus
13,000 and 37.9 ms (about 2.9 microseconds) for the narrowed domain. The 102.8 ms differential
is direct exact-stack CPU evidence. It must remain separate from collector poll/drain wall-time
aggregates, which include scheduling and cannot be added to a per-boundary CPU budget.

**Evidence correction:** The following historical control does not establish exclusive
overhead attribution. Its 21 maps cover the coordinator and collectors, leaving nested workload
maps missing. Whole-process counts mix startup, compilation, timed work, and shutdown.
Similar means do not demonstrate statistical equivalence, and exit-time maps can omit retired
JIT code or misrepresent reused addresses. Broader-integration overhead attribution remains
unverified pending per-process map coverage and measured-window analysis.

The corrected runner inherits diagnostic options through nested JVMs and validates maps against
recorded process identities. Diagnostic shared-openat batches now buffer CLOCK_MONOTONIC
windows, paired with perf's explicit monotonic clock. Window parsing rejects missing or overlapping
intervals and PID reuse. Exit-time maps remain temporally incomplete evidence.

The subsequent clean seven-mode run uses production consecutive task-identity reuse, Release
builds, three warm-ups, ten measured batches, and five rotated forks. All 35 variants passed
workload correctness; all 30 profiled variants retained complete evidence. Median 100-operation
batches were 0.529 ms baseline, 2.186/2.143 ms dictionary full/unique, 2.189/2.209 ms inline
full/unique, and 35.356/41.643 ms USER_NOTIF without/with stacks. Paired dictionary-versus-inline
intervals include zero. These are syscall-dense workload measurements, not general application
slowdown estimates or proof of exclusive stack-walking overhead. See
[`tier-e-production-clean-seven-mode-20260919.json`](../../evidence/tier-e-production-clean-seven-mode-20260919.json).

The rootful five-fork `tier-e-jit-map-ring-control` follow-up retained 21 HotSpot perf maps and
121 named JIT frames while keeping every enabled arm `PASS`/`COMPLETE`. It separates workload
and collector CPU using immutable child process identities. Real ring submission did not explain
collector CPU conclusively: full-stream collector means were 2,233.8 enabled versus 2,265.4 disabled samples
per fork, and unique-edge means were 2,361.0 enabled versus 2,237.2 disabled. These are descriptive
counts; collector polling has not been isolated. The independent capture-domain comparison
establishes a measurable exact-capture component, while exclusive attribution remains open. See
[`tier-e-jit-map-overhead-attribution-20260919.json`](../../evidence/tier-e-jit-map-overhead-attribution-20260919.json).
USDT is preferred only for the validated x86_64 ABI; other architectures remain unsupported until
ordering, identity, failure behavior, and wire output are proven identical to the plain-uprobe path.

A 25 percent increase is a review trigger, with separate blocking budgets for total
workload, allocation, retained memory, and tail latency. A baseline may be renewed
only with an explicit hardware, JDK, kernel, or workload rationale. The historical
1,324 ns and 596 ns values are host-specific evidence, not universal guarantees.

**Historical evidence.** The rootful five-fork live collector-receipt run retained
complete evidence for every Tier E output and measured the elapsed monotonic time from
the BPF event timestamp to collector receipt. The normal queued dictionary path had a
median-of-fork-means of 23.67 ms, with its conservative p95 bucket below 67.11 ms.
The experimental direct-known-definition bypass was worse at 43.07 ms with a p95 bucket
below 134.22 ms. Receipt age characterizes asynchronous BPF-to-collector scheduling and
ring-drain cadence; it is neither exact-stack capture time nor a synchronous blocking cost
of the application operation. The bypass remains rejected. See
`tier-e-live-collector-receipt-20260919.json` and
`tier-e-known-join-rejection-20260919.json`.

**Historical evidence.** A corrected five-fork collector-pacing matrix compared
continuous polling with fixed 50 us, fixed 250 us, and adaptive 1-50 us idle backoff
for dictionary full-stream and unique-edge. All 40 Tier E arms were correct and complete,
but every paired workload interval against continuous polling crossed zero. Tier E therefore
retains continuous polling as its default. This syscall-dense workload entered only a handful
of idle polls per profiled fork, so its lower CPU and receipt-age medians do not establish a
long-idle production benefit. A sparse-burst, controlled-idle benchmark is required before
changing the default. See `tier-e-poll-backoff-paired-20260919.json`.

**Historical evidence.** The same paired matrix on the deterministic `BURSTY_IO`
oracle preserved complete evidence in all 40 Tier E arms. It found no supported bounded
policy improvement. More strongly, fixed 50 us backoff regressed unique-edge workload
time by a median 62.32 us per measured batch (95% paired bootstrap interval 5.60 us to
643.51 us). This is a concrete reason not to infer a production benefit from lower CPU
or receipt-age medians alone. See `tier-e-poll-bursty-paired-20260919.json`.

**Historical evidence.** Five rootful collector-allocation forks separated immutable
`ResolvedSyscall` creation from total join work. In full-stream append-target mode, immutable
retained evidence was 115.81 B of 234.96 B per ring-ready record. The first unique-edge split
correctly established that retained representative evidence is not the dominant cost, but its
aggregate 231.14 B remainder was not a valid production-only number: the benchmark fixture
installs a `UniqueEdgeDecision` observer to prove acknowledgement and suppression behavior.
A current-source five-fork breakdown attributes 117.13 B per ring-ready record to suppressed
observer decisions and 10.41 B to candidate observer decisions, with 92.13 B in the edge-gate
check and 10.03 B in candidate token ownership. A paired observer-free production lane retained
identical `PASS`/`COMPLETE` evidence and the same 234.96 B aggregate collector-resolution
allocation. The observer counters are therefore diagnostic side measurements, not the source of
the aggregate allocation. A first joiner split was rejected because nullable counter samples and
non-inline accounting callbacks allocated while measuring. The corrected primitive-sentinel,
inline accounting contract measured 230.09 B per ready record. It then identified the common
one-observation join path as an avoidable cost: replacing its eager mutable-list bucket with
single-observation storage that promotes only on a second event retained identical per-fork
evidence and reduced collector allocation to 170.06 B per ready record (26.09%). Enqueue staging
fell from 169.63 B to 112.30 B; ready transfer remained 74.88 B. A direct single-ready transfer
probe lowered its local transfer bucket to 59.84 B but raised aggregate collector allocation to
172.46 B, so it was rejected as a bucket shift. A thread-local edge-lookup probe was likewise
rejected because it changed bucket placement without reducing end-to-end collector allocation.
No remaining unique-edge residual may be called unavoidable before other non-overlapping
production work is split. See
`tier-e-resolved-evidence-allocation-20260919.json` and
`tier-e-unique-edge-allocation-breakdown-20260919.json`, and
`tier-e-unique-edge-observer-production-20260919.json`, and
`tier-e-single-observation-joiner-allocation-20260919.json`.

### Evidence dimensions and implementation matrix

Every retained artifact uses these dimensions:

```text
evidence_integrity: complete | incomplete | unverified
performance_gate: passed | failed | not_measured
policy_eligibility: false
capture_domain_validity
transport_completeness
attribution_coverage
dictionary_integrity
lifecycle_validity
runtime_overhead
```

| Contract | Implementation or fixture | Required evidence | Dimension |
|---|---|---|---|
| Collector-owned unique-edge acknowledgement | `AttributionCollector`, `UniqueEdgeGate`, BPF builder | retry and duplicate-ack tests | attribution_coverage |
| Producer lifecycle and terminal barrier | native agent, session state, marker detach fixture | terminal drain and detach artifacts | lifecycle_validity |
| Session-bound snapshot replay | `SnapshotEnvelope`, `AgentDefinitionFile`, replay ledger | v1/v2 and conflict fixtures | dictionary_integrity |
| Bounded ownership | retained-state budget and dictionary encoder | pressure and abandoned-batch artifact | transport_completeness |
| Native outcome preservation | proxy admission and native tests | return/exception/errno fixture | capture_domain_validity |
| Selected `sys_enter` boundary | Tier E BPF program | denied-attempt limitation artifact | capture_domain_validity |
| Phase-level performance | native benchmark and baseline gate | JSON baseline and warmed run | runtime_overhead |
| JDK-qualified narrowed capture profile | `VM_INIT` admission gate, `TierEKernelSmoke.semanticStackDefinitionDigest`, paired benchmark runner | clean rootful fifteen-fork full-versus-openat0 pair, complete workload-frame semantic digests, and explicit exclusions; `tier-e-capture-profile-semantic-rootful-decision-20260920.json` | `capture_domain_validity`, `attribution_coverage`, `dictionary_integrity`, `lifecycle_validity`, `runtime_overhead` |

Unimplemented hardening is marked `planned` in evidence, never `implemented`.
Tier E remains finite, fail-closed, and ineligible as policy input until the required
fixtures and durable artifacts exist.

### Split-privilege qualification and matched workload (historical evidence, 2026-09-22)

The registered-target coordinator keeps the target non-root and the collector privileged. Terminal evidence is operator-owned, session-bound, and never policy-eligible. A stale process incarnation at attach now emits a durable `STALE_PROCESS_IDENTITY` incomplete report before engine construction. A changed incarnation while a session is active emits `PROCESS_IDENTITY_REUSED` and rejects terminal artifact admission. The latter was exercised by a benchmark-only simulated incarnation change, not by forcing real host PID reuse. A producer-closed MZSE v2 artifact may arrive after target exit within the bounded terminal wait; missing, mismatched, malformed, unclosed, or symlink artifacts remain incomplete.

Subsequent [2026-09-24 disposable-VM evidence](../../evidence/tier-e-real-host-pid-reuse-20260924/README.md)
also exercised a real recycled guest-host PID with a different process start
time while the collector was deliberately paused. The resumed collector
rejected that new incarnation; this does not measure the unpaused race window.

The benchmark-only operation manifest is separate from production terminal JSON. It is atomically published after final collector resolution, contains only complete exact `openat` observations on the workload's timed `runRange` stack, and binds registration/session identity. The target independently declares operation directory FDs before admission. The saved verifier compares those manifests and keeps operation coverage distinct from whole-session evidence; unique-edge representatives are never treated as a per-operation history. No manifest is policy input.

Five rotated rootful Docker forks per mode, three warm-ups and ten measured batches, recovered every declared operation in dictionary/full-stream and inline/full-stream (2,600/2,600 each fork). Both USER_NOTIF arms matched 2,600/2,600 per fork. All Tier E short-workload terminal reports were complete. The medians in `docs/internals/evidence/tier-e-split-matched-20260922/README.md` are historical host measurements, not guaranteed application slowdowns: the baseline batch was about 0.7 ms and the 100 ms calibration target was unmet. The inline native 64 MiB bound prevents increasing this particular workload to a decision-quality duration and prevents the 75,000-operation inline 72-path discovery run from completing. Dictionary modes passed the long 72-path coverage oracle; inline modes remain incomplete there. The 25% performance gate is therefore `UNVERIFIED`, and dictionary/full-stream remains the default. Do not interpret short-run inline speed as grounds to switch defaults or weaken finite retention.

### Calibrated split-topology performance (historical evidence, 2026-09-22)

The saved `calibration_cpu_heavy` benchmark profile executes application CPU work after each exact `openat` observation. With the same 200-operation batches and 64 MiB inline budget as the syscall-dense run, the fastest baseline median was 109.7 ms and the 15-second slow-mode cap was met. In five rotated rootful Docker forks per mode, dictionary/full-stream, dictionary/unique-edge, inline/full-stream, and inline/unique-edge had paired median workload ratios to baseline of 1.09, 1.10, 1.09, and 1.14 respectively. USER_NOTIF without/with stacks had ratios of 1.53 and 1.55. These are host- and workload-specific application-batch observations, not per-boundary guarantees; see `docs/internals/evidence/tier-e-split-calibrated-20260922/README.md` for intervals, raw artifacts, and correctness denominators. Both full-stream Tier E transports and both USER_NOTIF modes accounted for every declared operation in all five forks. Dictionary remains the default: the intervals do not prove inline superiority, and inline still cannot complete the separate long 72-path workload within native retention. The release 25% phase-regression gate remains unverified without a matching prior-release baseline. Collector CPU/RSS, receipt p99, and publication phase time were not measured in this matrix.

A second independent calibrated matrix retained collector process CPU and peak RSS at the post-terminal-report/pre-shutdown boundary (`docs/internals/evidence/tier-e-split-calibrated-metrics-20260922/README.md`). All 35 forks completed and exact full-stream operation reconciliation repeated. Dictionary/full-stream collector peak RSS median was 362,952 KiB versus inline/full-stream 546,872 KiB on this fixture; CPU medians were 5.41 s and 7.37 s including setup and terminal work. Timing intervals widened across runs, so this is resource evidence, not proof of a transport-speed ranking. The earlier paragraph's collector-metric omission applies only to the first calibrated archive. Receipt p99 and publication-phase latency remain unmeasured, and no prior matching release baseline exists for the 25% regression gate.

### Same-guest long matched controls and profiler-only CPU (diagnostic evidence, 2026-09-24/25)

On one clean rootful disposable guest (guest `/proc/sys/kernel/pid_max=4194304`; normal-host PID settings untouched), a fifteen-fork seven-arm matrix ran 75,000 operations per arm — one baseline arm plus v1, v2, and hybrid profiled arms in each emission mode (full-stream and unique-edge), 105 arms in total. All 105 arms completed with the exact 72-path oracle retained in every profiled summary and terminal report, and source digest, Docker image, native agent SO, and JAR identities were frozen across every row (`input_dirty_count=0`, uniform `run-manifest.json`). Retained evidence: [`tier-e-long-matched-controls`](../../evidence/tier-e-long-matched-controls/README.md) with the raw per-arm artifacts in `tier-e-long-matched-raw.tar.zst`, the computed `decision.json`, and an independent per-member SHA-256 index.

The profiler-only incremental CPU denominator (target `ProcessHandle.totalCpuDuration`, collector `process_ticks_since_start` measured from collector start) produced `metrics_status=COMPLETE` with 15 pairs per variant and emission mode. Full-stream incremental CPU medians: v1 75.74 s, v2 74.64 s, hybrid 75.40 s; hybrid/v1 ratio 1.0137 (upper 95% 1.0327). Unique-edge: v1 74.18 s, v2 73.91 s, hybrid 74.34 s; hybrid/v1 ratio 0.9894 (upper 95% 1.0212). Combined target+collector CPU ratios were 14.4–14.9x baseline in both modes; that combined form is collector-dominated (the collector accrues over the ~62–72 s arm wall time while the baseline arm accounts only for the ~5–6 s target) and must not be read against the historical 1.25 combined-CPU gate. A truncated row set, a source/image identity drift, or a nonpositive incremental denominator each fail closed to `INCOMPLETE`/`INCONCLUSIVE` with a nonzero summarizer exit.

These guest values are diagnostic and **not directly comparable** to the historical host measurements: the short calibrated host matrices (2026-09-22), the host hybrid decision gates (combined CPU 1.285 full-stream **FAIL**, receipt-p99 fractions 2.47/1.34 **FAIL**, 2026-09-23), and the historical host 40/40 hybrid-only long correctness runs measure different fixtures and denominators. The new matrix does not replace those gates: the failed combined-CPU and receipt-p99 bounds remain failed, the operator's `REJECT_DEFAULT_PROMOTION` decision stands, hybrid stays opt-in experimental, `policy_eligibility=false`, and dictionary/full-stream remains the default. Within the new matrix itself, hybrid and v1 incremental CPU are at parity within noise in both emission modes.

### Corrected long-control CPU sample (diagnostic evidence, 2026-09-25)

The preceding long-control archive remains historical: its collector sampler combined `utime` from the first `/proc/<pid>/stat` read with `stime` from the second. The corrected sampler uses both counters from the same second read, while still checking the collector's process starttime across reads. On the same disposable guest, a new clean-source five-fork pilot (35/35 arms) preceded a fifteen-fork seven-arm decision matrix (105/105 arms, 90/90 profiled arms with 72 paths at 75,000 operations). Source/image/native/JAR identities stayed uniform across all rows; independent acceptance by the **tracked** `scripts/verify_tier_e_long_matched_controls.py` and the stricter estimator both passed. See the [separate corrected archive and checksum ledger](../../evidence/tier-e-long-matched-controls-corrected-20260925/README.md).

Corrected profiler-only incremental CPU medians (v1/v2/hybrid) are 77.17/76.18/77.35 s in full-stream and 75.07/73.85/75.61 s in unique-edge; hybrid/v1 paired medians are 1.0023 (upper 95% 1.0419) and 0.9989 (upper 95% 1.0342). These observations are at parity within noise. The old and new runs are not directly paired, so their numerical differences cannot be attributed solely to the sampling fix. Collector CPU still includes the collector's entire lifetime; the historical short-host combined-CPU and receipt-p99 gates remain failed, `REJECT_DEFAULT_PROMOTION` stands, dictionary/full-stream remains the default, and `policy_eligibility=false`.

A later review found the acceptance tooling itself too permissive: the estimator accepted cross-fork or missing identities, unexpected arms, and artifact errors, and the verifier counted arm directories without parsing their artifacts. Both tools were hardened — the estimator now rejects untrusted rows before reporting bounds, and the verifier parses every expected `arm-result.json`, oracle, CPU sample, coverage verdict, terminal report, collector sample, and summary, reconciling each against its JSONL row and binding source snapshots to the manifest. Both retained archives were revalidated with the hardened tools (full-directory and JSONL-only modes, plus mutation probes) without modifying any measurement data; see the [revalidation receipts](../../evidence/tier-e-long-matched-verifier-revalidation-20260925/README.md). Earlier acceptance receipts therefore describe JSONL consistency only, while the revalidation covers the raw arm artifacts as well.

A subsequent contract review exposed four more verifier gaps: malformed row fields could escape as Python exceptions, a missing `artifact_errors` array was treated as clean, an oracle of 72 malformed or duplicate paths was accepted, and terminal `COMPLETE` could contradict its evidence dimensions. The verifier now validates row shape before grouping/arithmetic, requires the exact 72-path workload oracle (IDs 0–71, categories, `pathNN` method, syscall 257 and 75,000-operation frequency), and requires all five terminal dimensions to be true with no failed dimensions. The [strict-contract revalidation receipts](../../evidence/tier-e-long-matched-verifier-contract-validation-20260925/README.md) record fresh full-directory PASS results for both untouched archives and explicit rejection of all eight review probes. This strengthens acceptance of the retained measurements; it does not establish a new performance gate or change `REJECT_DEFAULT_PROMOTION` or `policy_eligibility=false`.

The developer-only Kotlin tooling source set now supplies independent JSONL/full-directory acceptance, paired deterministic bootstrap estimation, source fingerprinting, per-arm row normalization, and CPU/coverage sampling checks as Gradle-invoked tools. Kotlin tests compare both retained decisions' per-emission medians and confidence bounds, and the Kotlin source fingerprint matched the Python digest and per-file inventory on the current checkout. A rootful 72-path coverage fixture and one explicit seven-arm, 75,000-operation fork completed with Kotlin helpers; the [source-dirty developer smoke archive](../../evidence/tier-e-kotlin-tooling-smoke-20260925/README.md) is **not** a 15-pair decision. Pacing alone imposes 75,000 × 800 µs = 60 seconds of workload wall time per arm; caching binaries, Gradle outputs, and image layers cannot remove that measurement floor. Long matrices remain an explicit `:profiler:tierELongMatchedBenchmark` task outside `build`, while historical Python/Node tooling remains available for still-unmigrated compatibility callers. None of this changes policy eligibility or the rejected promotion decision.

For offline reproduction, run `./gradlew :profiler:tierEVerifyArtifacts -PtierEArtifacts=<extracted-decision-dir>` (no container endpoint), or `./gradlew :profiler:tierELongMatchedDecision -PtierEJsonl=<fork-results.jsonl> -PtierEDecisionOutput=<scratch-decision.json>`. The regular `:profiler:test` task runs pure Kotlin contract tests. Short endpoint-gated tests run via `:profiler:rootfulContainerTest` every invocation and are also dependencies of `:profiler:integrationTest`; absent rootful endpoints produce a JUnit skip. Never put `tierELongMatchedBenchmark` under the default build/check tasks.

The active long-matched row, CPU, source-fingerprint, coverage, and estimator scripts now call Kotlin tooling. Their previous four Node regression suites have Kotlin JUnit coverage. `pytest scripts/tests` discovers only the three still-active operational/fingerprint tests; the historical 75-case Python verifier suite remains runnable by explicitly naming its test file, preserving immutable evidence reproduction commands. The remaining 28 Node tests belong to other currently active Tier E protocol/transport tools and are not discarded before their callers migrate. This is a compatibility transition, not a weakening of kernel or policy evidence.

The [fault-parity and short-rootful receipts](../../evidence/tier-e-kotlin-fault-and-ownership-20260925/README.md) compare the Kotlin verdict against all 30 retained ring-drop arms without changing the historical archive. A fresh 72-path rootful fault fixture also recovered 72 exact edges with coverage `PASS` and terminal `INCOMPLETE`; this is diagnostic coverage only, not a performance or promotion decision.

The [typed-configuration and active-controller migration](tier-e-testing-migration.md)
is in progress: the short rootful fixture resolves a versioned JSON profile,
and several active protocol/verdict, fingerprint, and fork-parser callers now
invoke Kotlin. Its Bash fixture and benchmark matrix controllers and some
Node matrix analyses remain substantive and active. This tooling transition
does not revise any archived measurements or the rejected default promotion.

### Private failed-load diagnostic evidence (2026-11-04)

The opt-in missing-open discriminator retains one failed `BPF_PROG_LOAD` at
`/fixture/evidence/prog-load-failure.diag`; ordinary operation is unchanged. Enabled
loads are capped at 1,024 submitted instruction slots before encoding/syscall. The
same call uses a zero-filled 144-byte attr with unsigned `log_true_size` at 140
and requests `BPF_LOG_STATS` (4) without verbose instruction logging;
ordinary requests remain 104 bytes, level 1, 65,536-byte log buffer, identical
instructions and map ordering. There is no native retry, new downcall, or
success-path publication. A successful real FD is adopted immediately.
Failure evidence is copied synchronously while the confined request arena lives;
no segment escapes. The original immutable native failure is constructed first.
Ordinary evidence failures are suppressed; an identical fatal `Error` wins via
`CleanupFailures.merge`, including channel-close and prior-FD rollback failures.

Cycle 001's marker load submitted 398 slots at level 1 and failed with ENOSPC:
the kernel reported 307,202 required log bytes against 65,536 supplied, while
the first NUL was at 104 and the retained text contained final stats only. Stats-only
logging reduces requested verbosity; a fresh kernel run must establish whether the
load succeeds or exposes another error. This evidence does not establish the
historical missing-open cause or rule out a masked verifier error.

The private MZPL v1 image is little-endian metadata, followed by exact native-order,
map-FD-resolved submitted instructions and the first 32,768 raw supplied-buffer
bytes (not necessarily the beginning of the kernel's rotating transcript). The
fixed metadata region is 2,048 bytes; unused bytes are zero. Offsets/widths:

| Offset | Encoding / meaning |
|---|---|
| 0/4/8/12 | u32 magic `0x4c505a4d`, version 1, metadata bytes 2048, program bytes |
| 16/24/28 | u64 installation, u32 target TGID/session epoch |
| 32/36/40/44 | u32 load ordinal/type/errno/capacity classification |
| 48/56/64/72 | i64 raw result, u64 returned unsigned true size/log capacity/first NUL offset (all-ones = absent) |
| 80/84/88/92 | u32 retained prefix length, prefix-shortened flag (always 1), native byte order (1 little/2 big), input log level/flags |
| 96/100/104/108 | u32 program flags/instruction count/positive-size availability/NUL-termination flag |
| 128/160/192 | raw SHA-256 digests (32 bytes each): program/full supplied log buffer/retained prefix |
| 256/272/336 | fixed ASCII program name[16], backend[64], sanitized bounded verifier summary[96] |
| 2048 | program bytes (at most 8192), then retained raw prefix (32768) |

Capacity classification is 0 UNKNOWN, 1 SUFFICIENT, 2 INSUFFICIENT, 3 SATURATED,
4 MALFORMED. Zero returned size means unknown/unsupported/early-exit, never
complete-empty. A positive size at most capacity and at least NUL offset + 1,
without EFAULT, supports capacity sufficiency **at requested verbosity only**.
Greater size establishes insufficiency; UINT_MAX is saturated, not exact.
Unterminated, contradictory or EFAULT output is malformed. Prefix-shortened,
missing or partial evidence is always incomplete for causal/negative claims.
Historical verifier `processed 4001 insns` is not a submitted instruction count.

The 6,291,456-byte cap covers **incremental diagnostic storage**, not whole-JVM
RSS/provider objects or inherited ordinary request working memory. Existing base
6,226,456 plus exactly 44,072 = **6,270,528**: retained program 8,192 + raw prefix
32,768 + metadata 2,048 + owned streaming/hash/summary scratch 1,024 + extra attr
40. The existing 65,536-byte bookkeeping reserve is unchanged, with no phase
sharing assumption about target unload. Map payload is 3,670,144; actual map
allocation may exceed payload by at most **20,928**, hence maximum **3,691,072**.
READY and STATUS use this same ledger and the consumer rejects stale accounting.
The capture-yield host repair retains fixed65,536 16-byte slots and one overlapping
output vector (maximum1,048,600 bytes), with two bounded RMW reservations and
release/acquire commits. Its Linux premise is one non-reentrant recorder call per
positive signed-int TID, no asynchronous callback/signal reentry: at most65,536 +
INT_MAX stale reservations, below2^32. UINT64_MAX in `capture-yield-dropped` is now
a sticky non-exact positive-loss sentinel for full/closed rejection, not an exact
contention count. Zero still means no observed loss; qualification still requires
the exact zero-drop success substring and complete closed unique-ID joins.
CLOSED serializes a finite cut and latches all terminal attempts, including failed
ones; missing commit/loss/I/O/close/rename failure cannot publish success or retry
cleanly. Slots remain owned through failure and late producer completion. A
successful publication is not producer quiescence; active DSO unload is unsupported.
Host measurements retain slot/output/stream/native-FILE allocation sizes and grow
object usable allocation by16. Removed global objects total48, but actual `.bss`
shrinks only32 after compiler padding. Actual production unload-frame bound is
unchanged (writer inlined), so measured net delta is -16; the forced standalone
measurement-writer frame is not a production frame. This preserves the base and full map-excess margin
above without phase sharing; it is not target storage/lowering qualification.
Separately disclosed request native payload is at most **73,876** = log 65,536 +
program 8,192 + attr 144 + license 4; this is not an all-in object/RSS claim.

The artifact cap is **43,008** = 2,048 + 8,192 + 32,768. Program/log arrays and
whole-log Strings are never mirrored on this path. Hashing uses byte-at-a-time
updates; the one 256-byte native streaming scratch, three 32-byte digest results
and bounded 96-character summary/builder payload fit the separate 1,024 allowance
(provider/JVM object internals are not that ledger). The 0600 CREATE_NEW/NOFOLLOW
temporary is progress-checked, forced and hard-linked in the same directory
without replacement. Only the owned temporary is unlinked after publication;
partial failures retain it. Final and temporary success aliases share one inode;
existing final/temp collisions prohibit reinstall accumulation. The shared
exporter applies 43,008 to both names, retains raw partial bytes, and never calls
a failed-load attempt complete. No new policy eligibility or kernel cause is
established by host tests or a later clean instrumented arm.

### Private mapped-file fingerprint identity (2026-11-04)

The private preREADY diagnostic fingerprints the owned target's agent and libjvm
via `/proc/<pid>/map_files/<start>-<end>`. Raw maps device numbers and filesystem
stat device numbers are distinct identity domains on Btrfs: retained cycle002
reported maps device `0:34` versus stat device `0:50` for the same agent inode.
The retained owned probe confirmed that the opened mapped object and target-root
path have equal fstat device/inode identities and SHA-256. That evidence diagnoses
the readiness comparison, not the historical missing-open cause.

The extracted private test resource opens both objects for every selected range,
requires regular files, compares their fstat device/inode identities and the maps
inode, and hashes each file once from the checked mapped descriptor while owned.
All ranges must match that file identity. Raw maps rows and descriptor identities
are retained separately; maps device is never compared to stat device. This is
not a filesystem-name exception, inode/path/hash-only acceptance, or permission
fallback. The required proc magic link does not authorize general symlink
acceptance. Missing/replaced mappings and open/stat/read/hash failures abort
readiness with path/range and available identities; descriptors close on failure.
The resource joins the READY source hash inventory. Other fingerprints, checked
process identities and READY-before-ARM-before-first-gate ordering are unchanged.
Host regressions do not qualify cycle003: independent review, a fresh unchanged
20+20 diagnostic and the controller's full gate remain pending. A4 remains FAILED
and A3 unresolved.

### Private LSM fingerprint availability (2026-11-04)

The host reads `/sys/kernel/security/lsm` and passes its actual active inventory
to the private collector fingerprint resource; the existing host-PID namespace
proof binds it to the same kernel. The resource requires a nonempty, unique,
well-formed module list and attempts each owned process's `attr/current` read.
A nonempty label is recorded as observed. Only EINVAL with every active module
in `capability,landlock,lockdown,yama,bpf` is recorded as `label=UNAVAILABLE`,
`errno=22`, together with role, path, host source and inventory. Permission
errors, other failures, empty labels and EINVAL with unknown or label-providing
modules fail readiness. This describes interface availability, not the absence
of LSM enforcement, Landlock, or confinement. Host tests alone do not qualify
the pending fresh diagnostic or establish the missing-open cause.

### Private retained comparison semantics (2026-11-04)

The diagnostic compares native JNI open mode with ptrace mode only when matching
flags include `O_CREAT` or full `O_TMPFILE`; `O_DIRECTORY` alone does not use mode.
JNI read-only mode `0666` remains unmodified in MZOB. Creation mode is still
required and exact, as are pathname bytes, flags, results, identities, intervals
and shared-FD closure evidence.

Production `ambient_inactive_count` describes `FLAG_INACTIVE_INVOCATION`, not all
`NO_ACTIVE_INVOCATION` events. The private classifier checks numeric flags and
resolution consistency, and reconciles this count against complete same-session,
same-target `MAIN_INACTIVE` receipts. `MAIN_NO_STORAGE` is a separate submitted
reason; `MAIN_CAPTURE_DISABLED` is not submitted. Total event, terminal, loss,
dictionary, identity and closure checks remain mandatory. This does not impose
an all-kernel-rows/all-events equality that would erase localized missing rows.

Follow-up K selects the final unambiguous observed owned marker state before
original-call entry, considering every marker stage and invocation on the bridged
host TID, not one matching SET per native publication. The supporting SET must
have committed, known session/target/helper/flag fields, nonzero sequence and
generation, and matching raw/current invocation. Repeated matching SETs require
strictly increasing sequences and coherent generation; equal-time ambiguity is
rejected. The exact final sequence/generation feeds existing main/rejection
checks. Any marker during the native call interval is conservatively unsupported,
even if apparently restored. Complete observers remain necessary for absence;
a localized missing-main result points to the actual final marker ordinal while
all repeated records stay retained. Positive input/result joins survive later
certification failures. No general restoration semantics or execution count is
inferred from these observations.

Actual offline replay of immutable cycle005 through the shared Kotlin
decoder/classifier returns **INCONCLUSIVE** instrumented baseline with all **40**
native/oracle input/result matches, no missing/ambiguous IDs or reasons, 62 complete
MZOB calls and 20,882 complete MZBD records. Production has 14,922 events: 308
resolved, 12,567 no-storage and 2,047 inactive; ambient is 2,047. Each cold call's
eight SETs culminate in the exact state seen by its main open without an
intervening transition. This does not normalize records or prove eight native
publications. Per-CPU attachment fanout is a separate, unimplemented,
source/kernel-qualified investigation, not a demonstrated missing-open or
performance cause. The original cycle005 **INCOMPLETE** outcome and artifacts
remain unchanged. These are diagnostic consumer repairs, not full qualification:
A4 remains FAILED, A3 unresolved; independent review, fresh cycle006 and the
controller's final full gate remain pending.

### Current availability — 2026-11-16

The operator approved retiring the consumed one-shot A4 LIVE acquisition path and its two dedicated Python resources. The `:profiler:tierEMissingOpenDiagnostic` entry point is unavailable after this scoped retirement; the separate `:profiler:tierEA4Replay` path and shared replay/provenance support remain. Retained diagnostic packets, historical source records, native safeguards, and the ordinary installed fixture with its original 20+20 checks remain unchanged. This does not qualify or complete G4; A4 remains failed and A3 unresolved. See [issue 20261116-072155-079](../../backlog/issue-20261116-072155-079-retire-consumed-tier-e-a4-one-shot-live-diagnostic.md).
