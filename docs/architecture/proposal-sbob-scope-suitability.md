---
status: proposal
owner_packages: ["dev.mazewall.sbob.schema", "dev.mazewall.sbob.core", "dev.mazewall.sbob.cli", "dev.mazewall.sbob.gradle"]
last_verified: 2026-12-25
---

# SBoB Scope Suitability & Boundary Advisor — Design Specification

* **Document ID:** `docs/architecture/proposal-sbob-scope-suitability.md`
* **Status:** Approved
* **Related Specs & ADRs:** [proposal-sbob-static-generator.md](proposal-sbob-static-generator.md), [security-model.md](security-model.md), [ADR-003 (Loom Virtual Thread Prohibition)](../decisions/ADR-003-loom-virtual-thread-prohibition.md), [ADR-007 (Library Capability Summaries Over Bytecode Heuristics)](../decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md)
* **Touched Modules:** `:sbob:schema`, `:sbob:core`, `:sbob:cli`, `:sbob:gradle-plugin`

---

## 1. Intent & Why

Developers trying to sandbox individual methods or beans with `@SbobScope` (thread-scoped Linux Landlock + Seccomp enclaves via `ContainedThreadEnclaveExecutor`) run into a structural mismatch between object-oriented dependency-injection boundaries and OS kernel task boundaries:

1. **Irreversible thread confinement forces a thread hop:** Linux `seccomp(2)` and `landlock_restrict_self(2)` cannot be popped when a method returns, and installing them on a `VirtualThread` permanently taints its shared carrier thread (ADR-003). Every in-process `@SbobScope` call must hop to a fresh platform thread.
2. **Thread hops break caller-bound state:** Active `@Transactional` JDBC/JPA sessions, `SecurityContextHolder`, request scopes, and MDC live in caller `ThreadLocal`s that do not cross to a fresh enclave thread.
3. **Async work and connection pools escape or bypass thread filters:** Methods returning `CompletableFuture` / reactive `Publisher` (`Mono`/`Flux`) or dispatching to `Executor` pools run their actual OS syscalls on shared daemon threads outside the enclave. Methods borrowing from a `DataSource` (HikariCP) or pooled `HttpClient` reuse already-open socket FDs that `openat`/`connect` filters do not revoke.
4. **Cross-cutting calls obscure simple wins:** A method that is 99% pure in-memory parsing often retains file-write permission solely because of a single inline `Logger.info(...)` call.

Instead of auto-ranking thousands of unannotated methods with fragile heuristics (which violates ADR-006 and encourages blind copy-pasting), **the developer chooses which class, method, package, or library JAR to examine**, and `sbob` provides **deterministic, framework-free bytecode facts in plain developer English**, backed by a **fail-closed `@SbobScope` build guardrail** wherever a thread sandbox would silently lie.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Targeted plain-English boundary inspection (`explain --target`):**
   - Extend `sbob explain` and Gradle `explainSbob` with repeatable target selectors (`Class#method`, `Class`, `pkg.*`, `pkg.**`, `jar:<glob>`).
   - When `--target` is omitted, `explain` automatically evaluates all existing `@SbobScope` (`TriggerType.SBOB_SCOPE`) methods in the application. When `--target` is supplied, `explain` evaluates only the matched target methods.
2. **Descriptive, jargon-free developer output:**
   - Render each evaluated method in plain Java developer language: a clear verdict, exact OS capabilities blocked compared to the rest of the running app after startup, single-call cleanup tips (identifying a single dominating call edge whose removal drops an OS permission), and compatibility checks/errors/warnings with `SourceFile:line -> Callee` witnesses.
   - Emit machine-readable structured results under `"scopeSuitability"` in `SbobExplainReport.toJson()`.
3. **Two-tier `@SbobScope` build safety (`generate` / `seal*`):**
   - **Tier 1 — Fail closed (`ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE`, exit `15`) unless refactored or waived in `sbob-waivers.yaml`:** Enforced strictly on explicit `@SbobScope` (`TriggerType.SBOB_SCOPE`) methods during `SbobGenerator.analyze` (`generate`, `seal-jar`, `seal-classpath-dir`, `seal-native`) when thread sandboxing would create a silent security bypass:
     - `SCOPE_ASYNC_ESCAPE`: async/reactive/coroutine signature or reachable execution handoff to another thread or executor.
     - `SCOPE_LIVE_HANDLE_OR_POOL`: live OS stream/channel/socket/SQL connection passed across the method signature, or reachable connection-pool checkout inside the slice.
   - **Tier 2 — High-visibility warnings & informational tips (never fail valid builds):**
     - `CALLER_THREAD_LOCAL_READ`: reads a `ThreadLocal` that is populated elsewhere in the application (`PassA \ LocalSlice`) and never initialized/written inside `LocalSlice`.
     - `NO_EXTRA_OS_RESTRICTION`: method's post-startup effect envelope blocks zero additional OS capabilities relative to the whole app's steady-state baseline (`outcome.phaseBEffects`).
     - `CALLED_IN_LOOP`: an in-app caller invokes the method inside a bytecode backward-branch loop (highlighting per-call OS platform thread creation overhead).
     - `SHARED_HEAP_NATIVE_CODE`: local slice reaches non-JDK `ACC_NATIVE` or FFM `Linker.downcallHandle` (advising `:portals:*` or `MazewallProcess` process isolation for untrusted inputs because Linux threads share heap memory under `CLONE_VM`).

### Non-Goals
- Whole-application heuristic ranking or "top N beans to isolate" auto-discovery when no `--target` and no `@SbobScope` exist.
- Parsing Spring, Micronaut, Quarkus, Jakarta EE, or Hibernate annotations (`@Transactional`, `@Service`, `@Async`, `@Repository`) inside `:sbob:core`.
- Dynamic call-rate (RPS) measurement inside static `explain` (runtime trace analysis stays in `reconcile`).

### Anti-Goals
- Exposing raw Mazewall/kernel acronyms (`Stage K1`, `Pass B`, `CLONE_VM`, `POOLED_FD_BORROWER`, raw `JVM_EFFECT_*` identifiers without plain-English descriptions) as the primary human-facing text.
- Breaking valid builds on internal parser scratch caches (such as Jackson's `BufferRecycler` `ThreadLocal`), SLF4J `MDC`, immutable path descriptors (`java.nio.file.Path`, `java.io.File`, `URI`, `URL`), single-purpose `@SbobScope` apps (`BinaryDriverWaiverTest`), or framework-adapter-contributed `WEB_ENDPOINT` / `AI_TOOL` / `MESSAGE_LISTENER` roots.
- Crashing `sbob explain` / `explainSbob` with exit `15` when a developer runs `explain` specifically to diagnose an unwaived Tier 1 error on an `@SbobScope` method.

---

## 3. Constraints

- **Framework-free core:** `:sbob:core`, `:sbob:schema`, and `:sbob:cli` must inspect only standard JVM classfile structures (`java.lang.classfile`), JDK/Reactive-Streams supertypes in `HierarchyIndex` / `JdkRuntimeIndex`, and universal `:sbob:annotations`.
- **Schema & ABI stability (*engineering call*):** `SbobJvmProfile.SCHEMA_VERSION` remains `"1.7.0"` (`sbob-jvm.yaml` structure is unchanged; `EscapeKind` adds two enum constants for `sbob-waivers.yaml`). Checked-in Kotlin ABI dumps (`schema.api`, `core.api`, `gradle-plugin.api`) are updated via `updateKotlinAbi`, keeping default parameter values on existing public functions/constructors so source callers remain unbroken.
- **Deterministic output:** All target lists, findings, witness chains, and dominator tips must be sorted deterministically (`owner#name(desc)ret`, ordinal/severity, line number, callee).

---

## 4. Approaches Considered

1. **Approach 1 (Selected): Shared `ScopeSuitabilityAnalyzer` wired into `explain --target` and `@SbobScope` build gate.**
   - Pre-indexes whole-app `ThreadLocal` writers and loop call-sites once over Pass A, then reuses `RtaCallGraphEngine.sliceLocalSubgraphDetailed` (with local slice `callEdges` and Phase-0 skip sets) for each target or `@SbobScope` method. Exposes inspection via `sbob explain --target` / `./gradlew explainSbob -Psbob.target=...` and build enforcement via `ScopedEntrypointAnalyzer`.
   - *Trade-off:* Zero CLI/Gradle task sprawl, single RTA pass for both App X-Ray and target inspection, and guaranteed semantic parity with post-startup `@SbobScope` slicing; runs one local slice per matched target method (fast for targeted class/package/JAR queries).
2. **Approach 2 (Rejected): Separate `sbob check-scope` CLI subcommand and `checkSbobScope` Gradle task.**
   - *Trade-off:* Leaves `SbobExplainReport` untouched, at the cost of adding a 15th CLI command, extra Gradle task/extension surface, and duplicate full-RTA executions when auditing an app.
3. **Approach 3 (Rejected): Whole-graph Tarjan SCC bottom-up propagation across every method in the archive.**
   - *Trade-off:* `O(V + E)` even for `com.**` wildcards matching thousands of methods, but complex to keep bit-for-bit aligned with `sliceLocalSubgraphDetailed`'s post-startup `<clinit>` and Phase-0 exclusion rules (`ScopedAiToolTest`).

---

## 5. Detailed Design

### 5.1 Waiver Contract (`:sbob:schema` — *engineering call*)

Extend `dev.mazewall.sbob.schema.EscapeKind`:
- `SCOPE_ASYNC_ESCAPE`
- `SCOPE_LIVE_HANDLE_OR_POOL`

Validation and matching rules in `SbobWaivers.WaiverEntry` and `:sbob:core`:
- **Exact `@SbobScope` entrypoint caller:** `caller` must be an exact method signature (`owner#name(desc)ret`) matching the `@SbobScope` method itself (never a wildcard, and never an inner library helper such as `DataSourceUtils#doGetConnection`, preventing a single waiver from silently disarming the guardrail across unrelated `@SbobScope` methods).
- **Field constraints:** `SbobWaivers.WaiverEntry` rejects non-empty `allowedTargets` or non-null `phase0PreInitClass` when `escapeKind` is `SCOPE_ASYNC_ESCAPE` or `SCOPE_LIVE_HANDLE_OR_POOL` (`ExitCode.ERR_INVALID_CONFIGURATION`).
- **Effect union & audit:** Any `declaredEffects` (or `steadyStateEffects` when present) on a matched `SCOPE_*` waiver union into that `ScopedEntrypoint`'s `handlerEffects` (and into `processEffects` / steady-state effects if not already present). Applied `SCOPE_*` waivers are recorded in `audit.appliedWaivers` (with expiry enforced against `referenceDateUtc`); unused non-expired `SCOPE_*` waivers remain non-fatal and omitted from `audit.appliedWaivers`, matching existing `EscapeKind` behavior.

### 5.2 Local Slice Upgrades in `RtaCallGraphEngine` (*engineering call*)

Upgrade `RtaCallGraphEngine.sliceLocalSubgraphDetailed` so suitability slicing and `ScopedEntrypointAnalyzer` share exact post-startup semantics:
1. **Inherit Pass B Phase-0 exclusions:** Pass `phase0SplitClasses` and `phase0ClinitSkipClasses` computed in `RtaCallGraphEngine.analyze` into `sliceLocalSubgraphDetailed` so startup-only JNI loaders (`SQLiteJDBCLoader`, `DriverLoader`) and Phase-0 `<clinit>`s (`NetUtil.<clinit>`) do not leak startup-only `PROCESS_EXEC` / `NATIVE_LIB_LOAD` effects into steady-state `@SbobScope` slices.
2. **Root method hierarchy & virtual dispatch:** When seeding `entrypoint` in `sliceLocalSubgraphDetailed`, resolve inherited implementations via `hierarchy.resolveMethodHierarchy` and, if the target method is non-static, non-private, and non-`<init>`/`<clinit>`, also dispatch virtually across `processInstantiated` subtypes (`hierarchy.subtypesOf(entrypoint.owner)`). This ensures `--target` on an interface or abstract/base class method produces the true runtime slice instead of an empty 0-effect graph.
3. **Optional local call-edge capture:** Support `recordLocalCallEdges = true` on `sliceLocalSubgraphDetailed` so `ScopeSuitabilityAnalyzer` receives `(visitedMethods, callEdges, methodEffects, rawSinkSites, witnessParents, nativeMethods, escapeFindings)` for the local slice without re-walking bytecode.

### 5.3 Universal Bytecode Signals in `ScopeSuitabilityAnalyzer`

#### Whole-App Pre-Index (computed once per `DetailedAnalysis`)
Walk reachable `passA.visitedMethods` once to build:
1. **`ThreadLocal` writer index:** Track `ThreadLocalKey`s initialized or mutated via `ThreadLocal#set`, `ThreadLocal#withInitial`, or `ThreadLocal#initialValue` overrides:
   - Primary key: static field `(fieldOwner, fieldName)` when the receiver of `get()`/`set()`/`remove()` is loaded by an immediately preceding `GETSTATIC` (or `PUTSTATIC` after `new`/`withInitial`) in the same basic block.
   - Fallback key: concrete `ThreadLocal` subclass internal name (when distinct from `java/lang/ThreadLocal` and `java/lang/InheritableThreadLocal`), or enclosing class internal name for instance fields.
2. **Backward-branch loop callsite index:** For each reachable app method (`caller.owner in universe.appClassNames`), scan instruction offsets (`bci`). Any branch instruction (`GOTO`, `IF*`, table/lookup switch) jumping to target `bci_target < bci_branch` defines a natural backward loop span `[bci_target, bci_branch]`. Record every `InvokeInstruction` inside any loop span as `LoopCallSite(caller, lineNumber, targetOwner, targetName, targetDesc)` (resolved against virtual targets in `passA.callEdges`).
3. **Incoming cross-JAR library entry index:** From `passA.callEdges`, map each library JAR basename (`classToLibraryJar[callee.owner]`) to all `callee` methods invoked by at least one `caller` outside that same library JAR (`classToLibraryJar[caller.owner] != jarName`).

#### Per-Target Hazard & Benefit Rules
Given target method `m`, its `LocalSlice(m)`, and post-startup process baseline `phaseBEffects`:

1. **`SCOPE_ASYNC_ESCAPE` (Tier 1 Error):**
   - **Signature:** Return type (checked via `hierarchy.supertypesPlusSelf` + `jdkIndex`) is assignable to `java/util/concurrent/Future`, `java/util/concurrent/CompletionStage`, `java/util/concurrent/Flow$Publisher`, or `org/reactivestreams/Publisher`; OR last parameter descriptor is `Lkotlin/coroutines/Continuation;` (Kotlin `suspend`).
   - **Subgraph handoff:** Any callsite in `LocalSlice(m)` (outside `dev/mazewall/sbob/**`) invokes:
     - `java/lang/Thread#start`, `java/lang/Thread#startVirtualThread`, `java/lang/Thread$Builder#start`, `java/lang/Thread$Builder$OfPlatform#start`, `java/lang/Thread$Builder$OfVirtual#start`
     - `java/util/concurrent/Executor#execute`, `ExecutorService#submit`/`invokeAll`/`invokeAny`, `ScheduledExecutorService#schedule*`, `ForkJoinPool#execute`/`submit`/`invoke`/`externalPush`, `ForkJoinTask#fork`
     - `java/util/concurrent/CompletableFuture#runAsync`/`supplyAsync` or instance `*Async` continuation methods.
2. **`SCOPE_LIVE_HANDLE_OR_POOL` (Tier 1 Error):**
   - **Signature (*engineering call*):** Inspect erased parameter/return types, generic `Signature` attribute class type arguments (e.g., `Optional<InputStream>`, `List<Connection>`), and 1-level component types of any Java `record` parameter/return class. Flag any type assignable to:
     - `java/io/InputStream`, `java/io/OutputStream`, `java/io/Reader`, `java/io/Writer`, `java/io/RandomAccessFile`, `java/io/FileDescriptor` — **except** concrete in-memory classes `java/io/ByteArrayInputStream`, `java/io/ByteArrayOutputStream`, `java/io/StringReader`, `java/io/StringWriter`, `java/io/CharArrayReader`, `java/io/CharArrayWriter`
     - `java/nio/channels/Channel`
     - `java/net/Socket`, `java/net/ServerSocket`, `java/net/DatagramSocket`
     - `java/sql/Connection`, `java/sql/Statement`, `java/sql/ResultSet`, `javax/sql/DataSource`, `javax/sql/PooledConnection`
     - *(Immutable path/address descriptors such as `java/nio/file/Path`, `java/io/File`, `java/net/URI`, `java/net/URL`, `String`, primitives, value arrays, `UUID`, and `java.time.*` are permitted.)*
   - **Subgraph pool checkout:** Any callsite in `LocalSlice(m)` invokes `javax/sql/DataSource#getConnection`, `javax/sql/ConnectionPoolDataSource#getPooledConnection`, `javax/sql/XADataSource#getXAConnection`, or `java/net/http/HttpClient#send`/`sendAsync`.
3. **`CALLER_THREAD_LOCAL_READ` (Tier 2 Warning):**
   - `LocalSlice(m)` executes `ThreadLocal#get` on a `ThreadLocalKey` that has **zero** writers (`set`/`withInitial`/`initialValue`) inside `LocalSlice(m)` (whether populated in `PassA \ LocalSlice(m)` or externally). Internal scratch caches whose `ThreadLocalKey` also has a writer inside `LocalSlice(m)` (e.g., Jackson `BufferRecycler`) pass cleanly.
4. **`NO_EXTRA_OS_RESTRICTION` (Tier 2 Info/Warning):**
   - `(phaseBEffects - localSlice.effects)` is empty (meaning isolating `m` blocks zero steady-state OS permissions beyond what the running application already blocks process-wide).
5. **`CALLED_IN_LOOP` (Tier 2 Warning):**
   - `m` is targeted by one or more `LoopCallSite`s in reachable application classes.
6. **`SHARED_HEAP_NATIVE_CODE` (Tier 2 Warning):**
   - `LocalSlice(m)` contains non-JDK `ACC_NATIVE` methods (`localSlice.nativeMethods`) or `FFI_DOWNCALL` escapes.
7. **Single-Call Cleanup Tip (Dominator Cut over `LocalSlice(m)`):**
   - Compute node/callsite dominators rooted at `m` over `LocalSlice(m)`'s directed graph. For each retained `JvmEffect` `fx` in `localSlice.effects`, if all emitters of `fx` in `LocalSlice(m)` are dominated by a single outgoing callsite `(caller, line, callee)` inside an application class (`caller.owner in universe.appClassNames`), emit a cleanup tip naming `SourceFile:line -> callee` and noting whether removing/hoisting that call makes `m` completely OS-free (`0` OS effects) or drops `fx`.

### 5.4 Target Selector Resolution (*engineering call*)

`--target <selector>` accepts `.` or `/` package separators:
- **`Class#method(desc)ret` or `Class#method`:** Resolves against `HierarchyIndex` (including unreached compiled methods in `universe`, adding an `[INFO]` note when the method is not currently reachable from `main()`).
- **`Class`:** Resolves non-synthetic, non-bridge declared methods on `Class` (excluding `<init>`, `<clinit>`, `equals`, `hashCode`, `toString`, `lambda$*`, `access$*`, `$default`). Prefers methods reachable in `passA.visitedMethods`; if the class itself is unreached in `passA`, inspects its declared eligible methods with an `[INFO]` unreached note so developers can check newly written classes before wiring them in.
- **`pkg.*` (direct package) and `pkg.**` (package tree):** Filters strictly to classes/methods reachable in `passA.visitedMethods` (applying the same boilerplate-method exclusions) to avoid dead-code noise.
- **`jar:<glob>`:** Matches `classToLibraryJar` JAR basenames using `*`/`?` globbing and evaluates the cross-JAR entry methods from Section 5.3. If `classToLibraryJar` is empty (e.g., a shaded Fat JAR), fails closed with `ExitCode.ERR_INVALID_CONFIGURATION` (`10`) explaining that shaded archives have no nested JAR boundaries and suggesting `--target <pkg.**>`.
- Any selector matching zero methods fails closed with `ExitCode.ERR_INVALID_CONFIGURATION` (`10`).

### 5.5 `explain` vs. `analyze` Execution & Plain-English Formatting (*engineering call*)

- **`SbobGenerator.analyze` (`generate`, `seal-jar`, `seal-classpath-dir`, `seal-native`):**
  - `ScopedEntrypointAnalyzer` evaluates every reachable `TriggerType.SBOB_SCOPE` candidate.
  - Unwaived Tier 1 errors throw `SbobFailureException(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, message, witnessChain)` with a plain-English summary and a pointer to run `sbob explain --target <owner#name>` / `./gradlew explainSbob -Psbob.target=<owner#name>`.
  - Adapter-contributed `WEB_ENDPOINT`, `MESSAGE_LISTENER`, and `AI_TOOL` candidates are **not** failed by Tier 1 `@SbobScope` rules.
- **`SbobGenerator.explain` and `explainWithSinkSites` (`sbob explain`, `explainSbob`):**
  - Do **not** throw on unwaived Tier 1 scope-suitability errors (`enforceScopeSuitability = false` inside `analyzeDetailed` for `explain` / `sinkSites`), exiting `0` so the developer receives the full plain-English report explaining every `[ERROR]`, `[WAIVED]`, `[WARN]`, and `[INFO]`.
- **Verdict labels (plain English + JSON enum):**
  - `GOOD_CANDIDATE` -> `"GOOD CANDIDATE FOR @SbobScope (Thread Sandbox)"` (with `" — 1 easy improvement"` suffix when a single-call cleanup tip exists)
  - `BETTER_AS_PORTAL_PROCESS` -> `"CONSIDER SEPARATE PROCESS (:portals:* / MazewallProcess) — reaches native/FFI code in shared memory"` (when no Tier 1 errors exist, `SHARED_HEAP_NATIVE_CODE` fires, and value boundary holds)
  - `ALLOWED_VIA_WAIVER` -> `"ALLOWED VIA WAIVER (<waiver-ids>) — thread sandbox bypass explicitly waived"`
  - `LOW_VALUE_SCOPE` -> `"SAFE BUT NO EXTRA OS RESTRICTION — matches your whole-app post-startup sandbox"` (when zero Tier 1 errors and `NO_EXTRA_OS_RESTRICTION` holds with no single-call cleanup tip)
  - `DO_NOT_USE_SBOB_SCOPE` -> `"DO NOT USE @SbobScope (BUILD WILL FAIL) — leave under whole-app sandbox"` (whenever any unwaived Tier 1 `[ERROR]` exists)
- **CLI & Gradle surface (*engineering call*):**
  - CLI `sbob explain`: adds repeatable `--target <selector>`.
  - Gradle `explainSbob` (`ExplainSbobTask` + `SbobExtension.explainTargets: SetProperty<String>`): keeps its existing `inputJar` wiring, merges `sbob.explainTargets` with `-Psbob.target=<comma-separated>` (and `@Option(option = "target", ...)` on `ExplainSbobTask`), writes the full report to `explainReportFile`, and also prints the rendered suitability blocks to Gradle `logger.lifecycle` whenever targets (or `@SbobScope` errors/warnings) are present.

---

## 6. What Is Left to the Builder

- Internal class decomposition under `dev.mazewall.sbob.core.internal` (satisfying Detekt method-length, cyclomatic-complexity, and return-count thresholds).
- Iterative bitset or Lengauer-Tarjan dominator algorithm over `LocalSlice` (`V_slice`, `E_slice`) for single-call cleanup attribution.
- Exact plain-English phrasing table mapping each `JvmEffect` (e.g., `JVM_EFFECT_FS_READ` -> `"reading files from disk"`, `JVM_EFFECT_NET_CONNECT_TCP` -> `"outbound TCP network connections"`, `JVM_EFFECT_FS_WRITE_MUTATE` -> `"writing or modifying files on disk"`, `JVM_EFFECT_PROCESS_EXEC` -> `"spawning child OS processes"`).
- Comprehensive unit, CLI, and Gradle plugin tests covering clean parsers, 1-call logger blockers, Jackson-style internal `ThreadLocal` caches vs. caller-only `SecurityContext` `ThreadLocal`s, `CompletableFuture` / `Publisher` / `Executor` escapes, `DataSource` / `InputStream` vs. `Path` / `ByteArrayInputStream`, `jar:<glob>`, interface targets, and `SCOPE_*` waivers.
