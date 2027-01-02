# Testing with Mazewall

This guide covers dev/test-only cooperative OS-boundary verification with `:kernelhound` (`dev.mazewall:kernelhound`; core Layer 1/2 APIs are graduated with no `@OptIn`, while optional `SbobKernelHound` and `PortalKernelHound` bridges carry `@MazewallExperimental` and `@ApiStatus.Experimental`) on **Linux `x86_64`** and **JDK 25+**. Artifacts are currently built and staged locally (see [local snapshot installation](../../GETTING_STARTED.md#installation); Maven Central is not yet published), Linux `aarch64` is not yet CI-qualified, and `--enable-native-access` is currently explicit.

For design specs, liveness proofs, and runnable tour sources, see [proposal-testing-profiler.md](../architecture/proposal-testing-profiler.md), [scoped-sbob-profiling.md](../architecture/scoped-sbob-profiling.md), and [demos/README.md](../../demos/README.md).

> **Cooperative test sensor — not an ACE boundary:** `ScopedProfiler` and `KernelHound` verify cooperative code paths in tests and CI. They are **not** a production arbitrary-code-execution boundary; use `:enforcer` (`ProcessLockdown` / Landlock) or `:portals` for runtime containment ([security-model.md](../architecture/security-model.md)).

## Choosing Layer 1 (`ScopedProfiler`) vs Layer 2 (`KernelHound`)

| Dimension | Layer 1: `ScopedProfiler` | Layer 2: `KernelHound` |
| --- | --- | --- |
| **Mechanism** | `/proc/self/fd` + `SO_COOKIE` + 216-byte `TCP_INFO` byte conservation (optional `jdk.jfr` on transfer) | Install-once Two-Step `TSYNC` `seccomp_unotify` + out-of-process `TestSupervisorDaemonMain --fd3` daemon (pre-exec read-only Landlock ABI v1+ over inherited FD 3) |
| **Docker/K8s `RuntimeDefault`** | **Compatible** (zero `seccomp(2)` / `ptrace(2)` / `process_vm_readv`) | **Typically blocked in unprivileged containers** (modern Docker `moby`, `containerd >= 1.6`, and CRI-O/Podman defaults allow `seccomp(2)`, `landlock_*`, and `close_range`; separately, `KernelHound` in unprivileged containers can be blocked by `CAP_SYS_PTRACE`-gated `process_vm_readv`, outer `USER_NOTIF` `EBUSY` on `NEW_LISTENER`, or hardened K8s profiles) |
| **Overhead** | Microseconds per window; zero JFR temp dumps on clean zero-delta scopes | One-time daemon + filter install per JVM fork; idle notifications fast-path `CONTINUE` |
| **Bug classes caught** | Mid-TX HTTP/gRPC leaks, cache-miss TCP regressions, `REQUIRES_NEW` 2nd-socket checkouts, pre-existing `io_uring` FDs | External network/DNS/disk leaks, DB roundtrip/byte/socket budgets, FD leaks, cross-thread FD sharing, orphaned async I/O, JNI/FFM carrier/event-loop blocking, deterministic I/O races, native `futex` contention, deterministic syscall fault injection |
| **Non-Linux behavior** | Guard with `ScopedProfiler.isSupported()` | Configurable via `OnUnsupportedPlatform` (default `SKIP_NON_LINUX_FAIL_LINUX`) |

## Honest Comparison vs JVM Testing Tools

Mazewall inspects Linux syscalls and kernel socket state, complementing pure-JVM tools rather than replacing them:

| Tool | Mechanism | Where It Wins | Blind Spots / Limits |
| --- | --- | --- | --- |
| **Mazewall Layer 1 (`ScopedProfiler`)** | Kernel `TCP_INFO` + `SO_COOKIE` | Container-safe (`RuntimeDefault`) TCP egress & 2nd-socket proofs across JDK and JNI/FFM clients | Linux only; no UDP, `AF_UNIX`, disk, or post-scope async |
| **Mazewall Layer 2 (`KernelHound`)** | `seccomp_unotify` + BPF `futex` filter | Catches JNI/FFM disk/sleep/socket blocking, C/C++ `std::mutex` futex storms, live I/O races, FD sharing/leaks | Linux 5.13+ `x86_64` + JDK 25+; requires `SECCOMP_RET_USER_NOTIF`, `SECCOMP_FILTER_FLAG_TSYNC`, Landlock ABI v1+, and glibc `addchdir_np` |
| **BlockHound** | Bytecode hooks on JDK blocking APIs | Cross-platform (macOS/Windows/Linux); fast pure-Java non-blocking unit checks | Blind to native JNI/FFM syscalls (`RocksDB`, `sqlite-jdbc`, `usleep`) and C/C++ mutex waits |
| **Lincheck** | JVM concurrency model checker | Cross-platform; exhaustive in-memory interleaving search and linearizability proofs | Targets in-memory shared-state structures, not live kernel socket/DB I/O race windows |
| **datasource-proxy** | JDBC `DataSource` wrapper | Cross-platform; full SQL text, bind parameters, and JDBC API telemetry | Blind to non-JDBC sockets, HTTP/DNS/disk egress, native libraries, and FD leaks |
| **Byteman** | Java agent bytecode rule engine | Cross-platform; surgical pure-Java method fault injection and coordination hooks | Requires Java bytecode hook points; cannot inspect or hold opaque native syscalls |

## Setup, JVM Flags & Lifecycle

Publish local `0.1.0-SNAPSHOT` artifacts to `~/.m2/repository` from a Mazewall checkout first (Maven Central is not yet published; staging/release automation is prepared, and local snapshots remain the current install path until the first tagged release). Core `:kernelhound` publishes these five modules:

```bash
./gradlew :platform:publishToMavenLocal :enforcer:publishToMavenLocal :sbob:schema:publishToMavenLocal :profiler:publishToMavenLocal :kernelhound:publishToMavenLocal
```

Optional bridges (`SbobKernelHound` and `PortalKernelHound`) use `compileOnly` / `requires static` dependencies — publish and add these only if you call those bridges:

```bash
# Optional: for SbobKernelHound (dev.mazewall:sbob-core)
./gradlew :sbob:annotations:publishToMavenLocal :sbob:core:publishToMavenLocal
# Optional: for PortalKernelHound (dev.mazewall:portals-testing)
./gradlew :portals:runtime:publishToMavenLocal :portals:testing:publishToMavenLocal
```

Pass `--enable-native-access=ALL-UNNAMED` on the classpath or `--enable-native-access=dev.mazewall.platform` on `--module-path` (see [GETTING_STARTED.md#installation](../../GETTING_STARTED.md#installation) for Linux/JDK prerequisites).

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    testImplementation("dev.mazewall:kernelhound:0.1.0-SNAPSHOT")
    // Optional: add when calling SbobKernelHound
    testImplementation("dev.mazewall:sbob-core:0.1.0-SNAPSHOT")
    // Optional: add when calling PortalKernelHound
    testImplementation("dev.mazewall:portals-testing:0.1.0-SNAPSHOT")
}

tasks.named<Test>("test") {
    useJUnitPlatform { excludeTags("mazewall-kernel") }
}

val testSourceSet = sourceSets.named("test")
tasks.register<Test>("kernelVerifyTest") {
    testClassesDirs = testSourceSet.map { it.output.classesDirs }.get()
    classpath = testSourceSet.map { it.runtimeClasspath }.get()
    useJUnitPlatform { includeTags("mazewall-kernel") }
    jvmArgs("--enable-native-access=ALL-UNNAMED") // or dev.mazewall.platform on --module-path
    forkEvery = 1 // per-class JVM isolation; or forkEvery = 0 with KernelHound.resetToIdle() between classes
}
```

Use `OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX` (the default) to skip cleanly on macOS/Windows while failing closed on unsupported Linux hosts, or `OnUnsupportedPlatform.SKIP_ALWAYS` when running in unprivileged containers where `seccomp_unotify` / Landlock may be unavailable.

Core Layer 1 (`ScopedProfiler`) and Layer 2 (`KernelHound`) APIs require no `@OptIn`. Kotlin test projects calling the optional experimental bridges (`SbobKernelHound` or `PortalKernelHound`) can opt in with `@OptIn(MazewallExperimental::class)` (or `-opt-in=dev.mazewall.enforcer.api.MazewallExperimental`).

### Maven Surefire

Projects compiling `src/main` at Java 17 (such as Spring Boot apps) can compile `src/test` at JDK 25 with `<maven.compiler.testRelease>25</maven.compiler.testRelease>` while leaving `src/main` unchanged. On dual-JDK Linux hosts, export `JAVA_HOME` to JDK 25 before invoking `mvn`:

```xml
<properties>
  <java.version>17</java.version>
  <maven.compiler.testRelease>25</maven.compiler.testRelease>
</properties>

<dependency>
  <groupId>dev.mazewall</groupId>
  <artifactId>kernelhound</artifactId>
  <version>0.1.0-SNAPSHOT</version>
  <scope>test</scope>
</dependency>

<plugin>
  <groupId>org.apache.maven.plugins</groupId>
  <artifactId>maven-surefire-plugin</artifactId>
  <configuration>
    <argLine>--enable-native-access=ALL-UNNAMED</argLine> <!-- append @{argLine} if using JaCoCo -->
    <forkCount>1</forkCount>
    <reuseForks>false</reuseForks> <!-- per-class isolation (like Gradle forkEvery = 1); or true with KernelHound.resetToIdle() between classes -->
  </configuration>
</plugin>
```

### Lifecycle & Isolation Rules

- **Serialize concurrent tests:** Annotate profiler test classes with JUnit `@ResourceLock("mazewall-profiler")` (Layer 1 `/proc/self/fd` is JVM-wide; Layer 2 serializes active rules within a fork).
- **Install once, multiplex across `@Test` methods and classes:** `KernelHound` installs its `seccomp_unotify` filter and daemon once per JVM fork and multiplexes rules across all `@Test` methods (and across multiple test classes when calling `KernelHound.resetToIdle()` between classes, e.g., in `@AfterAll`, leaving the daemon reusable).
- **Automatic teardown (`TestProfilerTestPlanCleanupListener` & shutdown-hook fallback):** On classpath runners (Gradle, Maven, `IsolatedProcessTester`), `TestProfilerTestPlanCleanupListener` is auto-discovered via `META-INF/services/org.junit.platform.launcher.TestExecutionListener` to invoke shutdown at `testPlanExecutionFinished` before suite leak listeners run; on `--module-path` named modules (no JPMS `provides` declaration) and non-JUnit runners, it is not auto-discovered and falls back to the JVM shutdown hook (or an optional single explicit `KernelHound.shutdown()`). Once a session is installed and shut down, subsequent `KernelHound` calls in that JVM fail fast via `RuntimeLifecycleGate` with `IllegalStateException`.
- **Keep separate from `ProcessLockdown.install(...)`:** Run `KernelHound` tests in a separate Gradle `Test` task or Maven fork from `:enforcer` `ProcessLockdown` tests so process-wide seccomp filters do not collide.

## Layer 1 (`ScopedProfiler`): Container-Safe Transaction TCP Verification

Layer 1 tracks `TCP_INFO` byte deltas keyed by `(SO_COOKIE, st_ino)` across open windows without `seccomp(2)`, working inside standard Docker/K8s `RuntimeDefault` containers:

```java
@Test
@ResourceLock("mazewall-profiler")
void verifiesTransactionTcpAndCacheSilence() throws Exception {
    Assumptions.assumeTrue(ScopedProfiler.isSupported());

    ScopedProfiler.capture("cold-tx", () -> service.loadAndUpdate(1L))
            .assertOnlyTcpTo("127.0.0.1", dbPort)
            .assertMaxActiveSockets(dbPort, 1);

    ScopedProfiler.capture("warm-cache", () -> service.findCached(1L))
            .assertNoTcp();
}
```

### Spring `TransactionExecutionListener` Pattern

Register a `TransactionExecutionListener` on `DataSourceTransactionManager` and open/close scopes only when `tx.isNewTransaction()` is true. Nested `PROPAGATION_REQUIRED` calls reuse the outer window without false positives, while nested `PROPAGATION_REQUIRES_NEW` second-socket checkouts fail `assertMaxActiveSockets(dbPort, 1)` (full test: [ScopedTransactionGuardIntegrationTest.kt](../../demos/vulnerable-web-app/src/test/kotlin/demo/vulnapp/ScopedTransactionGuardIntegrationTest.kt)):

```java
public final class MazewallTxGuard implements TransactionExecutionListener {
    private final ThreadLocal<Deque<ScopeHandle>> scopes = ThreadLocal.withInitial(ArrayDeque::new);
    private final int dbPort;

    public MazewallTxGuard(int dbPort) { this.dbPort = dbPort; }

    @Override public void beforeBegin(TransactionExecution tx) {
        if (tx.isNewTransaction() && ScopedProfiler.isSupported()) scopes.get().push(ScopedProfiler.begin("tx"));
    }
    @Override public void afterBegin(TransactionExecution tx, Throwable err) {
        if (tx.isNewTransaction() && err != null && !scopes.get().isEmpty()) scopes.get().pop().abort();
    }
    @Override public void afterCommit(TransactionExecution tx, Throwable err) { if (tx.isNewTransaction()) finish(); }
    @Override public void afterRollback(TransactionExecution tx, Throwable err) { if (tx.isNewTransaction()) finish(); }

    private void finish() {
        Deque<ScopeHandle> stack = scopes.get();
        if (!stack.isEmpty()) {
            stack.pop().end().assertOnlyTcpTo("127.0.0.1", dbPort).assertMaxActiveSockets(dbPort, 1);
        }
    }
}
```

### `ScopeOptions` and Layer 1 Blind Spots

- **`VanishedSocketPolicy`:** Defaults to `FAIL_CLOSED` (`SbobEffect.VanishedSocket` fails assertions when a pre-existing socket closes mid-scope). Opt into `JFR_DISAMBIGUATED` (requires `jdk.jfr`) to inspect `jdk.SocketWrite` and distinguish idle pool evictions from dirty closed sockets; it fails closed on ring wrap, `jdk.DataLoss`, or dump error.
- **`detectEphemeralViaJfr(true)`:** Opt-in JFR check for short-lived intra-scope `connect -> write -> close` TCP sockets; writes and deletes a temp `.jfr` file in `java.io.tmpdir` even on zero-delta scopes.
- **Explicit Layer 1 blind spots:** Layer 1 does **not** observe UDP (`DatagramSocket`/`DatagramChannel` — OpenJDK 25 has no `jdk.DatagramChannelWrite` event), `AF_UNIX` sockets, filesystem I/O, `execve`, ephemeral FFM/JNI or `AsynchronousSocketChannel` sockets, or async/buffered writes flushing after `end()` (pre-existing `anon_inode:[io_uring]` FDs fail closed as `SbobEffect.IoUringActivity`).

## Layer 2 (`KernelHound`): Six Kernel-Level Testing Capabilities

### Capability 1 — Transaction & I/O Boundary Hygiene (`assertIoBoundary`)

Assert that a Spring `TransactionTemplate` + HikariCP + H2 TCP (or Postgres/MySQL) scope talks only to declared DB ports, obeys roundtrip/byte/socket budgets, performs no DNS or disk I/O, and leaks zero FDs:

```java
IoBoundarySpec spec = IoBoundarySpec.builder()
        .scopeName("checkout-tx")
        .dbPorts(dbPort)
        .forbidExternalNetwork()
        .forbidDnsLookups()
        .forbidDiskIo(true, true) // enabled = true, ignoreClasspathJars = true
        .maxDbRoundtrips(12)
        .maxDbBytesTransferred(64 * 1024L)
        .maxActiveDbSockets(1) // catches PROPAGATION_REQUIRES_NEW 2nd-socket checkouts
        .forbidFdLeaks()
        .build();

KernelHound.assertIoBoundary(spec, () ->
        txTemplate.executeWithoutResult(st -> jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 1, "book")));
```

- **Classpath & pseudo-device exemptions:** With `ignoreClasspathJars = true` (default), read-only and `stat` syscalls on `.jar`/`.jmod`/`.class` files, `/lib/modules`, and exploded read-only `java.class.path` directory roots (`target/classes`, `target/test-classes`, excluding `user.dir` such as `-cp .`) are exempted; `/dev/{null,urandom,random}` are always classified as `FdKind.OTHER` and excluded regardless of `ignoreClasspathJars`. File writes, `fsync`, `unlink`, and write-intent opens stay flagged.
- **Socket budget (`maxActiveDbSockets`):** Caps distinct committed `DB_SOCKET` identities touched inside the scope (`ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED`), matching Layer 1 `ScopedProfiler` distinct-touched semantics and catching hidden `PROPAGATION_REQUIRES_NEW` 2nd-socket checkouts.
- **Zero-copy & filesystem mutation coverage:** Monitors zero-copy transfers (`sendfile`, `copy_file_range`, `splice`, `vmsplice`) plus filesystem mutations and directory scans (`rename`, `renameat`, `renameat2`, `mkdir`, `mkdirat`, `rmdir`, `truncate`, `ftruncate`, `fallocate`, `getdents64`) under `forbidDiskIo` / `forbidExternalNetwork` (inspecting both `inFd`/`outFd` and `rename*` destination paths).
- **Fail-closed blind-spot defaults & `Tooling:` routing hints:** `IoBoundarySpec` defaults to `allowIoUring(false)` (`UNOBSERVABLE_IO_URING_BYPASS`, including a scope-entry `/proc/self/fd` scan for pre-existing `anon_inode:[io_uring]` / `SQPOLL` descriptors) and `allowFileBackedMmap(false)` (`UNOBSERVABLE_FILE_BACKED_MMAP`; exempts `/tmp/hsperfdata_*` and non-shared-write `${java.home}/**`, `/etc/ld.so.cache`, `*.so`/`*.so.*`, `/usr/lib/locale/**`, and `/usr/share/zoneinfo/**`). Opt in explicitly via `.allowIoUring(true)` / `.allowFileBackedMmap(true)` when testing `io_uring` or mmap-backed engines. Violations for `UNOBSERVABLE_IO_URING_BYPASS` and `UNOBSERVABLE_FILE_BACKED_MMAP` include a `Tooling:` line routing to eBPF tracepoints / Layer 1 `ScopedProfiler` / `epoll` or `perf`/eBPF page-fault tracing.
- **Extra read-only path exemptions (`allowReadOnlyPathPrefixes` / `allowReadOnlyPaths`):** `IoBoundarySpec.builder().allowReadOnlyPathPrefixes(String...)` (and `Collection<String>`) or `allowReadOnlyPaths(Path...)` (which auto-registers both normalized and real paths) exempts validated absolute directory/file prefixes (rejecting blanks, NUL bytes, relative paths, `.`/`..` segments, and bare `/`) strictly from read-only disk I/O and non-`MAP_SHARED|PROT_WRITE` file-backed `mmap(2)` checks. Read-only path syscalls (`open*`, `newfstatat`, `statx`) walk existing parent and dereferenced leaf/chained symlinks (honoring `O_NOFOLLOW` and `AT_SYMLINK_NOFOLLOW`) so escapes outside the union of read-only and read-write allowlists fail closed (note: `Files.exists` invokes `access(2)`/`faccessat*(2)`, not yet trapped in `TestSyscallCatalog`).
- **Presets, non-throwing observation, leak attribution & cold-JVM opt-in:** Use `IoBoundarySpec.pureComputation()`, `IoBoundarySpec.confinedScratch(dir)`, or `IoBoundarySpec.clientLifecycle(ports...)` for concise starting builders, and `KernelHound.observeIoBoundary` / `observeIoBoundaryVoid` (`IoBoundaryReport<Void?>`) to capture an `IoBoundaryReport<T>` (`isClean`, `hasRule`, `violationsFor`, `assertClean()`) without throwing. `forbidDiskIo(true)` and `forbidDiskWritesOnly(true)` are mutually exclusive (`forbidDiskIo(true)` already forbids disk writes). `forbidFdLeaks(true)` attaches first-seen creator stack traces and live socket peer metadata (re-verifying `(st_dev, st_ino)` at close). `forbidThreadLeaks(enabled, nonDaemonOnly, excludeNamePattern)` (accepting `java.util.regex.Pattern?`) detects surviving platform threads (`ViolationRule.THREAD_LEAK_DETECTED`, excluding built-in JVM/KernelHound housekeeping and `jdk.internal.misc.CarrierThread`, while parked/unmounted virtual threads are not enumerated by `Thread.getAllStackTraces()`). `forbidNativeThreadLeaks(enabled)` (opt-in, default `false`) diffs Linux `/proc/self/task` entries keyed by `(tid, starttime)` strictly outside active tracking, filters built-in 15-byte Mazewall/JDK worker `comm` names, deduplicates platform threads already reported by `forbidThreadLeaks`, and reports unattached OS threads as `ViolationRule.NATIVE_THREAD_LEAK_DETECTED` with `processGlobal = true` (honoring `onUnsupportedPlatform`). Opt into `.ignoreJdkRuntimeMetadataReads(true)` (default `false`) to ignore narrow cold-JVM metadata reads (`${java.home}/conf/`, `${java.home}/lib/jfr/` and `lib/jfr/*.jfc`, selected `${java.home}/lib/` files, `/etc/java-<ver>-<vendor>/...`, `/proc/{self,<pid>}/{cgroup,mountinfo}`, `/proc/cgroups`, and enumerated `/sys/fs/cgroup` metric files), re-validating symlink targets under `InternalSnapshotGuard` (forcing `followLeaf` on trailing-slash paths; permitting Debian/Ubuntu OpenJDK's standard link to `/etc/ssl/certs/java/cacerts`) without relaxing `/etc/hosts`, `/etc/resolv.conf`, `/etc/passwd`, dangling/escaping symlinks, or writes.
- **Non-lexical scopes (`beginIoBoundary` / `IoBoundaryHandle`):** For JUnit `@BeforeEach` / `@AfterEach` or Spring `TransactionExecutionListener` lifecycles, `KernelHound.beginIoBoundary(spec)` (or `beginIoBoundary(Consumer<IoBoundarySpec.Builder>)`) returns an `IoBoundaryHandle` (`AutoCloseable`). Close on the opener thread in strict LIFO order via `end()` (waits `orphanWindow`, finalizes checks, throws `MazewallAssertionError` on violations) or `abort()` / `close()` (`try-with-resources` / `.use {}`; rolls back without throwing `MazewallAssertionError` and skips restore IPC if the session is already stopped). **Caveat:** when nested inside a lexical `assertIoBoundary`, `wrapThreadFactory` prefers the inherited lexical `ScopedValue` over the thread-local stack, while `wrap`, `wrapRunnable`, `wrapCallable`, `currentScopeId`, and `coroutineContext` read the thread-local stack first.

```java
public final class MazewallBoundaryTxGuard implements TransactionExecutionListener {
    private final ThreadLocal<Deque<IoBoundaryHandle>> handles = ThreadLocal.withInitial(ArrayDeque::new);
    private final IoBoundarySpec spec;

    public MazewallBoundaryTxGuard(IoBoundarySpec spec) { this.spec = spec; }

    @Override public void beforeBegin(TransactionExecution tx) {
        if (tx.isNewTransaction()) handles.get().push(KernelHound.beginIoBoundary(spec));
    }
    @Override public void afterBegin(TransactionExecution tx, Throwable err) {
        if (tx.isNewTransaction() && err != null) {
            finishCurrent(true);
        }
    }
    @Override public void afterCommit(TransactionExecution tx, Throwable err) {
        if (tx.isNewTransaction()) {
            finishCurrent(err != null);
        }
    }
    @Override public void afterRollback(TransactionExecution tx, Throwable err) {
        if (tx.isNewTransaction()) {
            finishCurrent(err != null);
        }
    }
    private void finishCurrent(boolean abort) {
        Deque<IoBoundaryHandle> stack = handles.get();
        if (!stack.isEmpty()) {
            IoBoundaryHandle handle = stack.pop();
            if (abort) {
                handle.abort();
            } else {
                handle.end();
            }
        }
        if (stack.isEmpty()) {
            handles.remove();
        }
    }
}
```

### Capability 2 — Cross-Thread FD Sharing, Orphaned Async I/O & Async Attribution

Enable `.forbidConcurrentFdSharing()` to flag simultaneous or multi-thread sharing of one `DB_SOCKET` (without false positives on sequential Virtual Thread carrier switches) and `.forbidOrphanedAsyncIo()` + `.orphanWindow(Duration.ofMillis(200))` (default `50ms`) to catch child tasks writing after scope return.

- **Sequential pool-reuse preconditions (`forbidConcurrentFdSharing`):** Sequential handoff of a pooled `DB_SOCKET` across logical threads is allowed only when all three hold: `phase == READ_PHASE`, `observedInFlight <= 1` (`inFlightCount == 0` at commit-time rotation; rollback-safe on stale commits), and the previous owner logical thread is no longer active in `ActiveTaskRegistry`. **Scope-opener caveat:** the thread that enters `assertIoBoundary` stays active for the entire scope window, so dispatch sequential pooled queries from wrapped worker tasks (e.g., `KernelHound.wrap(pool)`), not from the scope-opening thread.
- **`orphanWindow` `io_uring` checks:** During `orphanWindow`, `KernelHound` also inspects `io_uring` submissions — emitting `UNOBSERVABLE_IO_URING_BYPASS` when `allowIoUring` is `false`, or `ORPHANED_ASYNC_IO` when `allowIoUring && forbidOrphanedAsyncIo` (both with `afterScopeClose = true`).

Propagate scope attribution across async hops with three built-in JDK 25 adapters:

1. **Dynamic once-per-suite executor wrapping (`Executor` / `ExecutorService`):** `KernelHound.wrap(executor)` resolves the caller's active `ScopedValue` per submission (falling back to wrap-time scope only while that scope remains open) — wrap a Spring `TaskExecutor` or test pool once in `@BeforeAll` (or pin via `wrap(pool, scopeId)` with `scopeId > 0L`).
2. **Virtual threads & JDK 25 `StructuredTaskScope` (`ThreadFactory`):** `KernelHound.wrapThreadFactory(Thread.ofVirtual().factory())` inherits JDK 25 `ScopedValue` bindings inside `StructuredTaskScope` (preview in JDK 25 — pass `--enable-preview` to your test compiler and JVM args when using `StructuredTaskScope`; Mazewall itself requires zero `--enable-preview`):
   ```java
   try (var scope = StructuredTaskScope.open(
           StructuredTaskScope.Joiner.awaitAllSuccessfulOrThrow(),
           cfg -> cfg.withThreadFactory(KernelHound.wrapThreadFactory(Thread.ofVirtual().factory())))) {
       scope.fork(() -> runAsyncStep());
       scope.join();
   }
   ```
   Use `wrapThreadFactory(ThreadFactory)` for thread-per-task factories (`Thread.ofVirtual().factory()`, `StructuredTaskScope`), `wrap(ExecutorService)` / `wrap(Executor)` for pooled executors whose threads are reused across tasks, and `wrapRunnable(Runnable)` / `wrapCallable(Callable)` for individual tasks (all 2-arg pinned overloads require `scopeId > 0L`).
3. **Kotlin Coroutines (`KernelHound.coroutineContext()`):** `dev.mazewall.kernelhound.api.coroutineContext` uses a soft `compileOnly` (`requires static kotlinx.coroutines.core`) `CopyableThreadContextElement` adapter adding zero runtime dependency to `:kernelhound`. It captures the launching scope for child coroutines across suspension boundaries and cleanly attaches/restores `ActiveTaskRegistry` across `Dispatchers.Default` and `Dispatchers.IO` hops:
   ```kotlin
   import dev.mazewall.kernelhound.api.KernelHound
   import dev.mazewall.kernelhound.api.coroutineContext

   fun verifiesCoroutineIo() {
       KernelHound.assertIoBoundary(spec) {
           runBlocking(KernelHound.coroutineContext()) {
               withContext(Dispatchers.IO) { repository.save(entity) }
           }
       }
   }
   ```

### Capability 3 — Native-Aware Non-Blocking Thread Purity (`assertNonBlockingThreads`)

Catch blocking regular-file I/O (`pread64`/`write`/`fdatasync`), non-`O_NONBLOCK` sockets, native FFM/JNI `clock_nanosleep`/`nanosleep`, blocking `poll`/`ppoll`/`pselect6` on non-selector FDs, and opt-in contended `futex` waits (`forbidContendedFutex()`, evaluated on bound tasks so idle pool parking never false-positives):

```java
NonBlockingSpec spec = NonBlockingSpec.builder()
        .scopeName("vt-and-netty-purity")
        .includeUnboundMatchingThreads() // inspects Reactor Netty / Vert.x / FJP OS threads without enterTask()
        .forbidContendedFutex()          // applies to wrap*()/enterTask()-bound threads
        .build();

KernelHound.assertNonBlockingThreads(spec, () -> {
    Thread vt = KernelHound.wrapThreadFactory(Thread.ofVirtual().factory()).newThread(() -> callNativeJniOrFfm());
    vt.start();
    vt.join(); // catches JNI pread64/fdatasync or FFM usleep on VT carrier
    httpClient.send(reactorNettyReq, HttpResponse.BodyHandlers.ofString()); // catches unbound Netty loop blocking
});
```

`NonBlockingSpec.DEFAULT_THREAD_NAME_PATTERN` matches `ForkJoinPool-\d+-worker-\d+`/`ForkJoinPool-\d+-`, `reactor-http-.*`, `nioEventLoopGroup-.*`/`nioEventLoopGro`, `epollEventLoopGroup-.*`/`epollEventLoopG`, `ioUringEventLoopGroup-.*`/`ioUringEventLoop`, `iou-wrk-.*`, `vert.x-eventloop.*`/`vert.x-eventloo`, and `DefaultDispatcher-worker-\d+`/`DefaultDispatch` while excluding JDK `Poller`, GC, and JIT threads. On unbound event-loop threads whose Linux `comm` truncates to 15 chars (`reactor-http-ep`), Mazewall recovers the full thread name and live JNI/Java stack automatically.

Like `IoBoundarySpec`, `NonBlockingSpec` defaults to `allowIoUring(false)` (including scope-entry `anon_inode:[io_uring]` / `SQPOLL` scanning) and `allowFileBackedMmap(false)`. Violations for `CONTENDED_FUTEX_ON_NONBLOCKING_THREAD`, `FUTEX_CONTENTION_BUDGET_EXCEEDED`, `UNOBSERVABLE_IO_URING_BYPASS`, and `UNOBSERVABLE_FILE_BACKED_MMAP` print a `Tooling:` line pointing to complementary profilers (async-profiler / JFR `jdk.JavaMonitorEnter` / `jdk.VirtualThreadPinned`, eBPF tracepoints / `ScopedProfiler` / `epoll`, or `perf`/eBPF page-fault tracing).

Use `.allowBlockingCallsInside(className, methodName)` (or the `Class<?>` overload) to exempt known intentional non-futex blocking call sites, matching BlockHound's API shape:

- Matches against `StackTraceElement.getClassName()` (binary dot-separated name, e.g. `com.example.Outer$Inner`) and all overloads of `methodName` (including `<init>` and `<clinit>`), transitively across blocking file, socket, sleep, and poll syscalls issued beneath that frame.
- Never exempts `CONTENDED_FUTEX_ON_NONBLOCKING_THREAD` (futex checks omit stack capture to avoid safepoint deadlocks).
- **Unbound virtual threads fail closed:** When `includeUnboundMatchingThreads()` observes a virtual thread without `enterTask()`/`wrap()`, only the `ForkJoinPool` carrier stack is visible (ending at `Continuation.run`), so `.allowBlockingCallsInside(...)` fails closed and still reports the violation. Bind virtual threads via `wrapThreadFactory(...)` / `enterTask()` when using allowlists.
- When `captureStackTraces(false)` is combined with `.allowBlockingCallsInside(...)`, stacks are captured transiently only on candidate violations to evaluate the allowlist and stripped before reporting.

**BlockHound & JFR coexistence:** `BlockHound` and `KernelHound` run together in the same JVM without conflict (install `BlockHound` before arming `KernelHound`; the `TestSupervisorDaemonMain --fd3` daemon runs with no Java agents and internal `mazewall-*` threads are plain platform threads). For pure-Java `LockSupport.park` pinning inside FFM upcalls, compose JDK Flight Recorder (`jdk.VirtualThreadPinned`) around `KernelHound.assertNonBlockingThreads`.

### Capability 4 — Deterministic I/O Race-Window Stretching (`withBarrier` / `SyscallBarrier`)

Mazewall deliberately does **not** ship database wire-protocol parsers; all matchers are strictly protocol-agnostic:

- **Recommended default for TLS 1.3, HTTPS, gRPC, and binary/UTF-16BE DB drivers:** `SyscallMatchers.socketWriteFromStack(port, classNamePrefix, methodName)` (or `SyscallMatchers.writeFromStack(classNamePrefix, methodName)` for Unix sockets, dynamic ports, or files; use `SyscallMatchers.nonStdioWriteFromStack(classNamePrefix, methodName)` when SLF4J/logging writes to `fd=2` stderr would otherwise match — it fails closed on `null` `fdMetadata` or `fd <= 2`). All three are write-only matchers checking kernel metadata + frozen Java stack frames with zero wire parsing.
- **Additional built-in matchers:** `socketWriteContaining(port, asciiSubstring)` (plaintext wire protocols, including `writev`/`sendmsg` scatter-gather), `socketWriteToPort(port)`, `fileWritePathContaining(pathSubstring)`, and `stackFrameMatching(classNamePrefix, methodName)`.

```java
SyscallBarrier barrier = SyscallBarrier.builder()
        .parties(2)
        .timeout(Duration.ofSeconds(3))
        .matcher(SyscallMatchers.socketWriteFromStack(dbPort, "com.example.owner.", "processUpdateOwnerForm"))
        .releaseOrder(BarrierReleaseOrder.SIMULTANEOUS) // or FIFO_STAGGERED + .staggerDelay(Duration.ofMillis(10))
        .build();

try (ExecutorService pool = KernelHound.wrap(Executors.newFixedThreadPool(2))) {
    KernelHound.withBarrierVoid(barrier, () -> {
        Future<?> f1 = pool.submit(() -> updateOwner(1L, "555-0100"));
        Future<?> f2 = pool.submit(() -> updateOwner(1L, "555-0199"));
        f1.get(5, TimeUnit.SECONDS);
        f2.get(5, TimeUnit.SECONDS);
    });
}
```

Use `BarrierReleaseOrder.SIMULTANEOUS` to collide check-then-act writes, or `FIFO_STAGGERED` with `.staggerDelay(...)` to force deterministic arrival order. When fewer than `parties` arrive, `BarrierTimeoutException` renders an ASCII timeline, near-miss hex/ASCII preview, user origin frame, and diagnosis (real output from unmodified Spring PetClinic):

```text
Only 1 of 2 parties reached the syscall barrier within timeout.
Matcher: socketWriteFromStack(port=35747, classPrefix="org.springframework.samples.petclinic.", method="processUpdateOwnerForm")
Release: SIMULTANEOUS (timeout=350ms)
Outcome: timed out after 352ms
Timeline (0ms --- 352ms):
  #1  t=+305ms  tid=770471 (main, platform)  write  peer=127.0.0.1:35747  [frame: org.springframework.samples.petclinic.owner.OwnerController.processUpdateOwnerForm(OwnerController.java:169)]  [payload: "....."]
  #2  (missing)
Near misses: 8 write(s) hit target port/filter without matching
  last preview: ascii="....." hex=00 00 00 0f 01 (5B)
  last write origin: org.springframework.samples.petclinic.MazewallDogfoodIT.lambda$exp2e_barrierTimeoutAsciiTimelineAndNearMissDiagnostics$1(MazewallDogfoodIT.java:367)
Diagnosis: Barrier timed out waiting for 1 remaining party/parties; worker threads may be starved waiting on a connection pool or carrier.
Hint: Verify that your connection pool (e.g., HikariCP maximumPoolSize) and carrier pool have >= 2 capacity so secondary threads are not blocked in user space waiting for a pooled connection.
```

### Capability 5 — Hidden Lock Serialization Budgets (`assertContentionBudget`)

Quantify kernel `FUTEX_WAIT` / `FUTEX_WAIT_BITSET` / `futex_waitv` contention across a warmed worker burst. Kernel BPF pre-filters `FUTEX_WAIT*` so `FUTEX_WAKE` stays `SECCOMP_RET_ALLOW` with zero IPC overhead, catching C/C++ `std::mutex` and native lock serialization invisible to JFR `jdk.JavaMonitorEnter`:

```java
ContentionBudgetSpec spec = ContentionBudgetSpec.builder()
        .scopeName("hot-cache-reads")
        .workers(8)
        .warmupIterations(2)
        .measuredIterations(1)
        .maxFutexWaits(100L)
        .build();

ContentionBudgetResult result = KernelHound.assertContentionBudget(spec, workerIdx -> readBurst(workerIdx));
// Inspect result.getFutexWaitCount(), result.getEstimatedOffCpuNanos(), result.getPerWorkerFutexWaits()
```

If skipped on an unsupported platform without `org.opentest4j` on the classpath (e.g., a non-JUnit runner), `assertContentionBudget` (as well as `withBarrier`, `withFault`, `withFaultVoid`, and `*Value` helpers) returns `null`.

### Capability 6 — Deterministic Syscall Fault Injection (`withFault` / `SyscallFault`)

Selectively reply to matched `seccomp_unotify` notifications with negative Linux `errno` values (`KernelFaultErrno`: `EIO`, `EAGAIN`, `EACCES`, `EBUSY`, `EMFILE`, `ENOSPC`, `EPIPE`, `ECONNRESET`, `ETIMEDOUT`, `ECONNREFUSED`) or `SyscallFault.Builder.rawPositiveErrno(1..4095)` (excluding `ENOSYS = 38`) to verify retry, rollback, and crash-consistency paths without mocks or production hooks.

Key options on `SyscallFault.builder()`:

- **`ignoreJvmAndClasspathReads(true)` (default):** Skips non-write-intent operations (reads, stats, and non-shared-write `mmap`) on `REGULAR_FILE_CLASSPATH` and safe runtime library paths (rejecting `..` traversal) so lazy classloading keeps working under `openFromStack` + `EMFILE`.
- **`skipOccurrences(n)` (default `0`) & `maxInjections(n)` (default `1`):** Let the first `n` matching syscalls proceed before injecting up to `n` faults; reservations roll back automatically on `CommitStale`, `InspectionExpired`, or nested preemption.
- **`requireMatched(true)` (default):** Throws `FaultNotTriggeredException` (pure-ASCII near-miss and `io_uring` diagnostics) if zero faults commit by scope exit (after `drainSync()`). Any exception thrown by the test block propagates **unmasked**; daemon expiry fails closed with `MazewallAssertionError` (`ViolationRule.INSPECTION_TIMEOUT`).
- **`onlyWithinScopeTasks` (default `true`):** Restricts fault injection to tasks bound to the scope (`enterTask` / `wrap*` / `coroutineContext`). Call `.includeUnboundThreads(true)` to match unbound OS threads as well.
- **Composition:** Inside `assertIoBoundary`, fault-aborted syscalls still commit staged `FORBID_*` violations and `touchedFdKeys` while **not** advancing DB roundtrips or socket ownership. Inside `withBarrier`, fault-aborted syscalls never count as committed barrier arrivals.

**(a) Mid-transaction `KernelFaultErrno.ECONNRESET` retry + zero-FD-leak check (Java 25):**

Pre-warm the connection pool so `ECONNRESET` hits the transactional write syscall instead of TCP connect/handshake. Note that enabling `forbidFdLeaks(true)` under `ECONNRESET` can surface real JDBC driver bugs: for example, `h2-2.4.240`'s `org.h2.engine.SessionRemote.removeServer` drops faulted `Transfer` sockets without calling `Socket.close()`, and H2 emits non-standard SQLState `90067`/`90121` (not `08xxx`), so `HikariConfig.exceptionOverride` must return `MUST_EVICT` to prevent HikariCP from recycling the dead connection within its `500 ms` `aliveBypassWindowMs`.

```java
IoBoundarySpec ioSpec = IoBoundarySpec.builder()
        .scopeName("tx-econnreset-retry")
        .dbPorts(dbPort)
        .forbidFdLeaks()
        .forbidOrphanedAsyncIo()
        .build();

SyscallFault fault = SyscallFault.builder()
        .matcher(SyscallMatchers.socketWriteFromStack(dbPort, "com.example.wallet.", "withdraw"))
        .errno(KernelFaultErrno.ECONNRESET)
        .skipOccurrences(0)
        .maxInjections(1)
        .requireMatched(true)
        .build();

KernelHound.assertIoBoundary(ioSpec, () -> {
    FaultInjectionResult<Boolean> result = KernelHound.withFault(fault, () -> {
        try {
            return walletService.withdraw(1L, 80); // Attempt 1 fails with RuntimeException / DataAccessException
        } catch (RuntimeException firstFailure) {
            return walletService.withdraw(1L, 80); // Attempt 2 succeeds cleanly
        }
    });
    if (result != null) {
        assertEquals(1, result.getInjected().size());
        assertEquals(KernelFaultErrno.ECONNRESET.getErrno(), result.getInjected().get(0).getErrno());
    }
});
```

**(b) Atomic `.tmp` write -> `fdatasync` -> `rename` crash-consistency test under `ENOSPC` (Kotlin):**

Open the `.tmp` `FileChannel` **outside** the matched frame if targeting `write`/`fdatasync` rather than `openat` (use `SyscallMatchers.openFromStack(...)` when injecting `EMFILE`/`EACCES` on descriptor creation):

```kotlin
val fault = SyscallFault.builder()
    .matcher(SyscallMatchers.fileWriteFromStack(AtomicWriter::class.java.name, "writeAndSync"))
    .errno(KernelFaultErrno.ENOSPC)
    .skipOccurrences(0)
    .maxInjections(1)
    .requireMatched(true)
    .ignoreJvmAndClasspathReads(true)
    .build()

// Open the FD outside writeAndSync so ENOSPC hits write/pwrite64/fdatasync instead of openat.
FileChannel.open(tmpPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
    .use { channel ->
        val arrivals = KernelHound.withFaultVoid(fault) {
            assertThrows<IOException> { AtomicWriter.writeAndSync(channel, payload) }
        }
        assertEquals(1, arrivals?.size)
    }
Files.deleteIfExists(tmpPath)
assertArrayEquals(previousBytes, Files.readAllBytes(targetPath))
```

### `SbobKernelHound`: Static Ceiling & Live Reconciliation Recipe

Compile fail-closed `IoBoundarySpec` ceilings directly from static SBoB effect sets (`specFromAllowedEffects`), library manifests (`specFromLibraryManifest`), or Dependency X-Ray readiness (`specFromXrayReadiness`) — or run live tests against a `SinkSiteManifest` to fail on unmodeled FFM/native escapes or low primary sink coverage (`allowIoUring(false)` is enforced by default, and `forbidDnsLookups(true)` is enabled conservatively whenever `JVM_EFFECT_NET_CONNECT_TCP` is absent):

```kotlin
val execution = SbobKernelHound.captureAndReconcile(
    manifest = sinkSiteManifest,
    spec = SbobKernelHound.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ)),
    failOnOutOfModelEscape = true,
    minPrimaryCoveragePercent = 100.0,
) {
    service.readAllowedConfig(configPath)
}
println("Primary coverage: ${execution.reconciliationReport?.primaryObservedCoveragePercent}%")
```

### `PortalKernelHound`: Loopback Capability Pre-Flight Recipe

When `:portals:testing` (`dev.mazewall:portals-testing`, optional `requires static`) is on your test classpath, verify that guest worker implementations only read granted `Capability.ReadFd` `(st_dev, st_ino)` descriptors (and optional non-symlink `allowScratchDir` prefixes) — even if the worker catches and swallows `IOException`:

```kotlin
PortalLoopbackHarness.open(DocumentParserContract::class.java, DocumentParserWorker()).use { harness ->
    harness.openReadOnly(inputFile).use { grant ->
        val parsed = PortalKernelHound.assertWorkerIoBoundary(
            harness = harness,
            grantedCapabilities = listOf(grant),
        ) {
            harness.service.parseClean(grant)
        }
        assertEquals("expected", parsed)
    }
}
```

For Portals v5 `@PortalCallback` and `@PortalHandle` contracts, use `PortalKernelHound.assertTwoDomainIoBoundary` (or `assertTwoDomainIoBoundaryVoid`) plus optional `wrapCallback` to enforce separate guest-worker and host-callback specs, tagging violations `[portal-worker]` or `[portal-host-callback]` and asserting `harness.activeHandleCount` does not leak (`ViolationRule.UNCLOSED_PORTAL_HANDLE`):

```kotlin
val wrappedCallback = PortalKernelHound.wrapCallback(CatalogCallback::class.java, catalogImpl)
PortalKernelHound.assertTwoDomainIoBoundary(
    harness = harness,
    hostCallbackSpec = hostCatalogSpec,
    grantedCapabilities = listOf(grant),
    forbidUnclosedPortalHandles = true,
) {
    harness.service.processWithCatalog(grant, "item.txt", wrappedCallback)
}
```

**Caveats:** If `maxDbBytesTransferred` is enabled on both domains, `dbPorts` must be non-empty and disjoint (they share one Layer 1 `ScopeHandle`). When both specs enable `forbidOrphanedSubprocesses`, the worker domain owns unaffiliated descendants unless originating inside a callback frame.

### Wave 5 Recipes: Descendant Subprocesses, `BarrierControl` & `MazewallProcess`

- **Descendant subprocess inspection & orphan detection:** Call `.inspectDescendantProcesses(enabled = true, ignoreSystemRuntimeReads = true)` and/or `.forbidOrphanedSubprocesses(true)` (requires explicit `.inspectDescendantProcesses(true)`) on `IoBoundarySpec.builder()`. Live affiliated processes are pinned by `(tgid, startTimeTicks)` against PID recycling, zombies (`Z`/`X`/`x`) are ignored, read-only standard Linux runtime paths (`/etc/ld.so.cache`, `/lib/`, `/lib64/`, `/usr/lib/`, `/usr/lib64/`, `/usr/share/locale/`, `/usr/share/zoneinfo/`) stay exempt when `ignoreSystemRuntimeReads = true`, and violations prepend a `<descendant>` frame before the Java spawner stack. **Limitation:** if a direct child exits before its forked grandchild hits a trapped syscall, Linux reparents the grandchild to PID 1/subreaper and lazy `PPid:` lookup may miss it.
- **Mid-syscall freeze & cancellation (`BarrierControl` + `connectFromStack` / `connectToPort`):** Use `KernelHound.withBarrierControl` / `withBarrierControlVoid` with `SyscallMatchers.connectFromStack(...)` or `connectToPort(...)` to hold threads inside `connect(2)` or `socketWriteFromStack(...)`, cancel futures while held, and call `control.release()` in `finally`. If the barrier watchdog timeout elapses while already in `ArrivedHeld`, held notifications are released cleanly (transitioning to `Released`, not `BarrierTimeoutException`) so tracees never stay permanently frozen.
- **Nesting `MazewallProcess` under `KernelHound`:** Keep `.denyChildProcessFork(false)` (already the default on `ProcessSandboxBuilder`; do **not** enable `denyChildProcessFork(true)`) so it does not attempt a nested `NEW_LISTENER` (`EBUSY`). Note that `ProcessNetworkPolicy.PreConnectedProxy.SocketPair` intentionally inherits FD `3` (`socket`) across `execve` because `posix_spawn_file_actions_adddup2(..., 3)` clears `FD_CLOEXEC` on FD `3` (opened with `SOCK_CLOEXEC`), which `forbidLeakedExecFds(true)` reports as `LEAKED_NON_CLOEXEC_FD_AT_EXEC`.
- **`forbidLeakedExecFds(true)` with `ProcessBuilder`:** On JDK `POSIX_SPAWN`, child `execve(2)` calls targeting the exact resolved `${java.home}/lib/jspawnhelper` binary (normalized or realpath; never `execveat(2)`, relative paths, or `..` traversal) skip the Hop-1 FD scan because `jspawnhelper` closes all FDs `> 2` before Hop-2 `execve(target)`. Hop-2 `execve(target)`, host in-place execs, direct native `execve`/`posix_spawn`, descendant-to-grandchild FD leaks, and `forbidProcessExec(true)` remain strictly enforced.
- **Durability, rename & socket-read matchers:** `SyscallMatchers.fsyncFromStack(...)` (`fsync`/`fdatasync`), `SyscallMatchers.renameFromStack(...)` (`rename`/`renameat`/`renameat2`), and `SyscallMatchers.socketReadFromStack([port,] ...)` (`read`/`readv`/`recvfrom`/`recvmsg`/`recvmmsg`, routed via read-only `RULE_BARRIER_READ`) support both `withBarrier` and `withFault` (e.g., `EIO`/`ENOSPC` on `fsync`, `EXDEV` on `rename`, `ECONNRESET`/`ETIMEDOUT` on socket reads).


## Handling `ProfilerAssertionError` Exhaustively

All core assertion failures from Layer 1 and Layer 2 extend `sealed class ProfilerAssertionError : AssertionError` with four closed subclasses (`NoElseOnSealedWhen` / zero `default:` branch). Optional `SbobEscapeAssertionError` (raised by `SbobKernelHound.captureAndReconcile`) extends `AssertionError` directly so consumers without `:sbob:core` never load `SinkSiteReconciliationReport`:

- `SbobAssertionError` — Layer 1 `ScopedProfiler` assertions
- `MazewallAssertionError` — Layer 2 `assertIoBoundary`, `assertNonBlockingThreads`, `assertContentionBudget`, `PortalKernelHound.assertWorkerIoBoundary`, and fail-closed `INSPECTION_TIMEOUT`
- `BarrierTimeoutException` — `withBarrier` / `withBarrierVoid` timeout or early block return
- `FaultNotTriggeredException` — `withFault` / `withFaultVoid` when `requireMatched = true` and zero faults commit

```kotlin
fun describeFailure(err: ProfilerAssertionError): String = when (err) {
    is SbobAssertionError -> "Layer 1 TCP violation: ${err.message}"
    is MazewallAssertionError -> "Layer 2 boundary violation: ${err.primaryViolation?.rule}"
    is BarrierTimeoutException -> "Barrier timed out: ${err.arrivedParties}/${err.expectedParties}"
    is FaultNotTriggeredException -> "Fault missed (skipped=${err.skippedOccurrences}, stale=${err.staleDrops})"
}
```

```java
String summary = switch (err) {
    case SbobAssertionError e -> "Layer 1 TCP violation: " + e.getMessage();
    case MazewallAssertionError e -> {
        KernelViolation primary = e.getPrimaryViolation();
        yield "Layer 2 boundary violation: " + (primary != null ? primary.getRule() : e.getMessage());
    }
    case BarrierTimeoutException e -> "Barrier timed out: " + e.getArrivedParties() + "/" + e.getExpectedParties();
    case FaultNotTriggeredException e -> "Fault missed (skipped=" + e.getSkippedOccurrences() + ", stale=" + e.getStaleDrops() + ")";
};
```

## Real-World OSS Verification Highlights

Verified on Linux `6.18.65 x86_64` with OpenJDK `25.0.5.1` against unmodified upstream targets (`src/main/**` untouched):

| Upstream Target | Control / Baseline | Mazewall Verified Finding |
| --- | --- | --- |
| **Meta RocksDB JNI `11.14.0`** + **Reactor Netty `1.4.1`** (VT & unbound `reactor-http-epoll-2`) | JFR `jdk.VirtualThreadPinned = 0` (VT) | Caught `pread64` (`000009.sst`) and `write` + `fdatasync` (`000012.log`) with live `RocksDB.get`/`put(Native Method)` frames and full untruncated Reactor Netty thread name recovery |
| **Xerial SQLite JDBC `3.55.0.0`** (`PRAGMA busy_timeout=200` on VT) | JFR `jdk.VirtualThreadPinned = 0` | Caught 11x `clock_nanosleep` (`BLOCKING_SLEEP_ON_NONBLOCKING_THREAD`) + 13x `BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD` (e.g., `pread64`) with live `org.sqlite.core.NativeDB._exec_utf8(Native Method)` frames |
| **Meta RocksDB JNI `11.14.0`** (8 workers x 15,000 hot SST reads) | JFR `jdk.JavaMonitorEnter` in `org.rocksdb.*` = `0` for both caches | `LRUCache`: **5,885** `FUTEX_WAIT`s (`estOffCpu=2,179ms`, `wall=2,769ms`) vs lock-free `HyperClockCache`: **9** `FUTEX_WAIT`s (**654x reduction**, `wall=764ms` = **3.6x faster**) |
| **Spring PetClinic `3be767b4`** (Spring Boot `4.2.0`, Hibernate `7.4.15.Final`, H2 `2.5.252`, Caffeine) | Unmodified `src/main/**`, zero mocks | **5/5** silent lost updates on concurrent `POST /owners/1/edit`; **5/5** live H2 `SQLState 23505` (`UNIQUE_OWNER_PET_NAME`) races; **17** DB TCP roundtrips on `GET /owners/6`; OS-level Caffeine proof (`698B` cold -> `0` effects / `assertNoTcp()` warm) |

## Environment Matrix, Troubleshooting & Runnable Demos

### CI & Local Environment Matrix

| Environment | Layer 1 (`ScopedProfiler`) | Layer 2 (`KernelHound`) | Notes |
| --- | --- | --- | --- |
| **Linux `x86_64` host / GHA `ubuntu-latest` (+ Testcontainers)** | Supported | Supported | Works with zero `--privileged` when `process_vm_readv` is allowed |
| **Docker / K8s `RuntimeDefault` seccomp container** | Supported | Often blocked (unprivileged) | Modern Docker `moby`, `containerd >= 1.6`, and CRI-O/Podman default seccomp profiles permit `seccomp(2)`, `landlock_*`, and `close_range`; separately, `KernelHound` in unprivileged containers can be blocked by `process_vm_readv` (`CAP_SYS_PTRACE`-gated), outer `USER_NOTIF` `EBUSY` on `NEW_LISTENER`, or hardened K8s profiles — use Layer 1 or grant required privileges |
| **Custom seccomp / privileged Linux `x86_64` container** | Supported | Supported | Requires Linux 5.13+ (`x86_64` + JDK 25+; Landlock ABI v1+, `SECCOMP_RET_USER_NOTIF`, and glibc `addchdir_np`) |
| **macOS / Windows developer machines** | Auto-skip via `assumeTrue(isSupported())` | Auto-skip (default) | Default `OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX` throws `TestAbortedException` (or returns `null` from `assertContentionBudget` / `withBarrier` / `withFault` / `withFaultVoid` / `*Value` if `org.opentest4j` is absent) |
| **Linux `aarch64`** | Not yet CI-qualified | Not yet CI-qualified | Qualified envelope is currently Linux `x86_64` + JDK 25+ |

### Troubleshooting

- **Barrier pool starvation (`1 of 2 parties`):** Ensure JDBC (`HikariCP maximumPoolSize`) and worker/carrier pool capacity are `>= parties` so the second party does not block in user space waiting for a connection.
- **TLS ciphertext or binary DB wire bytes:** `socketWriteContaining` sees ciphertext under TLS 1.3 or UTF-16BE on H2; switch to protocol-agnostic `SyscallMatchers.socketWriteFromStack(port, classNamePrefix, methodName)`.
- **H2 loopback TCP in Spring Boot tests:** Switching to `jdbc:h2:tcp://127.0.0.1:<port>/mem:...` requires `-ifNotExists` on `Server.createTcpServer("-tcp", "-tcpPort", "0", "-ifNotExists")` and `spring.sql.init.mode=always`.
- **`IllegalStateException` after `KernelHound.shutdown()`:** Use `KernelHound.resetToIdle()` between test classes in a shared JVM fork and let `TestProfilerTestPlanCleanupListener` (classpath) or the JVM shutdown hook tear down once at the end; never call `KernelHound.shutdown()` per `@Test` method.
- **Mixing `KernelHound` and `ProcessLockdown.install(...)`:** Isolate them in separate JVM forks so process-wide seccomp filters do not collide.
- **Spring MVC `MockServletContext` disk probes:** `forbidDiskIo(true, true)` exempts read-only classpath JARs and exploded `java.class.path` roots (`0` violations on service/repository/REST calls), while full MockMvc Thymeleaf renders still emit relative `src/main/webapp/*` `stat` probes outside `java.class.path`.
- **`INSPECTION_TIMEOUT` and peer-tool routing:** `INSPECTION_TIMEOUT` fires fail-closed only when a non-futex notification exceeds the 5 s daemon deadline (futex liveness keeps a 25 ms non-failing valve). See [testing-profiler-target-strategy.md](../internals/research/testing-profiler-target-strategy.md) for peer tool routing when `Tooling:` hints fire.
- **Linux kernels without `CONFIG_SECURITY_LANDLOCK` (cloud VMs / DevBox / WSL2):** `KernelHound` fails closed by default when Landlock ABI v1+ is absent. If the kernel supports `SECCOMP_RET_USER_NOTIF` + `SECCOMP_FILTER_FLAG_TSYNC` + glibc `addchdir_np`, you may explicitly opt into Seccomp-BPF-only daemon confinement with `-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true` (when Landlock ABI v1+ is present, Mazewall always uses pre-exec read-only Landlock even if this property is set).

### Runnable Repository Demos

Run directly from a Mazewall checkout on Linux 5.13+ `x86_64` + JDK 25:

```bash
./gradlew :demos:cli-demo:runConcurrencyRaceExample --console=plain
./gradlew :demos:cli-demo:runTrickyKernelTestingExample --console=plain
./gradlew :demos:cli-demo:runSbobAndPortalKernelTestingExample --console=plain
./gradlew :demos:cli-demo:runCrossModuleSynergyTestingExample --console=plain
./gradlew :demos:vulnerable-web-app:test --tests '*JdbcTestProfilerExampleTest' --console=plain
./gradlew :demos:vulnerable-web-app:test --tests '*ScopedTransactionGuardIntegrationTest' --console=plain
./gradlew :demos:cli-demo:presentationTest --tests '*TestingProfilerPresentationTest' --console=plain
```

Sources: [ConcurrencyRaceExample.kt](../../demos/cli-demo/src/main/kotlin/demo/ConcurrencyRaceExample.kt), [TrickyKernelTestingExample.kt](../../demos/cli-demo/src/main/kotlin/demo/TrickyKernelTestingExample.kt), [SbobAndPortalKernelTestingExample.kt](../../demos/cli-demo/src/main/kotlin/demo/SbobAndPortalKernelTestingExample.kt), [CrossModuleSynergyTestingExample.kt](../../demos/cli-demo/src/main/kotlin/demo/CrossModuleSynergyTestingExample.kt), [JdbcTestProfilerExampleTest.kt](../../demos/vulnerable-web-app/src/test/kotlin/demo/vulnapp/JdbcTestProfilerExampleTest.kt), [ScopedTransactionGuardIntegrationTest.kt](../../demos/vulnerable-web-app/src/test/kotlin/demo/vulnapp/ScopedTransactionGuardIntegrationTest.kt), and [TestingProfilerPresentationTest.kt](../../demos/cli-demo/src/test/kotlin/demo/TestingProfilerPresentationTest.kt).
