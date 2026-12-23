---
status: experimental
owner_packages: ["io.mazewall.platform", "io.mazewall.profiler.api", "io.mazewall.profiler.internal.scoped"]
last_verified: 2026-12-20
---

# Scoped SBoB Profiling & Transaction I/O Verification

`ScopedProfiler` and `ScopedBillOfBehavior` (`io.mazewall.profiler.api`) provide low-overhead, multi-window Layer 1 OS-boundary verification inside existing `:platform` and `:profiler` modules — with zero new Gradle modules, zero *new* runtime third-party dependencies, no `-javaagent`, and no native `.so` / JVMTI binaries.

Database `ROLLBACK` only undoes SQL changes on one connection. Scoped SBoB lets tests verify what TCP activity crossed the Linux OS boundary inside a transaction or pure-compute block so leaked HTTP/gRPC calls, synchronous broker/cache dual-writes, and second HikariCP socket checkouts fail CI.

> **Scope note:** This document describes **Layer 1 (`ScopedProfiler`)**. Layer 2 (`FULL_OS` persistent `SCOPED_IO_AUDIT` `USER_NOTIF` for file mutations, UDP, `execve`, and `io_uring`) is intentionally deferred to a follow-up PR.

## Architecture & Fail-Closed Invariants

| Component | Mechanism | Container / CI Compatibility | Default? |
|---|---|---|---|
| **Layer 1 conservation** | `/proc/self/fd` + `fstat` (`st_dev`, `st_ino`) + `SO_COOKIE` + 216-byte `<linux/tcp.h>` `TCP_INFO` prefix | Works under Docker/K8s/GHA `RuntimeDefault` seccomp (zero `seccomp(2)` / `ptrace(2)`) | **Yes** |
| **Optional slow-path JFR** | `jdk.jfr` (`requires static jdk.jfr`) with in-memory `Recording` (`isToDisk = false`), causal `io.mazewall.ScopeFence` events, `jdk.DataLoss` detection, and idle rotation | Runs `dumpScope()` (writes & deletes a temp `.jfr` file in `java.io.tmpdir`) **only** when TCP transfers occur, `JFR_DISAMBIGUATED` sees a vanished socket, or `detectEphemeralViaJfr(true)` is enabled | Attribution on transfer only |

Key invariants:
- **Fail-closed probing:** `ScopedProfiler.isSupported(options)` checks Linux, readable `/proc/self/fd`, a live `SO_COOKIE` + `TCP_INFO >= 216` socket probe, and `jdk.jfr` availability when `JFR_DISAMBIGUATED` or `detectEphemeralViaJfr` is requested. `beginScope` throws `UnsupportedPlatformException` off Linux, `IllegalStateException` on unreadable `/proc/self/fd` or missing JFR, and `UnsupportedKernelFeatureException` when `SO_COOKIE`/`TCP_INFO` is unavailable or denied.
- **Retransmission-safe math:** `logicalBytes = max(0, tcpi_bytes_sent - tcpi_bytes_retrans) + Integer.toUnsignedLong(tcpi_notsent_bytes)`, keyed by `(SO_COOKIE, st_ino)` with double-`fstat` `(st_dev, st_ino)` checks on both established and `TCP_LISTEN` sockets.
- **Causal JFR fencing:** `JfrFenceFilter` slices events strictly by `io.mazewall.ScopeFence` (`PHASE_BEGIN` / `PHASE_END`) inside JFR's own monotonic clock domain, avoiding `CLOCK_REALTIME` vs TSC skew and cross-scope bleed. Clean zero-delta scopes with default options perform **zero** JFR dumps to `/tmp`. If `dumpScope()` fails with `IOException` (e.g., read-only `/tmp`), `TCP_INFO` violations are preserved as `CallAttribution.NativeOrUnmatched` and vanished sockets fall back to `FAIL_CLOSED`.
- **Vanished sockets:** `VanishedSocketPolicy.FAIL_CLOSED` is the default (`SbobEffect.VanishedSocket` fails `assertNoTcp()` and `assertOnlyTcpTo()`). Opt-in `VanishedSocketPolicy.JFR_DISAMBIGUATED` sums matching `jdk.SocketWrite` bytes and fails closed if the `PHASE_BEGIN` fence was evicted, `jdk.DataLoss` occurred, or the dump failed.
- **No thread-lineage suppression:** JFR `jdk.SocketWrite` is strictly diagnostic and never suppresses writes by daemon thread name, because `HttpClient`, Netty, gRPC, and Kafka all execute on shared daemon pools.
- **Harness & in-JVM server exclusions:** `HarnessExclusionDetector` matches `/proc/net/tcp{,6}` peer inodes against ancestor PIDs (with a `hidepid=2` stdout flush probe fallback under recognized test runners) and excludes JDWP (`server=y`/`server=n`), `-Xrunjdwp:`, and JMX/`jmxremote.rmi.port` ports. Loopback sockets accepted by an in-JVM `TCP_LISTEN` port are excluded by default (`excludeInJvmListeningSockets = true`).
- **IP literal canonicalization:** `normalizeIpHost` uses JDK `InetAddress.ofLiteral` (zero DNS), matching compressed/expanded IPv6, bracketed IPv6, zone IDs, IPv4-mapped IPv6 (`::ffff:a.b.c.d`), and loopback variants (`localhost`, `127.0.0.1`, `127.0.1.1`, `::1`).
- **Ownership & ABI verification:** Layer 1 uses non-owning `FileDescriptor.generic` borrows (ADR-004). Host `<linux/tcp.h>` `struct tcp_info` (216-byte prefix: `tcpi_state`@0, `tcpi_notsent_bytes`@144, `tcpi_bytes_sent`@200, `tcpi_bytes_retrans`@208) and architecture-specific `struct stat` layouts are verified in `layout_oracle.c` and `CAbiLayoutOracleTest`.

## Operational Caveats

- **JVM-wide capture (serialize parallel tests):** `/proc/self/fd` observes the entire JVM process. Concurrent tests running in the same JVM will cross-contaminate scopes; serialize them (e.g., JUnit `@ResourceLock("mazewall-scoped-sbob")`).
- **Async / buffered dual-writes:** Only OS socket activity occurring between `beginScope()` and `end()` is observed. Buffered async producers (e.g., `KafkaProducer.send()` flushing after `linger.ms` or background executors running after `end()`) escape a window that closes before the write hits the socket.
- **Non-TCP effects out of scope in Layer 1:** File writes/deletes, `execve`, UDP, and `AF_UNIX` sockets are not observed by `TCP_INFO` (existing `anon_inode:[io_uring]` FDs are flagged as `SbobEffect.IoUringActivity` because `io_uring` bypasses TCP counters).
- **Numeric IP / loopback matching:** `assertOnlyTcpTo(host, port)` matches numeric IP literals and loopback names; non-loopback DNS hostnames are not resolved.
- **Optional `jdk.jfr` requirement:** Default `ScopeOptions.defaults()` works without `jdk.jfr` (reporting `NativeOrUnmatched`). `VanishedSocketPolicy.JFR_DISAMBIGUATED` and `detectEphemeralViaJfr(true)` require `jdk.jfr` with Flight Recorder enabled.
- **Opt-in `detectEphemeralViaJfr(true)`:** Writes and deletes a temporary `.jfr` file in `java.io.tmpdir` even on zero-delta scopes, and cannot distinguish a second short-lived socket targeting an already-active `(host, port)`.

## Coverage Matrix

| Testing Scenario | Tool / Mode |
|---|---|
| Transaction TCP atomicity, warm keep-alive HTTP/gRPC leaks, 2nd DB socket checkouts | `ScopedProfiler.captureScope` (`ScopeOptions.defaults()`) |
| Disambiguating idle pool evictions from dirty closed sockets | `ScopeOptions.builder().vanishedSocketPolicy(JFR_DISAMBIGUATED).build()` |
| Short-lived intra-scope `connect -> write -> close` detection | `ScopeOptions.builder().detectEphemeralViaJfr(true).build()` |
| File mutations, `execve`, UDP, read-only credential snooping | Full `MazewallProfiler.profile` / `profileProcess` (Layer 2 follow-up planned) |
| Kernel fault-injection / `EPERM` recovery tests | `:enforcer` |

## Recipes

### Java 25 Single Test
```java
@Test
void placeOrderDoesNotLeakTcpSideEffects() {
    Assumptions.assumeTrue(ScopedProfiler.isSupported());
    var sbob = ScopedProfiler.captureScope("tx", () -> checkoutService.placeOrder(cart));
    sbob.assertOnlyTcpTo(postgres.getHost(), postgres.getFirstMappedPort())
        .assertMaxActiveSockets(postgres.getFirstMappedPort(), 1);
}
```

### Spring `TransactionExecutionListener` (handles `Propagation.REQUIRED` nesting)
```java
public final class MazewallTxGuard implements TransactionExecutionListener {
    private final ThreadLocal<Deque<ScopeHandle>> scopes = ThreadLocal.withInitial(ArrayDeque::new);
    private final int dbPort;

    public MazewallTxGuard(int dbPort) { this.dbPort = dbPort; }

    @Override public void beforeBegin(TransactionExecution tx) {
        if (!tx.isNewTransaction() || !ScopedProfiler.isSupported()) return;
        scopes.get().push(ScopedProfiler.beginScope("tx"));
    }
    @Override public void afterBegin(TransactionExecution tx, Throwable failure) {
        if (tx.isNewTransaction() && failure != null && !scopes.get().isEmpty()) {
            scopes.get().pop().abort();
        }
    }
    @Override public void afterCommit(TransactionExecution tx, Throwable failure) {
        if (tx.isNewTransaction()) finish();
    }
    @Override public void afterRollback(TransactionExecution tx, Throwable failure) {
        if (tx.isNewTransaction()) finish();
    }
    private void finish() {
        var stack = scopes.get();
        if (!stack.isEmpty()) {
            stack.pop().end()
                .assertOnlyTcpTo("127.0.0.1", dbPort)
                .assertMaxActiveSockets(dbPort, 1);
        }
    }
}
```

## Verification & Dogfooding Suites

| Target Under Test | Suite | What It Verifies |
|---|---|---|
| Layer 1 `TCP_INFO`, native FFM `write(2)`, 2nd socket, vanished sockets, opt-in ephemeral JFR | `ScopedBillOfBehaviorTcpOnlyKernelTest` | Zero JFR temp dumps on clean scopes, non-zero `socketKey`, `NativeOrUnmatched`, >60 ms first-scope JFR fence, `FAIL_CLOSED` vs `JFR_DISAMBIGUATED` |
| Aborted scopes, JFR dumps, `MazewallProcess` completion/timeout/spawn errors | `ScopedFdHygieneFreshJvmTest` | Zero leaked `/proc/self/fd` `(st_dev, st_ino)` descriptors in an isolated JVM |
| Spring `TransactionExecutionListener` + HikariCP + TCP H2 | `ScopedTransactionGuardIntegrationTest` | Clean TX, clean rollback, `tx1 -> HTTP -> tx2`, mid-TX HTTP leak, dirty rollback leak, `REQUIRES_NEW` 2nd socket |
| Offline BPF compilation, daemon seccomp, BoB/SBOB YAML export & projection | `ScopedOfflineHermeticityTest` | Zero-privilege (`RuntimeDefault`-safe) `@ResourceLock` hermeticity + loopback TCP positive control |
