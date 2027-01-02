@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package demo.vulnapp

import com.sun.net.httpserver.HttpServer
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import com.zaxxer.hikari.SQLExceptionOverride
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import org.h2.tools.Server
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.springframework.dao.DataAccessException
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.datasource.DataSourceTransactionManager
import org.springframework.transaction.TransactionDefinition
import org.springframework.transaction.TransactionException
import org.springframework.transaction.support.TransactionTemplate
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.sql.SQLException
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Real JDBC + HikariCP + Spring [TransactionTemplate] + H2 TCP server showcase for [KernelHound].
 *
 * Copy-pasteable guide covering:
 * - Once-per-suite [KernelHound.wrap] and [KernelHound.wrapThreadFactory] scope propagation (no manual `enterTask`).
 * - Clean and dirty Spring transactions (mid-TX HTTP + post-commit orphaned disk write).
 * - Unsafe cross-thread sharing of a single checked-out JDBC `Connection` on a virtual thread.
 * - Hidden `PROPAGATION_REQUIRES_NEW` 2nd-socket checkout caught by [IoBoundarySpec.Builder.maxActiveDbSockets].
 * - Clean sequential HikariCP pool reuse (`D_LC7`) with zero false positives.
 * - Protocol-agnostic [SyscallMatchers.socketWriteFromStack] barriers with [BarrierReleaseOrder.FIFO_STAGGERED]
 *   for deterministic 5/5 lost updates and `maximumPoolSize = 1` starvation diagnostics.
 * - Mid-transaction `-ECONNRESET` fault injection nested inside `assertIoBoundary` with retry durability proof
 *   (and documents the real `h2-2.4.240` `SessionRemote.removeServer` socket-close omission).
 *
 * Runs inside an isolated child JVM via [IsolatedProcessTester] so `Two-Step TSYNC` does not
 * contaminate sibling tests in `:demos:vulnerable-web-app:test`.
 */
class JdbcTestProfilerExampleTest {
    @Test
    fun `real JDBC Spring transactions verify IoBoundary shared Connection lost updates and pool starvation`() {
        assumeTrue(KernelHound.isUserNotifSupported(), "Requires Linux SECCOMP_RET_USER_NOTIF support")
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "jdbcShowcaseBody")
    }

    fun jdbcShowcaseBody() {
        val h2Server = Server.createTcpServer("-tcp", "-tcpPort", "0", "-ifNotExists").start()
        val dbPort = h2Server.port
        val jdbcUrl = "jdbc:h2:tcp://127.0.0.1:$dbPort/mem:jdbc_test_profiler;DB_CLOSE_DELAY=-1"

        val httpServer = startChargeHttpServer()
        val httpUri = URI.create("http://127.0.0.1:${httpServer.address.port}/charge")
        val httpClient = HttpClient.newHttpClient()

        val hikari = createPool(jdbcUrl, maxPoolSize = 4, minIdle = 2)
        val singleConnPool = createPool(jdbcUrl, maxPoolSize = 1, minIdle = 1)
        // Wrap reusable executors and virtual-thread factories once per suite for automatic dynamic scope propagation.
        val asyncPool = KernelHound.wrap(Executors.newFixedThreadPool(2))
        val sequentialPool = KernelHound.wrap(Executors.newVirtualThreadPerTaskExecutor())
        val virtualThreadFactory = KernelHound.wrapThreadFactory(Thread.ofVirtual().factory())
        val racePool = Executors.newFixedThreadPool(2)
        val orphanFile = Files.createTempFile("mazewall-jdbc-orphan-", ".tmp")

        try {
            val jdbc = JdbcTemplate(hikari)
            val singleJdbc = JdbcTemplate(singleConnPool)
            initSchemaAndWarmPools(jdbc, hikari, singleConnPool, httpClient, httpUri, asyncPool)

            val txManager = DataSourceTransactionManager(hikari)
            val txRequired = txTemplate(txManager, TransactionDefinition.PROPAGATION_REQUIRED)
            val txRequiresNew = txTemplate(txManager, TransactionDefinition.PROPAGATION_REQUIRES_NEW)
            val singleTxTemplate = txTemplate(DataSourceTransactionManager(singleConnPool), TransactionDefinition.PROPAGATION_REQUIRED)

            // 1A: Clean Spring transaction passes I/O hygiene and roundtrip budget.
            verifyCleanSpringTx(dbPort, txRequired, jdbc)

            // 1B: Dirty Spring transaction (mid-TX HTTP + post-commit orphaned disk write).
            verifyDirtySpringTx(dbPort, txRequired, jdbc, httpClient, httpUri, asyncPool, orphanFile)

            // 1C: Unsafe cross-thread sharing of a single checked-out JDBC Connection on a wrapped virtual thread.
            verifySharedJdbcConnection(dbPort, hikari, virtualThreadFactory)

            // 1D: Hidden PROPAGATION_REQUIRES_NEW 2nd-socket checkout trips MAX_ACTIVE_DB_SOCKETS_EXCEEDED.
            verifyRequiresNewSecondSocket(dbPort, txRequired, txRequiresNew, jdbc)

            // 1E: Clean sequential HikariCP pool reuse (D_LC7) across distinct wrapped tasks passes with 0 false positives.
            verifySequentialHikariPoolReuse(dbPort, singleTxTemplate, singleJdbc, sequentialPool)

            // 2A: Deterministic 5/5 lost updates on H2 TCP with protocol-agnostic stack matching and FIFO_STAGGERED release.
            verifyDeterministicLostUpdates(dbPort, txRequired, jdbc, racePool)

            // 2B: HikariCP maximumPoolSize=1 starvation trips BarrierTimeoutException with pool diagnostic.
            verifyPoolStarvationTimeout(dbPort, singleTxTemplate, singleJdbc, racePool)

            // 3A: Mid-transaction -ECONNRESET fault injection nested inside assertIoBoundary with retry durability proof.
            verifyMidTxEconnresetRetry(dbPort, txRequired, jdbc)
        } finally {
            shutdownExecutor(asyncPool)
            shutdownExecutor(sequentialPool)
            shutdownExecutor(racePool)
            closeIgnoringException { singleConnPool.close() }
            closeIgnoringException { hikari.close() }
            closeIgnoringException { httpClient.close() }
            closeIgnoringException { httpServer.stop(0) }
            closeIgnoringException { h2Server.stop() }
            closeIgnoringException { Files.deleteIfExists(orphanFile) }
            // IsolatedTestRunner exits via System.exit(0) without a JUnit LauncherSession/TestPlan,
            // so omitting manual KernelHound.shutdown() here exercises the JVM shutdown-hook fallback.
            // Automatic TestProfilerTestPlanCleanupListener teardown is covered by TestProfilerMultiClassReuseKernelTest.
        }
    }

    private fun verifyCleanSpringTx(
        dbPort: Int,
        txRequired: TransactionTemplate,
        jdbc: JdbcTemplate,
    ) {
        val cleanSpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-clean-tx")
                .dbPorts(setOf(dbPort))
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .forbidConcurrentFdSharing(true)
                .forbidOrphanedAsyncIo(true)
                .maxDbRoundtrips(12)
                .build()
        KernelHound.assertIoBoundary(cleanSpec) {
            txRequired.executeWithoutResult {
                jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 1, "clean-order")
            }
        }
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM orders WHERE id = 1", Int::class.java))
    }

    private fun verifyDirtySpringTx(
        dbPort: Int,
        txRequired: TransactionTemplate,
        jdbc: JdbcTemplate,
        httpClient: HttpClient,
        httpUri: URI,
        asyncPool: ExecutorService,
        orphanFile: Path,
    ) {
        val dirtySpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-dirty-tx")
                .dbPorts(setOf(dbPort))
                .forbidExternalNetwork(true)
                .forbidOrphanedAsyncIo(true)
                .orphanWindow(Duration.ofMillis(300L))
                .build()
        val txReturned = CountDownLatch(1)
        val orphanDone = CompletableFuture<Void>()
        val err =
            assertFailsWith<MazewallAssertionError> {
                KernelHound.assertIoBoundary(dirtySpec) {
                    try {
                        executeDirtyTxWithOrphan(txRequired, jdbc, httpClient, httpUri, asyncPool, txReturned, orphanFile, orphanDone)
                    } finally {
                        txReturned.countDown()
                    }
                }
            }
        orphanDone.get(5L, TimeUnit.SECONDS)
        val rules = err.violations.map { it.rule }.toSet()
        assertTrue(
            ViolationRule.FORBID_EXTERNAL_NETWORK in rules,
            "Expected FORBID_EXTERNAL_NETWORK in $rules (${err.message})",
        )
        assertTrue(
            ViolationRule.ORPHANED_ASYNC_IO in rules,
            "Expected ORPHANED_ASYNC_IO in $rules (${err.message})",
        )
        assertTrue(
            err.violations.any { v -> v.stackTrace.any { it.className.contains("JdbcTestProfilerExampleTest") } },
            "Expected Java stack frame from JdbcTestProfilerExampleTest in ${err.message}",
        )
    }

    private fun verifySharedJdbcConnection(
        dbPort: Int,
        hikari: HikariDataSource,
        virtualThreadFactory: ThreadFactory,
    ) {
        val sharingSpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-shared-connection")
                .dbPorts(setOf(dbPort))
                .forbidConcurrentFdSharing(true)
                .build()
        val err =
            assertFailsWith<MazewallAssertionError> {
                KernelHound.assertIoBoundary(sharingSpec) {
                    hikari.connection.use { sharedConn ->
                        sharedConn.createStatement().use { stmt ->
                            stmt.executeQuery("SELECT 1").use { rs -> assertTrue(rs.next()) }
                        }
                        val childTask =
                            FutureTask {
                                sharedConn.createStatement().use { stmt ->
                                    stmt.executeQuery("SELECT 1").use { rs -> rs.next() }
                                }
                            }
                        val childThread = virtualThreadFactory.newThread(childTask)
                        childThread.start()
                        try {
                            assertTrue(childTask.get(5L, TimeUnit.SECONDS))
                        } finally {
                            childThread.join(TimeUnit.SECONDS.toMillis(5L))
                        }
                    }
                }
            }
        val rules = err.violations.map { it.rule }.toSet()
        assertTrue(
            ViolationRule.CONCURRENT_FD_SHARING in rules,
            "Expected CONCURRENT_FD_SHARING in $rules (${err.message})",
        )
    }

    private fun verifyRequiresNewSecondSocket(
        dbPort: Int,
        txRequired: TransactionTemplate,
        txRequiresNew: TransactionTemplate,
        jdbc: JdbcTemplate,
    ) {
        // Outer PROPAGATION_REQUIRED suspends (not releases) its connection when PROPAGATION_REQUIRES_NEW opens,
        // forcing a 2nd physical HikariCP socket checkout that can silently deadlock small pools under load.
        val singleSocketSpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-requires-new-second-socket")
                .dbPorts(setOf(dbPort))
                .maxActiveDbSockets(1)
                .build()
        val err =
            assertFailsWith<MazewallAssertionError> {
                KernelHound.assertIoBoundary(singleSocketSpec) {
                    txRequired.executeWithoutResult {
                        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM wallets", Int::class.java))
                        txRequiresNew.executeWithoutResult {
                            assertEquals(1, jdbc.queryForObject("SELECT 1", Int::class.java))
                        }
                    }
                }
            }
        val rules = err.violations.map { it.rule }.toSet()
        assertTrue(
            ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED in rules,
            "Expected MAX_ACTIVE_DB_SOCKETS_EXCEEDED in $rules (${err.message})",
        )
    }

    private fun verifySequentialHikariPoolReuse(
        dbPort: Int,
        singleTxTemplate: TransactionTemplate,
        singleJdbc: JdbcTemplate,
        sequentialPool: ExecutorService,
    ) {
        singleJdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
        // D_LC7: Dispatch BOTH tasks on the wrapped worker pool so task 1 exits runInTask before task 2 runs.
        // Never run task 1 on the scope-opening thread: the opener stays active for the whole assertIoBoundary window.
        val reuseSpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-sequential-pool-reuse")
                .dbPorts(setOf(dbPort))
                .forbidConcurrentFdSharing(true)
                .build()
        KernelHound.assertIoBoundary(reuseSpec) {
            val firstThreadId =
                sequentialPool
                    .submit<Long> {
                        singleTxTemplate.executeWithoutResult {
                            assertEquals(100, singleJdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java))
                        }
                        Thread.currentThread().threadId()
                    }.get(5L, TimeUnit.SECONDS)
            val secondThreadId =
                sequentialPool
                    .submit<Long> {
                        singleTxTemplate.executeWithoutResult {
                            assertEquals(100, singleJdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java))
                        }
                        Thread.currentThread().threadId()
                    }.get(5L, TimeUnit.SECONDS)
            assertTrue(
                firstThreadId != secondThreadId,
                "Expected sequential pool reuse across distinct logical threads, got $firstThreadId twice",
            )
        }
    }

    private fun verifyDeterministicLostUpdates(
        dbPort: Int,
        txRequired: TransactionTemplate,
        jdbc: JdbcTemplate,
        racePool: ExecutorService,
    ) {
        // Protocol-agnostic stack matching works uniformly across H2 UTF-16BE, TLS/HTTPS, and binary wire protocols.
        // Target writeWalletBalance (not withdrawWallet) so both callers pass SET AUTOCOMMIT FALSE and SELECT balance
        // before holding at H2's CommandRemote statement prepare/execute write (SESSION_PREPARE_READ_PARAMS2 or
        // COMMAND_EXECUTE_UPDATE); FIFO_STAGGERED then commits the two stale writes cleanly 5/5 times.
        val runs = 5
        var lostUpdateHits = 0
        repeat(runs) {
            jdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
            val barrier =
                SyscallBarrier
                    .builder()
                    .parties(2)
                    .timeout(Duration.ofSeconds(3))
                    .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.SocketWrite(dbPort),
                        StackFrameFilter.Matching.of("demo.vulnapp.", "writeWalletBalance"),
                    ),
                )
                    .releaseOrder(BarrierReleaseOrder.FIFO_STAGGERED)
                    .staggerDelay(Duration.ofMillis(10L))
                    .build()
            val results =
                KernelHound.withBarrier(barrier) {
                    val f1 = racePool.submit<Boolean> { withdrawWallet(txRequired, jdbc, amount = 80) }
                    val f2 = racePool.submit<Boolean> { withdrawWallet(txRequired, jdbc, amount = 80) }
                    listOf(f1.get(5L, TimeUnit.SECONDS), f2.get(5L, TimeUnit.SECONDS))
                }
            val finalBalance = jdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java)
            if (results == listOf(true, true) && finalBalance == 20) {
                lostUpdateHits++
            }
        }
        assertEquals(runs, lostUpdateHits, "Expected $runs/$runs deterministic JDBC lost updates")
    }

    private fun verifyPoolStarvationTimeout(
        dbPort: Int,
        singleTxTemplate: TransactionTemplate,
        singleJdbc: JdbcTemplate,
        racePool: ExecutorService,
    ) {
        singleJdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofMillis(600L))
                .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.SocketWrite(dbPort),
                        StackFrameFilter.Matching.of("demo.vulnapp.", "writeWalletBalance"),
                    ),
                )
                .build()
        val timeout =
            assertFailsWith<BarrierTimeoutException> {
                KernelHound.withBarrier(barrier) {
                    val f1 = racePool.submit<Boolean> { withdrawWallet(singleTxTemplate, singleJdbc, amount = 80) }
                    val f2 = racePool.submit<Boolean> { withdrawWallet(singleTxTemplate, singleJdbc, amount = 80) }
                    listOf(f1.get(5L, TimeUnit.SECONDS), f2.get(5L, TimeUnit.SECONDS))
                }
            }
        assertEquals(1, timeout.arrivedParties, "Expected exactly 1 party holding the sole pooled connection: ${timeout.message}")
        assertEquals(2, timeout.expectedParties)
        assertTrue(
            timeout.message.orEmpty().contains("connection pool"),
            "Expected connection pool starvation hint in message: ${timeout.message}",
        )
    }

    private fun verifyMidTxEconnresetRetry(
        dbPort: Int,
        txRequired: TransactionTemplate,
        jdbc: JdbcTemplate,
    ) {
        jdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
        // Reuse the suite-level hikari pool (maxPoolSize=4, minIdle=2) with forbidFdLeaks(false):
        // Bytecode of h2-2.4.240 (org.h2.engine.SessionRemote.removeServer) removes a faulted Transfer from
        // transferList on IOException without calling Transfer.close() (and JdbcConnection.abort is a no-op),
        // leaving the dead loopback TCP socket open until GC/Cleaner. Keeping forbidFdLeaks(false) avoids flaky
        // GC-dependent FD_LEAK_DETECTED while still enforcing DB boundary, network, DNS, disk, and orphan checks.
        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("jdbc-econnreset-retry")
                .dbPorts(setOf(dbPort))
                .forbidExternalNetwork(true)
                .forbidDnsLookups(true)
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .forbidFdLeaks(false)
                .forbidOrphanedAsyncIo(true)
                .orphanWindow(Duration.ofMillis(200L))
                .build()
        val fault =
            SyscallFault
                .builder()
                .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.SocketWrite(dbPort),
                        StackFrameFilter.Matching.of("demo.vulnapp.", "writeWalletBalance"),
                    ),
                )
                .errno(FaultErrno.Standard.ECONNRESET)
                .maxInjections(1)
                .build()
        KernelHound.assertIoBoundary(ioSpec) {
            // Confirm pooled connection is warm so -ECONNRESET faults writeWalletBalance's CommandRemote write
            // (SESSION_PREPARE_READ_PARAMS2 / COMMAND_EXECUTE_UPDATE), not TCP connect/handshake.
            assertEquals(100, jdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java))
            val faultResult =
                KernelHound.withFault(fault) {
                    executeWithdrawWithSingleRetry(txRequired, jdbc, amount = 30)
                } ?: error("Expected live Linux seccomp_unotify support")
            assertTrue(faultResult.value, "Expected retry attempt to succeed after transient ECONNRESET")
            assertEquals(1, faultResult.injected.size, "Expected exactly 1 injected ECONNRESET: $faultResult")
            val arrival = faultResult.injected.single()
            assertEquals(FaultErrno.Standard.ECONNRESET, arrival.errno)
            assertEquals("ECONNRESET", arrival.errnoName)
            assertTrue(arrival.syscallName in TCP_WRITE_SYSCALLS, "Unexpected TCP write syscall: ${arrival.syscallName}")
            assertTrue(!arrival.matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame in $arrival")
        }
        // Verify that the retry durably committed and attempt 1 did not double-withdraw.
        assertEquals(70, jdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java))
    }

    private fun executeWithdrawWithSingleRetry(
        txTemplate: TransactionTemplate,
        jdbc: JdbcTemplate,
        amount: Int,
    ): Boolean {
        var firstFailure: Exception? = null
        val firstOk =
            try {
                withdrawWallet(txTemplate, jdbc, amount)
            } catch (ex: DataAccessException) {
                firstFailure = ex
                false
            } catch (ex: TransactionException) {
                // Spring wraps rollback failure on an evicted/broken HikariCP connection in TransactionSystemException.
                firstFailure = ex
                false
            } catch (ex: SQLException) {
                firstFailure = ex
                false
            }
        assertTrue(!firstOk, "Attempt 1 must fail under injected ECONNRESET")
        assertNotNull(firstFailure, "Expected DataAccessException, TransactionException, or SQLException on Attempt 1")
        return withdrawWallet(txTemplate, jdbc, amount)
    }

    private fun withdrawWallet(
        txTemplate: TransactionTemplate,
        jdbc: JdbcTemplate,
        amount: Int,
    ): Boolean =
        txTemplate.execute {
            val current = jdbc.queryForObject("SELECT balance FROM wallets WHERE id = 1", Int::class.java) ?: 0
            if (current < amount) {
                false
            } else {
                writeWalletBalance(jdbc, current - amount) == 1
            }
        } ?: false

    // Kept as a dedicated non-inline method so socketWriteFromStack matches only H2's CommandRemote statement
    // prepare/execute write (SESSION_PREPARE_READ_PARAMS2 / COMMAND_EXECUTE_UPDATE), after SELECT balance.
    private fun writeWalletBalance(
        jdbc: JdbcTemplate,
        newBalance: Int,
    ): Int = jdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", newBalance)
}

private val TCP_WRITE_SYSCALLS: Set<String> = setOf("write", "writev", "sendto", "sendmsg", "sendmmsg")

private fun startChargeHttpServer(): HttpServer {
    val httpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    httpServer.createContext("/charge") { exchange ->
        val body = "ok".toByteArray(StandardCharsets.UTF_8)
        exchange.sendResponseHeaders(200, body.size.toLong())
        exchange.responseBody.use { it.write(body) }
    }
    httpServer.start()
    return httpServer
}

private fun initSchemaAndWarmPools(
    jdbc: JdbcTemplate,
    hikari: HikariDataSource,
    singleConnPool: HikariDataSource,
    httpClient: HttpClient,
    httpUri: URI,
    asyncPool: ExecutorService,
) {
    jdbc.execute("CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, item VARCHAR(64))")
    jdbc.execute("CREATE TABLE IF NOT EXISTS wallets (id INT PRIMARY KEY, balance INT NOT NULL)")
    jdbc.update("DELETE FROM orders")
    jdbc.update("DELETE FROM wallets")
    jdbc.update("INSERT INTO wallets(id, balance) VALUES (?, ?)", 1, 100)

    // Prewarm pooled DB connections, keep-alive HTTP client, and fixed worker threads before assertions.
    hikari.connection.use { c1 ->
        hikari.connection.use { c2 ->
            c1.createStatement().execute("SELECT 1")
            c2.createStatement().execute("SELECT 1")
        }
    }
    singleConnPool.connection.use { conn ->
        conn.createStatement().execute("SELECT 1")
    }
    assertEquals(200, callHttp(httpClient, httpUri))
    val warmedAsync = (1..2).map { asyncPool.submit { } }
    warmedAsync.forEach { it.get(5L, TimeUnit.SECONDS) }
}

private fun executeDirtyTxWithOrphan(
    txRequired: TransactionTemplate,
    jdbc: JdbcTemplate,
    httpClient: HttpClient,
    httpUri: URI,
    asyncPool: ExecutorService,
    txReturned: CountDownLatch,
    orphanFile: Path,
    orphanDone: CompletableFuture<Void>,
) {
    txRequired.executeWithoutResult {
        jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 2, "dirty-order")
        assertEquals(200, callHttp(httpClient, httpUri))
        asyncPool.execute {
            try {
                check(txReturned.await(5L, TimeUnit.SECONDS)) { "Timed out waiting for TX return" }
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
                Files.writeString(orphanFile, "late-tx-orphan")
                orphanDone.complete(null)
            } catch (ex: Error) {
                orphanDone.completeExceptionally(ex)
                throw ex
            } catch (ex: Exception) {
                orphanDone.completeExceptionally(ex)
            }
        }
    }
}

private fun txTemplate(
    txManager: DataSourceTransactionManager,
    propagationBehavior: Int,
): TransactionTemplate =
    TransactionTemplate(txManager).apply {
        this.propagationBehavior = propagationBehavior
    }

private fun createPool(
    jdbcUrl: String,
    maxPoolSize: Int,
    minIdle: Int,
): HikariDataSource =
    HikariDataSource(
        HikariConfig().apply {
            this.jdbcUrl = jdbcUrl
            username = "sa"
            password = ""
            maximumPoolSize = maxPoolSize
            minimumIdle = minIdle
            connectionTimeout = 5_000L
            // H2 2.4.240 emits non-standard SQLState "90067"/"90121" (not "08xxx") on broken/closed sessions,
            // bypassing HikariCP ProxyConnection's default eviction check so retries within aliveBypassWindowMs
            // (500ms) would otherwise receive the dead JdbcConnection.
            exceptionOverride =
                object : SQLExceptionOverride {
                    override fun adjudicate(sqlException: SQLException): SQLExceptionOverride.Override =
                        if (sqlException.errorCode == 90067 || sqlException.errorCode == 90121) {
                            SQLExceptionOverride.Override.MUST_EVICT
                        } else {
                            SQLExceptionOverride.Override.CONTINUE_EVICT
                        }
                }
        },
    )

private fun closeIgnoringException(closeAction: () -> Unit) {
    try {
        closeAction()
    } catch (_: Exception) {
        // Best-effort teardown so remaining resources still close; java.lang.Error propagates.
    }
}

private fun shutdownExecutor(executor: ExecutorService) {
    executor.shutdownNow()
    try {
        if (!executor.awaitTermination(5L, TimeUnit.SECONDS)) {
            System.err.println("WARNING: executor $executor did not terminate within 5s")
        }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

private fun callHttp(
    client: HttpClient,
    uri: URI,
): Int =
    client
        .send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.discarding())
        .statusCode()
