@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package demo.vulnapp

import com.sun.net.httpserver.HttpServer
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.SyscallBarrier
import io.mazewall.profiler.api.SyscallMatchers
import io.mazewall.profiler.api.TestProfiler
import io.mazewall.profiler.api.ViolationRule
import org.h2.tools.Server
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.datasource.DataSourceTransactionManager
import org.springframework.transaction.TransactionDefinition
import org.springframework.transaction.support.TransactionTemplate
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Real JDBC + HikariCP + Spring [TransactionTemplate] + H2 TCP server showcase for [TestProfiler].
 *
 * Runs inside an isolated child JVM via [IsolatedProcessTester] so `Two-Step TSYNC` does not
 * contaminate sibling tests in `:demos:vulnerable-web-app:test`.
 */
class JdbcTestProfilerExampleTest {
    @Test
    fun `real JDBC Spring transactions verify IoBoundary shared Connection lost updates and pool starvation`() {
        assumeTrue(TestProfiler.isUserNotifSupported(), "Requires Linux SECCOMP_RET_USER_NOTIF support")
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "jdbcShowcaseBody")
    }

    fun jdbcShowcaseBody() {
        val h2Server = Server.createTcpServer("-tcp", "-tcpPort", "0", "-ifNotExists").start()
        val dbPort = h2Server.port
        val jdbcUrl = "jdbc:h2:tcp://127.0.0.1:$dbPort/mem:jdbc_test_profiler;DB_CLOSE_DELAY=-1"

        val httpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        httpServer.createContext("/charge") { exchange ->
            val body = "ok".toByteArray(StandardCharsets.UTF_8)
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        httpServer.start()
        val httpPort = httpServer.address.port
        val httpUri = URI.create("http://127.0.0.1:$httpPort/charge")
        val httpClient = HttpClient.newHttpClient()

        val hikari = createPool(jdbcUrl, maxPoolSize = 4, minIdle = 2)
        val singleConnPool = createPool(jdbcUrl, maxPoolSize = 1, minIdle = 1)
        val asyncPool = Executors.newFixedThreadPool(2)
        val racePool = Executors.newFixedThreadPool(2)
        val orphanFile = Files.createTempFile("mazewall-jdbc-orphan-", ".tmp")

        try {
            val jdbc = JdbcTemplate(hikari)
            jdbc.execute("CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, item VARCHAR(64))")
            jdbc.execute("CREATE TABLE IF NOT EXISTS wallets (id INT PRIMARY KEY, balance INT NOT NULL)")
            jdbc.update("DELETE FROM orders")
            jdbc.update("DELETE FROM wallets")
            jdbc.update("INSERT INTO wallets(id, balance) VALUES (?, ?)", 1, 100)

            // Prewarm pooled DB connections and keep-alive HTTP client before assertions.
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
            val warmedAsync =
                (1..2).map {
                    asyncPool.submit { }
                }
            warmedAsync.forEach { it.get(5L, TimeUnit.SECONDS) }

            val txManager = DataSourceTransactionManager(hikari)
            val txRequired =
                TransactionTemplate(txManager).apply {
                    propagationBehavior = TransactionDefinition.PROPAGATION_REQUIRED
                }
            val singleTxTemplate =
                TransactionTemplate(DataSourceTransactionManager(singleConnPool)).apply {
                    propagationBehavior = TransactionDefinition.PROPAGATION_REQUIRED
                }
            val singleJdbc = JdbcTemplate(singleConnPool)

            // 1A: Clean Spring transaction passes I/O hygiene and roundtrip budget.
            verifyCleanSpringTx(dbPort, txRequired, jdbc)

            // 1B: Dirty Spring transaction (mid-TX HTTP + post-commit orphaned disk write).
            verifyDirtySpringTx(dbPort, txRequired, jdbc, httpClient, httpUri, asyncPool, orphanFile)

            // 1C: Unsafe cross-thread sharing of a single checked-out JDBC Connection.
            verifySharedJdbcConnection(dbPort, hikari, asyncPool)

            // 2A: Deterministic 5/5 lost updates on H2 TCP with zero production hooks.
            verifyDeterministicLostUpdates(dbPort, txRequired, jdbc, racePool)

            // 2B: HikariCP maximumPoolSize=1 starvation trips BarrierTimeoutException with pool diagnostic.
            verifyPoolStarvationTimeout(dbPort, singleTxTemplate, singleJdbc, racePool)
        } finally {
            TestProfiler.shutdown()
            asyncPool.shutdownNow()
            racePool.shutdownNow()
            asyncPool.awaitTermination(5L, TimeUnit.SECONDS)
            racePool.awaitTermination(5L, TimeUnit.SECONDS)
            runCatching { singleConnPool.close() }
            runCatching { hikari.close() }
            runCatching { httpClient.close() }
            runCatching { httpServer.stop(0) }
            runCatching { h2Server.stop() }
            Files.deleteIfExists(orphanFile)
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
        TestProfiler.assertIoBoundary(cleanSpec) {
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
        asyncPool: java.util.concurrent.ExecutorService,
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
                TestProfiler.assertIoBoundary(dirtySpec) {
                    val scopeId = TestProfiler.currentScopeId()
                    val wrappedAsync = TestProfiler.wrap(asyncPool, scopeId)
                    try {
                        txRequired.executeWithoutResult {
                            jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 2, "dirty-order")
                            assertEquals(200, callHttp(httpClient, httpUri))
                            wrappedAsync.execute {
                                try {
                                    check(txReturned.await(5L, TimeUnit.SECONDS)) { "Timed out waiting for TX return" }
                                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(30L))
                                    Files.writeString(orphanFile, "late-tx-orphan")
                                    orphanDone.complete(null)
                                } catch (ex: Throwable) {
                                    orphanDone.completeExceptionally(ex)
                                }
                            }
                        }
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
        asyncPool: java.util.concurrent.ExecutorService,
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
                TestProfiler.assertIoBoundary(sharingSpec) {
                    val scopeId = TestProfiler.currentScopeId()
                    hikari.connection.use { sharedConn ->
                        sharedConn.createStatement().use { stmt ->
                            stmt.executeQuery("SELECT 1").use { rs -> assertTrue(rs.next()) }
                        }
                        val childFuture =
                            asyncPool.submit<Boolean> {
                                TestProfiler.enterTask(scopeId).use {
                                    sharedConn.createStatement().use { stmt ->
                                        stmt.executeQuery("SELECT 1").use { rs -> rs.next() }
                                    }
                                }
                            }
                        assertTrue(childFuture.get(5L, TimeUnit.SECONDS))
                    }
                }
            }
        val rules = err.violations.map { it.rule }.toSet()
        assertTrue(
            ViolationRule.CONCURRENT_FD_SHARING in rules,
            "Expected CONCURRENT_FD_SHARING in $rules (${err.message})",
        )
    }

    private fun verifyDeterministicLostUpdates(
        dbPort: Int,
        txRequired: TransactionTemplate,
        jdbc: JdbcTemplate,
        racePool: java.util.concurrent.ExecutorService,
    ) {
        // H2 TCP (`org.h2.value.Transfer.writeString`) encodes SQL strings as UTF-16BE (2 bytes/char),
        // unlike PostgreSQL/MySQL plaintext wire protocols which use direct ASCII substrings.
        val h2Utf16BeSql = String("UPDATE wallets SET balance".toByteArray(StandardCharsets.UTF_16BE), StandardCharsets.ISO_8859_1)
        val runs = 5
        var lostUpdateHits = 0
        repeat(runs) {
            jdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
            val barrier =
                SyscallBarrier
                    .builder()
                    .parties(2)
                    .timeout(Duration.ofSeconds(3))
                    .matcher(SyscallMatchers.socketWriteContaining(dbPort, h2Utf16BeSql))
                    .build()
            val results =
                TestProfiler.withBarrier(barrier) {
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
        racePool: java.util.concurrent.ExecutorService,
    ) {
        singleJdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", 100)
        val h2Utf16BeSql = String("UPDATE wallets SET balance".toByteArray(StandardCharsets.UTF_16BE), StandardCharsets.ISO_8859_1)
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofMillis(600L))
                .matcher(SyscallMatchers.socketWriteContaining(dbPort, h2Utf16BeSql))
                .build()
        val timeout =
            assertFailsWith<BarrierTimeoutException> {
                TestProfiler.withBarrier(barrier) {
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
                jdbc.update("UPDATE wallets SET balance = ? WHERE id = 1", current - amount) == 1
            }
        } ?: false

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
            },
        )

    private fun callHttp(
        client: HttpClient,
        uri: URI,
    ): Int =
        client
            .send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.discarding())
            .statusCode()
}
