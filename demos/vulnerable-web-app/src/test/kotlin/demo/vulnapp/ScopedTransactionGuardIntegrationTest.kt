@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package demo.vulnapp

import com.sun.net.httpserver.HttpServer
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ScopedProfiler
import org.h2.tools.Server
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.jdbc.datasource.DataSourceTransactionManager
import org.springframework.transaction.TransactionDefinition
import org.springframework.transaction.TransactionExecution
import org.springframework.transaction.TransactionExecutionListener
import org.springframework.transaction.support.TransactionTemplate
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * End-to-end Spring `TransactionExecutionListener` integration test using real HikariCP,
 * TCP H2, and a warm keep-alive JDK `HttpClient` against a local `HttpServer`.
 */
class ScopedTransactionGuardIntegrationTest {
    @Test
    fun `TransactionExecutionListener verifies clean TX rollback inter-TX HTTP mid-TX HTTP and REQUIRES_NEW`() {
        assumeTrue(ScopedProfiler.isSupported(), "Requires Linux TCP_INFO + SO_COOKIE support")

        val h2Server = Server.createTcpServer("-tcp", "-tcpPort", "0", "-ifNotExists").start()
        val dbPort = h2Server.port
        val jdbcUrl = "jdbc:h2:tcp://127.0.0.1:$dbPort/mem:scoped_tx_guard;DB_CLOSE_DELAY=-1"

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

        val hikari = HikariDataSource(
            HikariConfig().apply {
                this.jdbcUrl = jdbcUrl
                username = "sa"
                password = ""
                maximumPoolSize = 4
                minimumIdle = 2
            },
        )

        try {
            val jdbc = JdbcTemplate(hikari)
            jdbc.execute("CREATE TABLE IF NOT EXISTS orders (id INT PRIMARY KEY, item VARCHAR(64))")

            // Warm up two pooled DB connections and one keep-alive HTTP connection before measuring.
            hikari.connection.use { c1 ->
                hikari.connection.use { c2 ->
                    c1.createStatement().execute("SELECT 1")
                    c2.createStatement().execute("SELECT 1")
                }
            }
            assertEquals(200, callHttp(httpClient, httpUri))

            val txManager = DataSourceTransactionManager(hikari)
            val guard = MazewallTxGuard(dbPort = dbPort, maxSocketsPerTx = 1)
            txManager.addListener(guard)

            val txRequired = TransactionTemplate(txManager).apply {
                propagationBehavior = TransactionDefinition.PROPAGATION_REQUIRED
            }
            val txRequiresNew = TransactionTemplate(txManager).apply {
                propagationBehavior = TransactionDefinition.PROPAGATION_REQUIRES_NEW
            }

            // 1. Clean transaction (including nested PROPAGATION_REQUIRED) passes with 0 false positives.
            txRequired.executeWithoutResult {
                jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 1, "book")
                txRequired.executeWithoutResult {
                    jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 2, "pen")
                }
            }

            // 2. Clean rollback passes with 0 false positives.
            txRequired.executeWithoutResult { status ->
                jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 20, "rolled-back")
                status.setRollbackOnly()
            }

            // 3. Orchestrator tx1 -> HTTP -> tx2 passes cleanly (HTTP runs between open windows).
            txRequired.executeWithoutResult {
                jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 3, "pre-http")
            }
            assertEquals(200, callHttp(httpClient, httpUri))
            txRequired.executeWithoutResult {
                jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 4, "post-http")
            }

            // 4. Warm keep-alive HTTP call INSIDE an active transaction fails with non-zero kernel cookie.
            val httpLeak = assertThrows<SbobAssertionError> {
                txRequired.executeWithoutResult {
                    jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 5, "mid-http")
                    assertEquals(200, callHttp(httpClient, httpUri))
                }
            }
            val leakMsg = httpLeak.message.orEmpty()
            assertContains(leakMsg, ":$httpPort")
            assertContains(leakMsg, "cookie=")
            assertFalse(
                leakMsg.contains("cookie=0x0,") || leakMsg.contains("cookie=0,"),
                "Expected warm keep-alive TCP_INFO detection (non-zero cookie): $leakMsg",
            )

            // 5. Dirty rollback (HTTP call inside a rolled-back TX) STILL fails.
            val rollbackLeak = assertThrows<SbobAssertionError> {
                txRequired.executeWithoutResult { status ->
                    jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 21, "dirty-rollback")
                    assertEquals(200, callHttp(httpClient, httpUri))
                    status.setRollbackOnly()
                }
            }
            assertContains(rollbackLeak.message.orEmpty(), ":$httpPort")

            // 6. Nested PROPAGATION_REQUIRES_NEW checks out a 2nd HikariCP TCP socket mid-transaction.
            val secondSocket = assertThrows<SbobAssertionError> {
                txRequired.executeWithoutResult {
                    jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 6, "outer")
                    txRequiresNew.executeWithoutResult {
                        jdbc.update("INSERT INTO orders(id, item) VALUES (?, ?)", 7, "inner")
                    }
                }
            }
            assertContains(secondSocket.message.orEmpty(), "distinct active TCP socket")
        } finally {
            runCatching { hikari.close() }
            runCatching { httpClient.close() }
            runCatching { httpServer.stop(0) }
            runCatching { h2Server.stop() }
        }
    }

    private fun callHttp(
        client: HttpClient,
        uri: URI,
    ): Int =
        client
            .send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.discarding())
            .statusCode()

    private class MazewallTxGuard(
        private val dbPort: Int,
        private val maxSocketsPerTx: Int,
    ) : TransactionExecutionListener {
        private val scopes = ThreadLocal.withInitial { ArrayDeque<ScopeHandle>() }

        override fun beforeBegin(transaction: TransactionExecution) {
            if (transaction.isNewTransaction && ScopedProfiler.isSupported()) {
                scopes.get().push(ScopedProfiler.begin("tx"))
            }
        }

        override fun afterBegin(
            transaction: TransactionExecution,
            beginFailure: Throwable?,
        ) {
            if (transaction.isNewTransaction && beginFailure != null && scopes.get().isNotEmpty()) {
                scopes.get().pop().abort()
            }
        }

        override fun afterCommit(
            transaction: TransactionExecution,
            commitFailure: Throwable?,
        ) {
            if (transaction.isNewTransaction) finish()
        }

        override fun afterRollback(
            transaction: TransactionExecution,
            rollbackFailure: Throwable?,
        ) {
            if (transaction.isNewTransaction) finish()
        }

        private fun finish() {
            val stack = scopes.get()
            if (stack.isEmpty()) return
            stack
                .pop()
                .end()
                .assertOnlyTcpTo("127.0.0.1", dbPort)
                .assertMaxActiveSockets(dbPort, maxSocketsPerTx)
        }
    }
}
