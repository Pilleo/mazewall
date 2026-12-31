package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.internal.PortalAuditMonitor
import dev.mazewall.portal.internal.PortalAuditSession
import org.junit.jupiter.api.Test
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class PortalAuditMonitorAndSessionTest {
    @Test
    fun `PortalAuditMonitor transitions cleanly through watch verify publish observed lost retired and closed`() {
        val reader = PortalDenialReader(enabled = true)
        val config = PortalDenialObservation(Path.of("/tmp/unused-audit.sock"), collectorUser = "root", required = true)
        val monitor = PortalAuditMonitor(config, reader)
        val workerId = UUID.randomUUID()
        val otherWorkerId = UUID.randomUUID()

        assertFailsWith<PortalCallException> { monitor.requireCoverage(workerId) }

        val cursor = reader.cursor()
        // Disable background collector thread so we deterministically test pure monitor transitions.
        monitor.watch(workerId, pid = 1L, group = "grp", canary = Path.of("/tmp/canary"), startCollector = false).retireAfter {
            assertIs<PortalDenialCoverage.Unavailable>(reader.coverage)
            assertFailsWith<PortalCallException> { monitor.requireCoverage(workerId) }

            // Denial for unverified worker is ignored
            monitor.observed(denial(workerId, "fs.open"))
            assertEquals(0, reader.read(cursor).records.count { it is PortalDenialRecord.Observed })

            // Verify transitions coverage to Active
            monitor.verified(workerId)
            assertIs<PortalDenialCoverage.Active>(reader.coverage)
            monitor.requireCoverage(workerId)
            assertFailsWith<PortalCallException> { monitor.requireCoverage(otherWorkerId) }

            // Publish preserves Active coverage
            monitor.publish(workerId)
            assertIs<PortalDenialCoverage.Active>(reader.coverage)

            // Observed denial is published for verified worker
            monitor.observed(denial(workerId, "fs.open"))
            val records = reader.read(cursor).records
            assertTrue(records.any { it is PortalDenialRecord.Observed && it.denial.operation == "fs.open" })

            // Loss emits Gap(SOURCE_LOSS) and Unavailable(COLLECTOR_LOST)
            monitor.lost(workerId)
            val afterLoss = reader.coverage
            assertIs<PortalDenialCoverage.Unavailable>(afterLoss)
            assertEquals(PortalDenialCoverageFailure.COLLECTOR_LOST, afterLoss.reason)
            assertTrue(reader.read(cursor).records.any { it is PortalDenialRecord.Gap && it.reason == PortalDenialGapReason.SOURCE_LOSS })
        }

        monitor.closed()
        val closedCoverage = reader.coverage
        assertIs<PortalDenialCoverage.Unavailable>(closedCoverage)
        assertEquals(PortalDenialCoverageFailure.CLOSED, closedCoverage.reason)
        assertFailsWith<PortalCallException> { monitor.requireCoverage() }
        assertFailsWith<IllegalStateException> { monitor.watch(otherWorkerId, pid = 2L, group = "g", canary = Path.of("/tmp/c")) }
    }

    @Test
    fun `PortalAuditMonitor requireCoverage allows unavailable coverage when not required`() {
        val reader = PortalDenialReader(enabled = true)
        val config = PortalDenialObservation(Path.of("/tmp/unused-audit.sock"), collectorUser = "root", required = false)
        val monitor = PortalAuditMonitor(config, reader)
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            monitor.requireCoverage(UUID.randomUUID())
        }
    }

    @Test
    fun `PortalAuditSession connects exchanges WATCHING BOUND LIVE DENIED deduplicates and reconnects`() {
        val dir = Files.createTempDirectory("mw-audit-")
        val socketPath = dir.resolve("s.sock")
        val executor = Executors.newSingleThreadExecutor()
        val connections = AtomicInteger(0)
        val allowDisconnect = CountDownLatch(1)
        val server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
        try {
            server.bind(UnixDomainSocketAddress.of(socketPath))
            val firstConnRead = CompletableFuture<String>()
            val secondConnRead = CompletableFuture<String>()
            executor.execute {
                try {
                    server.accept().use { client ->
                        connections.incrementAndGet()
                        firstConnRead.complete(readLine(client))
                        writeAll(client, "WATCHING\nBOUND\nLIVE\n")
                        writeAll(client, "DENIED 1 1700000000000 1700000000.001:10 fs.open\n")
                        writeAll(client, "DENIED 1 1700000000001 1700000000.002:11 fs.open\n")
                        allowDisconnect.await(5, TimeUnit.SECONDS)
                        // Invalid frame triggers reconnect with RESUME
                        writeAll(client, "INVALID FRAME\n")
                    }
                    server.accept().use { client ->
                        connections.incrementAndGet()
                        secondConnRead.complete(readLine(client))
                        writeAll(client, "WATCHING\nBOUND\nLIVE\n")
                    }
                } catch (e: Throwable) {
                    firstConnRead.completeExceptionally(e)
                    secondConnRead.completeExceptionally(e)
                }
            }

            val reader = PortalDenialReader(enabled = true)
            val currentUser = System.getProperty("user.name")
            val config = PortalDenialObservation(socketPath, collectorUser = currentUser, required = true)
            val monitor = PortalAuditMonitor(config, reader)
            val workerId = UUID.randomUUID()
            val cursor = reader.cursor()
            val session = monitor.watch(workerId, pid = ProcessHandle.current().pid(), group = "test-grp", canary = dir.resolve("canary"))
            session.retireAfter {
                assertEquals(workerId, session.workerInstanceId)
                session.awaitWatch(Deadline.afterMillis(5_000))
                session.awaitIdentification(Deadline.afterMillis(5_000))
                session.markPublished()
                allowDisconnect.countDown()

                val first = firstConnRead.get(5, TimeUnit.SECONDS)
                val second = secondConnRead.get(5, TimeUnit.SECONDS)
                assertEquals(2, connections.get(), "Expected collector session to reconnect once")
                assertTrue(first.startsWith("PORTAL-LANDLOCK-1 WATCH $workerId "), "Unexpected WATCH header: $first")
                assertTrue(second.startsWith("PORTAL-LANDLOCK-1 RESUME $workerId "), "Unexpected RESUME header: $second")
                val observed = reader.read(cursor).records.filterIsInstance<PortalDenialRecord.Observed>()
                assertEquals(1, observed.size, "Expected duplicate sequence 1 to be ignored, got $observed")
                assertEquals("fs.open", observed.single().denial.operation)
            }
        } finally {
            allowDisconnect.countDown()
            server.close()
            executor.shutdownNow()
            executor.awaitTermination(5, TimeUnit.SECONDS)
            Files.walk(dir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `PortalAuditSession rejects DENIED_SECCOMP before BOUND and accepts deduplicated DENIED_SECCOMP after BOUND`() {
        val dir = Files.createTempDirectory("mw-audit-seccomp-")
        val socketPath = dir.resolve("s.sock")
        val executor = Executors.newSingleThreadExecutor()
        val connections = AtomicInteger(0)
        val allowReconnect = CountDownLatch(1)
        val server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
        try {
            server.bind(UnixDomainSocketAddress.of(socketPath))
            val thirdConnRead = CompletableFuture<String>()
            executor.execute {
                try {
                    // First connection violates protocol by sending DENIED_SECCOMP before BOUND.
                    server.accept().use { client ->
                        connections.incrementAndGet()
                        readLine(client)
                        writeAll(client, "WATCHING\nDENIED_SECCOMP 1 1700000000000 1700000000.001:10 syscall=59 arch=c000003e code=0x50001 ip=0x1000\n")
                    }
                    // Second connection sends BOUND properly, followed by DENIED_SECCOMP + duplicate seq + sentinel seq.
                    server.accept().use { client ->
                        connections.incrementAndGet()
                        readLine(client)
                        writeAll(client, "WATCHING\nBOUND\n")
                        writeAll(client, "DENIED_SECCOMP 2 1700000000100 1700000000.100:11 syscall=59 arch=c000003e code=0x50001 ip=0x2000\n")
                        writeAll(client, "DENIED_SECCOMP 2 1700000000101 1700000000.101:12 syscall=59 arch=c000003e code=0x50001 ip=0x2000\n")
                        writeAll(client, "DENIED_SECCOMP 3 1700000000102 1700000000.102:13 syscall=41 arch=c000003e code=0x50001 ip=0x3000\n")
                        allowReconnect.await(5, TimeUnit.SECONDS)
                        // Invalid frame after all denials guarantees they were processed before reconnect.
                        writeAll(client, "INVALID FRAME\n")
                    }
                    server.accept().use { client ->
                        connections.incrementAndGet()
                        thirdConnRead.complete(readLine(client))
                        writeAll(client, "WATCHING\nBOUND\nLIVE\n")
                    }
                } catch (e: Throwable) {
                    thirdConnRead.completeExceptionally(e)
                }
            }

            val reader = PortalDenialReader(enabled = true)
            val currentUser = System.getProperty("user.name")
            val config = PortalDenialObservation(socketPath, collectorUser = currentUser, required = true)
            val monitor = PortalAuditMonitor(config, reader)
            val workerId = UUID.randomUUID()
            val cursor = reader.cursor()
            val session = monitor.watch(workerId, pid = ProcessHandle.current().pid(), group = "seccomp-grp", canary = dir.resolve("canary"))
            session.retireAfter {
                session.awaitWatch(Deadline.afterMillis(5_000))
                session.awaitIdentification(Deadline.afterMillis(5_000))
                session.markPublished()
                allowReconnect.countDown()

                val resumeHeader = thirdConnRead.get(5, TimeUnit.SECONDS)
                assertTrue(resumeHeader.startsWith("PORTAL-LANDLOCK-1 RESUME $workerId "), "Unexpected RESUME header: $resumeHeader")
                assertEquals(3, connections.get(), "Session must reject pre-BOUND DENIED_SECCOMP, process denials, then reconnect")
                val observed = reader.read(cursor).records.filterIsInstance<PortalDenialRecord.Observed>()
                assertEquals(2, observed.size, "Expected duplicate seq 2 to be dropped before sentinel seq 3, got $observed")
                assertEquals(PortalDenialSource.SECCOMP, observed[0].denial.source)
                assertEquals("seccomp.syscall=59,arch=c000003e,code=0x50001,ip=0x2000", observed[0].denial.operation)
                assertEquals(PortalDenialSource.SECCOMP, observed[1].denial.source)
                assertEquals("seccomp.syscall=41,arch=c000003e,code=0x50001,ip=0x3000", observed[1].denial.operation)
            }
        } finally {
            allowReconnect.countDown()
            server.close()
            executor.shutdownNow()
            executor.awaitTermination(5, TimeUnit.SECONDS)
            Files.walk(dir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    private fun readLine(channel: java.nio.channels.SocketChannel): String {
        val out = StringBuilder()
        val buf = ByteBuffer.allocate(1)
        while (channel.read(buf) > 0) {
            buf.flip()
            val ch = buf.get().toInt().toChar()
            buf.clear()
            if (ch == '\n') break
            out.append(ch)
        }
        return out.toString()
    }

    private fun writeAll(
        channel: java.nio.channels.SocketChannel,
        text: String,
    ) {
        val buf = ByteBuffer.wrap(text.encodeToByteArray())
        while (buf.hasRemaining()) channel.write(buf)
    }

    private fun denial(
        workerId: UUID,
        operation: String,
    ): WorkerPolicyDenial =
        WorkerPolicyDenial(
            source = PortalDenialSource.LANDLOCK,
            sourceEventId = "1.000:1",
            observedAt = Instant.EPOCH,
            workerInstanceId = workerId,
            isolationGroup = "grp",
            operation = operation,
        )
}
