package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.portal.internal.PortalWorkerOutput
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

class PortalWorkerOutputTest {
    @Test
    fun `diagnostics retain bounded sanitized lines and count discarded output`() {
        val output = (1..100).joinToString("\n") { "\u001b" + "x".repeat(5000) }
        val pump = PortalWorkerOutput(ByteArrayInputStream(output.toByteArray()))
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        pump.thread.join(5000)
        val snapshot = pump.snapshot()
        assertEquals(64, snapshot.lines.size)
        assertTrue(snapshot.lines.all { it.length <= 1024 && '\u001b' !in it })
        assertEquals(36L, snapshot.droppedLines)
        assertEquals(100L, snapshot.truncatedLines)
        assertFalse(pump.readinessObserved)
    }

    @Test
    fun `readiness requires a complete exact sentinel line`() {
        val pump = PortalWorkerOutput(ByteArrayInputStream("prefix MAZEWALL_PORTAL_WORKER_READY\n".toByteArray()))
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        assertFalse(pump.readinessObserved)
        val ready = PortalWorkerOutput(ByteArrayInputStream("MAZEWALL_PORTAL_WORKER_READY\n".toByteArray()))
        assertTrue(ready.ready.await(5, TimeUnit.SECONDS))
        assertTrue(ready.readinessObserved)
        ready.thread.join(5000)
    }

    @Test
    fun `output read failure is retained without false readiness`() {
        val failure = IOException("broken output pipe")
        val pump = PortalWorkerOutput(object : InputStream() {
            override fun read(): Int = throw failure
        })
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        assertSame(failure, pump.snapshot().failure)
        assertFalse(pump.readinessObserved)
    }

    @Test
    fun `throwing PortalWorkerLogSink does not kill drainer thread and throttles failure logging`() {
        val clockNanos = AtomicLong(1_000_000_000L)
        val records = CopyOnWriteArrayList<LogRecord>()
        val logger =
            Logger.getAnonymousLogger().apply {
                useParentHandlers = false
                level = Level.ALL
                addHandler(
                    object : Handler() {
                        override fun publish(record: LogRecord) {
                            records.add(record)
                        }

                        override fun flush() = Unit

                        override fun close() = Unit
                    },
                )
            }
        val calls = AtomicInteger(0)
        val output =
            listOf(
                "line-1",
                "line-2",
                "line-3",
                "line-4",
                "MAZEWALL_PORTAL_WORKER_READY",
                "line-after-ready",
            ).joinToString("\n", postfix = "\n")
        val pump =
            PortalWorkerOutput(
                input = ByteArrayInputStream(output.toByteArray()),
                logSink =
                    PortalWorkerLogSink { _ ->
                        val count = calls.incrementAndGet()
                        if (count == 5) {
                            // Advance past throttle window before the final failing sink call.
                            clockNanos.addAndGet(TimeUnit.SECONDS.toNanos(15L))
                        }
                        throw IllegalStateException("sink boom #$count")
                    },
                group = "test-group",
                workerPid = 777L,
                sinkFailureLogger = logger,
                sinkFailureClockNanos = clockNanos::get,
                sinkFailureThrottleNanos = TimeUnit.SECONDS.toNanos(10L),
            )
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        pump.thread.join(5_000L)

        assertTrue(pump.readinessObserved, "drainer must keep reading through READY despite throwing sink")
        val snapshot = pump.snapshot()
        assertNull(snapshot.failure)
        assertEquals(6, snapshot.lines.size)
        assertEquals("line-after-ready", snapshot.lines.last())
        assertEquals(5L, pump.sinkFailureCount())
        // First failure logs immediately; failures 2..4 are throttled; failure 5 logs after window with suppressed count.
        assertEquals(2, records.size, "expected 2 throttled warning logs, got ${records.map { it.message }}")
        assertTrue(records[1].message.contains("3 additional sink failures suppressed"), records[1].message)
    }

    @Test
    fun `fatal Error from PortalWorkerLogSink propagates out of drainer thread`() {
        val uncaught = AtomicReference<Throwable?>()
        val gate = java.util.concurrent.CountDownLatch(1)
        val stream =
            object : InputStream() {
                private val bytes = "boom-line\n".toByteArray()
                private var pos = 0

                override fun read(): Int {
                    gate.await(5, TimeUnit.SECONDS)
                    return if (pos < bytes.size) bytes[pos++].toInt() and 0xFF else -1
                }
            }
        val expected = AssertionError("fatal sink error")
        val pump =
            PortalWorkerOutput(
                input = stream,
                logSink = PortalWorkerLogSink { throw expected },
            )
        pump.thread.setUncaughtExceptionHandler { _, throwable -> uncaught.set(throwable) }
        gate.countDown()
        pump.thread.join(5_000L)
        assertSame(expected, uncaught.get())
    }

    @Test
    fun `normal overflow preserves first 16 head lines and last 48 tail lines`() {
        val output = (1..100).joinToString("\n") { "line-$it" }
        val pump = PortalWorkerOutput(ByteArrayInputStream(output.toByteArray()))
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        pump.thread.join(5_000L)
        val snapshot = pump.snapshot()
        assertEquals(64, snapshot.lines.size)
        assertEquals(36L, snapshot.droppedLines)
        assertEquals((1..16).map { "line-$it" }, snapshot.lines.take(16))
        assertEquals((53..100).map { "line-$it" }, snapshot.lines.takeLast(48))
    }

    @Test
    fun `hotspot fatal error banner preserves SIGSEGV and problematic frame alongside crash tail`() {
        val lines = mutableListOf<String>()
        repeat(200) { idx -> lines += "pre-crash-$idx" }
        lines += "# A fatal error has been detected by the Java Runtime Environment:"
        lines += "#"
        lines += "#  SIGSEGV (0xb) at pc=0x00007f00deadbeef, pid=1234, tid=1235"
        lines += "#"
        lines += "# JRE version: OpenJDK Runtime Environment (25.0.2)"
        lines += "# Problematic frame:"
        lines += "# C  [libcrash.so+0x1234]  crash_now+0x4"
        repeat(900) { idx -> lines += "# register-or-stack-dump-$idx" }
        lines += "# An error report file with more information is saved as: /tmp/hs_err_pid1234.log"

        val pump = PortalWorkerOutput(ByteArrayInputStream(lines.joinToString("\n", postfix = "\n").toByteArray()))
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        pump.thread.join(5_000L)

        val snapshot = pump.snapshot()
        assertEquals(64, snapshot.lines.size)
        assertEquals(lines.size.toLong() - 64L, snapshot.droppedLines)
        assertEquals("# A fatal error has been detected by the Java Runtime Environment:", snapshot.lines.first())
        assertTrue(snapshot.lines.any { "#  SIGSEGV" in it }, snapshot.lines.toString())
        assertTrue(snapshot.lines.any { "# Problematic frame:" in it }, snapshot.lines.toString())
        assertTrue(snapshot.lines.any { "libcrash.so+0x1234" in it }, snapshot.lines.toString())
        assertEquals(lines.last(), snapshot.lines.last())
    }

    @Test
    fun `internal parent auth pending and worker ready protocol markers are excluded from log sink`() {
        val received = CopyOnWriteArrayList<PortalWorkerLogEntry>()
        val output =
            listOf(
                "before-markers",
                "MAZEWALL_PORTAL_PARENT_AUTH_PENDING",
                "between-markers",
                "MAZEWALL_PORTAL_WORKER_READY",
                "after-markers",
            ).joinToString("\n", postfix = "\n")
        val pump =
            PortalWorkerOutput(
                input = ByteArrayInputStream(output.toByteArray()),
                logSink = PortalWorkerLogSink { received.add(it) },
                group = "grp",
                workerPid = 99L,
            )
        assertTrue(pump.ready.await(5, TimeUnit.SECONDS))
        pump.thread.join(5_000L)
        assertTrue(pump.readinessObserved)
        assertEquals(listOf("before-markers", "between-markers", "after-markers"), received.map { it.message })
    }
}
