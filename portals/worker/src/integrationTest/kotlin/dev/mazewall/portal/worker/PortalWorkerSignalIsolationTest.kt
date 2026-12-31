package dev.mazewall.portal.worker

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.PortalSignalFixture
import org.junit.jupiter.api.Test
import sun.misc.Signal
import java.lang.management.ManagementFactory
import java.lang.ref.Reference
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit.NANOSECONDS
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalWorkerSignalIsolationTest {
    @Test
    fun `actual worker signal scope reaches existing and new threads while preserving worker coordination`() {
        val deliveries = LinkedBlockingQueue<Signal>()
        val previous = Signal.handle(PortalSignalFixture.signal) { deliveries.add(it) }
        try {
            runFixture("recipient") { recipient ->
                recipient.awaitLine("RECIPIENT_READY")
                runFixture("sender", recipient.process.pid().toString()) { sender ->
                    sender.awaitLine("CONTROLS_SENT")
                    assertEquals(PortalSignalFixture.signal, deliveries.poll(10, SECONDS), "broker control signal")
                    recipient.awaitLine("RECIPIENT_SIGNAL")
                    sender.process.outputStream
                        .bufferedWriter()
                        .use { it.write("install\n") }

                    assertTrue(sender.process.waitFor(30, SECONDS), sender.output())
                    assertEquals(0, sender.process.exitValue(), sender.output())
                    sender.awaitLine("SCOPED_SIGNALS_OK")
                    assertTrue(deliveries.isEmpty(), "worker delivered a signal to the broker")
                    recipient.process.outputStream
                        .bufferedWriter()
                        .use { it.write("done\n") }
                    assertTrue(recipient.process.waitFor(10, SECONDS), recipient.output())
                    assertEquals(0, recipient.process.exitValue(), recipient.output())
                    assertEquals(1, recipient.lineCount("RECIPIENT_SIGNAL"))
                }
            }
        } finally {
            Signal.handle(PortalSignalFixture.signal, previous)
        }
    }

    private fun runFixture(
        role: String,
        vararg arguments: String,
        run: (FixtureProcess) -> Unit,
    ) {
        val command = listOf(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "--enable-native-access=ALL-UNNAMED",
            "-XX:+UseSerialGC",
            "-cp",
            System.getProperty("java.class.path"),
            PortalSignalIsolationFixtureMain::class.java.name,
            role,
        ) +
            arguments
        val child = ProcessBuilder(command).redirectErrorStream(true).start()
        val fixture = FixtureProcess(child)
        try {
            run(fixture)
        } finally {
            if (child.isAlive) child.destroyForcibly()
            check(child.waitFor(10, SECONDS)) { "fixture process $role remained alive" }
            fixture.closeReader()
        }
    }

    private class FixtureProcess(
        val process: Process,
    ) {
        private val queue = LinkedBlockingQueue<String>()
        private val captured = CopyOnWriteArrayList<String>()
        private val reader =
            Thread.ofPlatform().daemon().start {
                try {
                    process.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            captured += line
                            queue.add(line)
                        }
                    }
                } finally {
                    queue.add(EOF_SENTINEL)
                }
            }

        fun awaitLine(expected: String) {
            if (expected in captured) return
            val deadline = System.nanoTime() + SECONDS.toNanos(20)
            while (true) {
                val remaining = deadline - System.nanoTime()
                check(remaining > 0) { "Missing $expected:\n${output()}" }
                val next = queue.poll(remaining, NANOSECONDS)
                check(next != null && next != EOF_SENTINEL) { "Missing $expected:\n${output()}" }
                if (next == expected) return
            }
        }

        fun lineCount(expected: String): Int {
            reader.join(5_000)
            return captured.count { it == expected }
        }

        fun output(): String = captured.joinToString("\n")

        fun closeReader() {
            reader.join(5_000)
        }

        private companion object {
            const val EOF_SENTINEL = "\u0000__MAZEWALL_EOF__"
        }
    }
}

internal object PortalSignalIsolationFixtureMain {
    @JvmStatic
    fun main(args: Array<String>) {
        when (args.firstOrNull()) {
            "recipient" -> receive()
            "sender" -> probe(args[1].toLong())
            else -> error("Unknown Portal signal fixture role")
        }
    }

    private fun receive() {
        Signal.handle(PortalSignalFixture.signal) { println("RECIPIENT_SIGNAL") }
        val receipt = PortalWorkerMain.installWorkerContainment()
        println("RECIPIENT_READY")
        check(readln() == "done")
        Reference.reachabilityFence(receipt)
    }

    private fun probe(recipientPid: Long) {
        val self = ProcessHandle.current()
        val broker = self.parent().orElseThrow()
        // Only the owning test JVM and its explicitly acquired recipient child may be targeted.
        val recipient = broker.children().use { children ->
            children.filter { it.pid() == recipientPid && it != self }.findFirst().orElseThrow()
        }
        val selfDeliveries = LinkedBlockingQueue<Signal>()
        Signal.handle(PortalSignalFixture.signal) { selfDeliveries.add(it) }
        val targets = listOf(broker, recipient)
        val results = LinkedBlockingQueue<List<Int>>()
        val installed = CountDownLatch(1)
        val existing = Thread.ofPlatform().daemon().start {
            check(installed.await(20, SECONDS))
            results.add(targets.map(PortalSignalFixture::sendTo))
        }

        check(targets.all { it.isAlive && PortalSignalFixture.sendTo(it) == 0 })
        println("CONTROLS_SENT")
        check(readln() == "install")
        val collectors = ManagementFactory.getGarbageCollectorMXBeans()
        val initialCollections = collectors.sumOf { it.collectionCount }
        val receipt = PortalWorkerMain.installWorkerContainment()

        installed.countDown()
        check(results.poll(10, SECONDS) == listOf(NativeConstants.EPERM, NativeConstants.EPERM)) { "existing thread signal scope" }
        check(existing.join(Duration.ofSeconds(10)))
        val late = Thread.ofPlatform().daemon().start {
            results.add(targets.map(PortalSignalFixture::sendTo))
            check(PortalSignalFixture.sendTo(self) == 0) { "same-worker signal" }
        }
        check(results.poll(10, SECONDS) == listOf(NativeConstants.EPERM, NativeConstants.EPERM)) { "new thread signal scope" }
        check(selfDeliveries.poll(10, SECONDS) == PortalSignalFixture.signal)
        check(late.join(Duration.ofSeconds(10)))
        verifyThreadInterruption()
        // Verify GC safepoints still complete after Landlock signal scoping.
        System.gc()
        check(collectors.sumOf { it.collectionCount } > initialCollections) { "explicit GC did not complete" }
        println("SCOPED_SIGNALS_OK")
        Reference.reachabilityFence(receipt)
    }

    private fun verifyThreadInterruption() {
        val interrupted = AtomicInteger()
        val waiting = Thread.ofPlatform().daemon().start {
            try {
                Thread.sleep(30_000)
            } catch (_: InterruptedException) {
                interrupted.incrementAndGet()
            }
        }
        waiting.interrupt()
        check(waiting.join(Duration.ofSeconds(10)) && interrupted.get() == 1) { "worker interruption did not complete" }
    }
}
