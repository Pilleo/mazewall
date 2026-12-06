package io.mazewall.portal.worker

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.PortalSignalFixture
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import sun.misc.Signal
import java.lang.management.ManagementFactory
import java.lang.ref.Reference
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PortalWorkerSignalIsolationTest {
    @Test
    fun `actual worker signal scope reaches existing and new threads while preserving worker coordination`(
        @TempDir dir: Path,
    ) {
        val deliveries = LinkedBlockingQueue<Signal>()
        val previous = Signal.handle(PortalSignalFixture.signal) { deliveries.add(it) }
        try {
            runFixture(dir, "recipient") { recipient, recipientLog ->
                awaitLine(recipient, recipientLog, "RECIPIENT_READY")
                runFixture(dir, "sender", recipient.pid().toString()) { sender, senderLog ->
                    awaitLine(sender, senderLog, "CONTROLS_SENT")
                    assertEquals(PortalSignalFixture.signal, deliveries.poll(10, SECONDS), "broker control signal")
                    awaitLine(recipient, recipientLog, "RECIPIENT_SIGNAL")
                    sender.outputStream.bufferedWriter().use { it.write("install\n") }

                    assertTrue(sender.waitFor(30, SECONDS), Files.readString(senderLog))
                    assertEquals(0, sender.exitValue(), Files.readString(senderLog))
                    awaitLine(sender, senderLog, "SCOPED_SIGNALS_OK")
                    assertTrue(deliveries.isEmpty(), "worker delivered a signal to the broker")
                    recipient.outputStream.bufferedWriter().use { it.write("done\n") }
                    assertTrue(recipient.waitFor(10, SECONDS), Files.readString(recipientLog))
                    assertEquals(0, recipient.exitValue(), Files.readString(recipientLog))
                    assertEquals(1, Files.readAllLines(recipientLog).count { it == "RECIPIENT_SIGNAL" })
                }
            }
        } finally {
            Signal.handle(PortalSignalFixture.signal, previous)
        }
    }

    private fun runFixture(
        dir: Path,
        role: String,
        vararg arguments: String,
        run: (Process, Path) -> Unit,
    ) {
        val log = dir.resolve("$role.log")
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
        val child = ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start()
        try {
            run(child, log)
        } finally {
            if (child.isAlive) child.destroyForcibly()
            check(child.waitFor(10, SECONDS)) { "fixture process $role remained alive" }
        }
    }

    private fun awaitLine(
        child: Process,
        log: Path,
        line: String,
    ) {
        val deadline = System.nanoTime() + SECONDS.toNanos(20)
        while (line !in Files.readAllLines(log)) {
            check(child.isAlive && System.nanoTime() < deadline) { "Missing $line:\n${Files.readString(log)}" }
            Thread.sleep(10)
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

    @Suppress("ExplicitGarbageCollectionCall") // The fixture verifies GC after signal scoping.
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
