package dev.mazewall.portal.worker

import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.process.RealProcessLauncher
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

class WorkerPhysicalReceiptLifetimeTest {
    @Test
    fun `genuine unsupervised receipt remains rooted while held shutdown and guest execute until parent observes reap`() {
        val child =
            JvmChildProcess.start(
                RealProcessLauncher,
                JvmChildSpec(
                    mainClass = HeldShutdownWorkerMain::class.java.name,
                    classpath = System.getProperty("java.class.path"),
                    javaAgents = JavaAgentSelection.None,
                ),
            )
        val output = LinkedBlockingQueue<String>()
        val pump = Thread.ofPlatform().daemon(true).start {
            child.inputStream.bufferedReader().useLines { lines -> lines.forEach { output.offer(it.take(1024)) } }
        }
        try {
            val observed = mutableListOf<String>()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (observed.none { it == "HELD_SHUTDOWN_ACTUAL_UNSUPERVISED_RECEIPT_RETAINED" } && System.nanoTime() < deadline) {
                output.poll(100, TimeUnit.MILLISECONDS)?.let(observed::add)
            }
            val details = { "observed=$observed alive=${child.isAlive} exit=${runCatching { child.exitValue() }.getOrNull()}" }
            assertTrue(observed.contains("GENUINE_REQUIRED_NATIVE_RECEIPT_UNSUPERVISED_NO_LEASE_PROOF"), details)
            assertTrue(observed.contains("NONDAEMON_GUEST_EXECUTING_DURING_SHUTDOWN"), details)
            assertTrue(observed.contains("HELD_SHUTDOWN_ACTUAL_UNSUPERVISED_RECEIPT_RETAINED"), details)
            assertTrue(child.isAlive, "held guest/hook work is not physical end")
            child.destroyForcibly()
            assertTrue(child.waitFor(5, TimeUnit.SECONDS), "parent must observe physical process reap")
            assertFalse(child.isAlive)
            // This is OS process/native resource reclamation. The static baseline has no
            // supervisor lease; no Java receipt-close or supervised-registration proof is claimed.
        } finally {
            if (child.isAlive) child.destroyForcibly()
            child.waitFor(5, TimeUnit.SECONDS)
            pump.join(5000)
        }
    }
}

internal object HeldShutdownWorkerMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val actual = PortalWorkerMain.installWorkerContainment()
        actual.requireInstalled()
        check(
            actual.processWide &&
                actual.landlockApplied &&
                actual.progress?.seccompApplied == true &&
                !actual.requestedPolicy.hasSupervisedSyscalls,
        ) {
            "required unsupervised native receipt missing"
        }
        val owner = PortalWorkerProcessReceiptLifetime()
        owner.retain(actual)
        val shutting = CountDownLatch(1)
        val guestExecuting = CountDownLatch(1)
        Runtime.getRuntime().addShutdownHook(
            Thread({
                shutting.countDown()
                check(guestExecuting.await(10, TimeUnit.SECONDS)) { "live-guest did not execute during shutdown" }
                check(owner.isRetaining(actual)) { "actual receipt owner cleared before process end" }
                println("HELD_SHUTDOWN_ACTUAL_UNSUPERVISED_RECEIPT_RETAINED")
                System.out.flush()
                Thread.sleep(30000)
            }, "held-guest-shutdown"),
        )
        Thread {
            shutting.await(10, TimeUnit.SECONDS)
            println("NONDAEMON_GUEST_EXECUTING_DURING_SHUTDOWN")
            System.out.flush()
            guestExecuting.countDown()
            Thread.sleep(30000)
        }.apply {
            name = "live-guest"
            start()
        }
        owner.executionEnded(actual)
        println("GENUINE_REQUIRED_NATIVE_RECEIPT_UNSUPERVISED_NO_LEASE_PROOF")
        System.out.flush()
        exitProcess(0)
    }
}
