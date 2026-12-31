package dev.mazewall.enforcer.supervisor

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockProcess
import dev.mazewall.enforcer.api.MockProcessLauncher
import dev.mazewall.enforcer.api.MockSocketManager
import dev.mazewall.enforcer.internal.supervisor.SocketHelper
import dev.mazewall.enforcer.internal.supervisor.SocketHelperPool
import dev.mazewall.enforcer.internal.supervisor.SocketHelperResult
import dev.mazewall.enforcer.internal.supervisor.SocketOperation
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemon
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonEngine
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.enforcer.internal.supervisor.SupervisorPrewarmBudget
import dev.mazewall.platform.lifecycle.TestProcessLauncher
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.util.ClearSystemProperty
import org.junit.jupiter.api.util.SetSystemProperty
import java.nio.file.Path
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class SupervisorPrewarmBudgetTest {
    @Test
    fun `policy accepts only bounded positive ASCII decimal and preserves default`() {
        assertEquals(15000L, SupervisorPrewarmBudget.parse(null))
        assertEquals(1L, SupervisorPrewarmBudget.parse("1"))
        assertEquals(15000L, SupervisorPrewarmBudget.parse("15000"))
        for (invalid in listOf("", "0", "15001", "-1", "+1", " 1", "1 ", "1.0", "١", "999999999999999999999999999")) {
            assertThrows(IllegalArgumentException::class.java) { SupervisorPrewarmBudget.parse(invalid) }
        }
        assertEquals(emptyList<String>(), SupervisorPrewarmBudget.childArguments(null))
        assertEquals(listOf("-Dmazewall.supervisor.prewarmTimeoutMillis=15000"), SupervisorPrewarmBudget.childArguments("015000"))
    }

    @Test
    @SetSystemProperty(key = SupervisorPrewarmBudget.PROPERTY, value = "015000")
    fun `manager forwards only canonical explicit policy to supervisor child`() {
        val property = SupervisorPrewarmBudget.PROPERTY
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        try {
            manager.getOrSpawnSharedDaemon()
            val args = requireNotNull(launcher.lastArgs)
            assertEquals(1, args.count { it.startsWith("-D$property=") })
            assertTrue(args.contains("-D$property=15000"))
        } finally {
            manager.stop()
        }
    }

    @Test
    @SetSystemProperty(key = SupervisorPrewarmBudget.PROPERTY, value = "15001")
    fun `invalid policy prevents supervisor process launch`() {
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        try {
            assertThrows(IllegalArgumentException::class.java) { manager.getOrSpawnSharedDaemon() }
            assertEquals(null, launcher.lastArgs)
        } finally {
            manager.stop()
        }
    }

    @Test
    @ClearSystemProperty(key = SupervisorPrewarmBudget.PROPERTY)
    fun `absent policy adds no supervisor argument`() {
        val property = SupervisorPrewarmBudget.PROPERTY
        val launcher = MockProcessLauncher(MockProcess(9999L, SupervisorDaemon.DAEMON_READY_SENTINEL + "\n"))
        val manager = SupervisorDaemonManager(MockNativeEngine(), MockSocketManager(), launcher)
        try {
            manager.getOrSpawnSharedDaemon()
            assertFalse(requireNotNull(launcher.lastArgs).any { it.startsWith("-D$property=") })
        } finally {
            manager.stop()
        }
    }

    @Test
    @SetSystemProperty(key = SupervisorPrewarmBudget.PROPERTY, value = "invalid")
    fun `invalid direct pool policy fails before factory invocation`() {
        var calls = 0
        assertThrows(IllegalArgumentException::class.java) {
            SocketHelperPool(1, 1) {
                calls++
                error("invalid policy must not invoke factory")
            }
        }
        assertEquals(0, calls)
    }

    @Test
    fun `invalid direct daemon configuration fails before readiness in owned child`() {
        val spec = JvmChildSpec(
            mainClass = InvalidPrewarmDaemonChild::class.java.name,
            extraJvmArgs = listOf("-D${SupervisorPrewarmBudget.PROPERTY}=0"),
            javaAgents = JavaAgentSelection.None,
        )
        val child = ProcessBuilder(JvmChildProcess.commandLine(spec))
            .redirectInput(Path.of("/dev/null").toFile())
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .redirectErrorStream(true)
            .start()
        try {
            assertTrue(child.waitFor(15, TimeUnit.SECONDS), "owned child must exit")
            val bytes = child.inputStream.readNBytes(65537)
            assertTrue(bytes.size <= 65536, "child output must remain bounded")
            val output = bytes.toString(Charsets.UTF_8)
            assertEquals(0, child.exitValue())
            assertTrue(output.contains("INVALID_PREWARM_NO_HELPER=0"))
            assertFalse(output.contains(SupervisorDaemon.DAEMON_READY_SENTINEL))
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                assertTrue(child.waitFor(5, TimeUnit.SECONDS), "owned child must be reaped")
            }
            TestProcessLauncher.closeStreams(child)
        }
    }

    @Test
    fun `direct supervisor main rejects invalid budget without readiness`() {
        val spec = JvmChildSpec(
            mainClass = SupervisorDaemon::class.java.name,
            mainArgs = listOf("/unused/invalid-budget.sock"),
            extraJvmArgs = listOf("-D${SupervisorPrewarmBudget.PROPERTY}=0"),
            javaAgents = JavaAgentSelection.None,
        )
        val child = ProcessBuilder(JvmChildProcess.commandLine(spec))
            .redirectInput(Path.of("/dev/null").toFile())
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .redirectErrorStream(true)
            .start()
        try {
            assertTrue(child.waitFor(15, TimeUnit.SECONDS), "owned daemon child must exit")
            val bytes = child.inputStream.readNBytes(65537)
            assertTrue(bytes.size <= 65536, "daemon output must remain bounded")
            val output = bytes.toString(Charsets.UTF_8)
            assertTrue(child.exitValue() != 0)
            assertTrue(output.contains(SupervisorPrewarmBudget.PROPERTY))
            assertFalse(output.contains(SupervisorDaemon.DAEMON_READY_SENTINEL))
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                assertTrue(child.waitFor(5, TimeUnit.SECONDS), "owned daemon child must be reaped")
            }
            TestProcessLauncher.closeStreams(child)
        }
    }

    @Test
    fun `explicit budget enters cleanup while helper acquisition is blocked`() {
        val property = "mazewall.supervisor.prewarmTimeoutMillis"
        val previous = System.getProperty(property)
        try {
            System.setProperty(property, "1000")
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val failure = AtomicReference<Throwable?>()
            val pool = SocketHelperPool(1, 1) {
                entered.countDown()
                check(release.await(4, TimeUnit.SECONDS))
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("prewarm must not execute an operation")

                    override fun retire() = Unit
                }
            }
            val worker = Thread {
                try {
                    pool.prewarm()
                } catch (observed: Throwable) {
                    failure.set(observed)
                }
            }
            try {
                worker.start()
                assertTrue(entered.await(2, TimeUnit.SECONDS))
                val result = pool.activePrewarmFutures().single()
                val completed = CountDownLatch(1)
                result.whenComplete { _, _ -> completed.countDown() }
                assertTrue(completed.await(3, TimeUnit.SECONDS), "explicit budget should cancel the blocked job")
                assertTrue(result.isCancelled, "cleanup must cancel the blocked job")
            } finally {
                release.countDown()
                worker.join(3000)
                try {
                    pool.retire()
                } finally {
                    assertFalse(worker.isAlive, "prewarm worker must terminate after release")
                }
            }
            assertTrue(failure.get() is IllegalStateException, "expired budget must propagate")
        } finally {
            if (previous == null) System.clearProperty(property) else System.setProperty(property, previous)
        }
    }
}

/** A real child process exercises direct construction without installing a containment filter. */
internal object InvalidPrewarmDaemonChild {
    @JvmStatic
    fun main(args: Array<String>) {
        var factoryCalls = 0
        try {
            val pool = SocketHelperPool(1, 1) {
                factoryCalls++
                error("invalid policy must not create a helper")
            }
            try {
                SupervisorDaemonEngine("/unused/invalid-budget.sock", MockNativeEngine(), MockSocketManager(), pool).run()
            } finally {
                pool.retire()
            }
            error("invalid policy was accepted")
        } catch (_: IllegalArgumentException) {
            check(factoryCalls == 0)
            println("INVALID_PREWARM_NO_HELPER=$factoryCalls")
        }
    }
}
