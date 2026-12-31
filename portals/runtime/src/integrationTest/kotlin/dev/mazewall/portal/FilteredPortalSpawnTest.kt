package dev.mazewall.portal

import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@EnabledIfLinuxAndSupported
class FilteredPortalSpawnTest {
    @Test
    fun `filtered broker refuses initial acquisition and replacement before creating a listener`() {
        IsolatedProcessTester.runIsolatedTest(
            javaClass.name,
            requireNotNull(System.getProperty("dev.mazewall.portal.worker.classpath")),
        )
    }

    companion object {
        @JvmStatic
        fun main(args: Array<String>) {
            System.setProperty("dev.mazewall.test", "true")
            System.setProperty("dev.mazewall.portal.worker.classpath", args.single())
            val listenerCount = AtomicInteger()
            val sockets = object : SocketManager by RealSocketManager {
                override fun createUnixServer(socketPath: String) = RealSocketManager.createUnixServer(socketPath).also { listenerCount.incrementAndGet() }
            }
            val launch = PortalLaunchProfile.strict()
            ProcessBroker(sockets = sockets, launchProfile = launch).use { broker ->
                broker.start()
                assertEquals("healthy", broker.echo("healthy"))
                val original = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
                ContainedExecutors.installOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build()).use {
                    ProcessBroker(sockets = sockets, launchProfile = launch).use { filtered ->
                        val refused = assertFailsWith<dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException> { filtered.start() }
                        assertTrue(refused.message.orEmpty().contains("mazewall seccomp"))
                    }
                    broker.crashIdleWorkerProcess()
                    val failed = assertFailsWith<PortalCallException> { broker.echo("must-not-replay") }
                    assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failed.evidence)
                    awaitCondition(description = "replacement refusal closes admission") {
                        broker.lifecycleState() is ProcessBrokerLifecycle.Failed
                    }
                    assertEquals(1, listenerCount.get())
                    assertEquals(1, broker.spawnedWorkers())
                    assertTrue(!original.isAlive)
                }
            }
        }
    }
}
