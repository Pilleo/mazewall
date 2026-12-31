package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentViolationDetector
import dev.mazewall.enforcer.api.ContainmentViolationEvidence
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.ScopingHandler
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.api.Supervision
import dev.mazewall.enforcer.api.SupervisorDeathPolicy
import dev.mazewall.enforcer.diagnostics.DiagnosticEventListener
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated
import java.io.IOException
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@Isolated
@NeedsFreshJvm
class SupervisorDaemonCrashFailClosedIntegrationTest : BaseIntegrationTest() {
    @Test
    @EnabledIfLinuxAndSupported
    fun `killing supervisor daemon keeps host JVM alive quarantines worker and fails open syscalls closed`() {
        assertEquals(SupervisorDeathPolicy.QuarantineAndFailClosed, Supervision.currentDeathPolicy())
        val tempFile = Files.createTempFile("mw-daemon-crash-", ".txt")
        Files.writeString(tempFile, "before-crash")
        val exitedEvent = AtomicReference<MazewallEvents.DaemonExited?>()
        val listener = DiagnosticEventListener { event ->
            if (event is MazewallEvents.DaemonExited) exitedEvent.set(event)
        }
        MazewallEvents.register(listener)
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread
                .ofPlatform()
                .name("mw-daemon-crash-worker")
                .daemon(true)
                .unstarted(runnable)
        }
        val manager = SupervisorDaemonManager.getInstance()
        try {
            val scopingPolicy = object : StacktraceScopingPolicy {
                override val handlers = mapOf<Syscall, ScopingHandler>(
                    Syscall.OPEN to { _, _, _ -> true },
                    Syscall.OPENAT to { _, _, _ -> true },
                    Syscall.OPENAT2 to { _, _, _ -> true },
                )
            }
            val policy = ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .base(
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .block(Syscall.CREAT)
                    .build(),
                ).allowMmapExec()
                .allow(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
                .build()
            val daemonContext = manager.getOrSpawnSharedDaemon()
            val daemonProcess = daemonContext.daemonProcess

            val outcome = executor
                .submit<Pair<Throwable?, Throwable?>> {
                    ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
                        receipt.requireInstalled()
                        assertEquals("before-crash", Files.readString(tempFile))
                        daemonProcess.destroyForcibly()
                        assertTrue(daemonProcess.waitFor(5, TimeUnit.SECONDS))
                        awaitCondition(Duration.ofSeconds(5), "daemon exited event and defunct transition") {
                            manager.isDefunct && exitedEvent.get() != null
                        }
                        val healthFailure = SupervisorInstaller.installationHealthFailure()
                        val openFailure = try {
                            Files.readString(tempFile)
                            null
                        } catch (caught: Throwable) {
                            caught
                        }
                        healthFailure to openFailure
                    }
                }.get(15, TimeUnit.SECONDS)

            assertNotNull(outcome.first, "Active supervised installation must be quarantined on daemon death")
            val openFailure = requireNotNull(outcome.second) { "File open must fail closed after supervisor daemon exits" }
            assertTrue(openFailure is IOException, "Expected IOException from ENOSYS fallback, got $openFailure")
            val diagnostic = ContainmentViolationDetector.diagnose(openFailure)
            assertEquals(ContainmentViolationEvidence.JDK_PERMISSION_DENIAL, diagnostic?.evidence)
        } finally {
            MazewallEvents.unregister(listener)
            executor.shutdownNow()
            executor.awaitTermination(5, TimeUnit.SECONDS)
            manager.stop()
            Files.deleteIfExists(tempFile)
        }
    }
}
