package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.statefulhandles.DevHandleService
import test.typedcallbacks.SimpleHandleCallbackContract
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@OptIn(MazewallExperimental::class, MazewallInternal::class)
@Execution(ExecutionMode.SAME_THREAD)
class PortalHandleAndCallbackIntegrationTest {
    @Test
    fun `pinned @PortalHandle rejects stale workerEpoch after worker restart with PortalStateLostException`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val contractJar = StatefulHandleTestFixtures.packageContractsJar(directory)
        val implJar = StatefulHandleTestFixtures.compileImplementationsJar(directory, contractJar)

        Portals
            .isolate(
                DevHandleService::class.java,
                StatefulHandleTestFixtures.DEV_HANDLE_IMPL,
                PortalIsolateConfig(
                    workerClasspath = StatefulHandleTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = Duration.ofMillis(10_000L)),
                ),
            ).use { portal ->
                val pid1 = portal.warmUp().workerPids.single()
                val session1 = portal.service.open("doc-1")
                val epoch1 = PortalHandles.workerEpoch(session1)
                assertTrue(PortalHandles.isLive(session1))
                assertEquals("doc-1", session1.label())
                assertEquals(pid1, session1.workerPid())

                assertThrows(PortalCallException::class.java) { session1.haltWorker() }
                awaitCondition(Duration.ofSeconds(10), "replacement worker ready after halt") {
                    val pids = portal.health().workerPids
                    pids.size == 1 && pids.single() != pid1
                }
                val pid2 = portal.health().workerPids.single()
                assertNotEquals(pid1, pid2)

                assertFalse(PortalHandles.isLive(session1))
                val stale = assertThrows(PortalStateLostException::class.java) { session1.label() }
                assertEquals(epoch1, stale.workerEpoch)
                assertEquals(DevHandleService::class.java.name, stale.isolationGroup)

                session1.close() // idempotent no-op after worker death

                val session2 = portal.service.open("doc-2")
                assertTrue(PortalHandles.isLive(session2))
                assertNotEquals(epoch1, PortalHandles.workerEpoch(session2))
                assertEquals(pid2, session2.workerPid())
                assertEquals("doc-2", session2.label())
                session2.close()
                session2.close()
                assertFalse(PortalHandles.isLive(session2))

                val closedFailure = assertThrows(PortalCallException::class.java) { session2.label() }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, closedFailure.evidence)
            }
    }

    @Test
    fun `worker invokes typed host callback sub-frames on the waiting caller thread`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(directory)
        val implJar = TypedCallbackTestFixtures.compileSimpleHandleCallbackImplJar(directory, contractJar)
        val callerThread = Thread.currentThread()
        val callbackThreads = CopyOnWriteArrayList<Thread>()
        val receivedPayloads = CopyOnWriteArrayList<String>()

        Portals
            .isolate(
                SimpleHandleCallbackContract::class.java,
                TypedCallbackTestFixtures.SIMPLE_HANDLE_CALLBACK_IMPL,
                PortalIsolateConfig(
                    workerClasspath = TypedCallbackTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = Duration.ofMillis(10_000L)),
                ),
            ).use { portal ->
                val reply =
                    portal.service.askTwo("ask-1", "ask-2") { text ->
                        callbackThreads += Thread.currentThread()
                        receivedPayloads += text
                        "reply:$text"
                    }
                assertEquals("reply:ask-1|reply:ask-2", reply)
                assertEquals(listOf("ask-1", "ask-2"), receivedPayloads.toList())
                assertEquals(2, callbackThreads.size)
                callbackThreads.forEach { thread -> assertSame(callerThread, thread) }
            }
    }

    @Test
    fun `callback re-entering the same IsolatedPortal fails immediately with NOT_STARTED without deadlocking`(
        @TempDir directory: Path,
    ) {
        assumeTrue(isLinux())
        val contractJar = TypedCallbackTestFixtures.packageContractsJar(directory)
        val implJar = TypedCallbackTestFixtures.compileSimpleHandleCallbackImplJar(directory, contractJar)

        Portals
            .isolate(
                SimpleHandleCallbackContract::class.java,
                TypedCallbackTestFixtures.SIMPLE_HANDLE_CALLBACK_IMPL,
                PortalIsolateConfig(
                    workerClasspath = TypedCallbackTestFixtures.workerRuntimeClasspath() + listOf(contractJar, implJar),
                    limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 4, callTimeout = Duration.ofMillis(10_000L)),
                ),
            ).use { portal ->
                val pidBefore = portal.warmUp().workerPids.single()
                val captured = AtomicReference<PortalCallException?>()
                val caughtStart = System.nanoTime()
                val guardedReply =
                    portal.service.askOne("reenter") {
                        val failure = assertThrows(PortalCallException::class.java) { portal.service.ping("reenter") }
                        captured.set(failure)
                        "guarded"
                    }
                val caughtElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - caughtStart)
                assertEquals("ok:guarded", guardedReply)
                assertTrue(caughtElapsedMs < 2_000L, "re-entrancy guard took ${caughtElapsedMs}ms")
                val reentrantError = checkNotNull(captured.get())
                assertEquals(PortalInvocationEvidence.NOT_STARTED, reentrantError.evidence)
                assertTrue(reentrantError.message.orEmpty().contains("re-entrant"))
                assertEquals(pidBefore, portal.health().workerPids.single())

                val uncaughtStart = System.nanoTime()
                val uncaughtFailure =
                    assertThrows(PortalCallException::class.java) {
                        portal.service.askOne("reenter") {
                            portal.service.ping("reenter-uncaught")
                        }
                    }
                val uncaughtElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - uncaughtStart)
                assertTrue(uncaughtElapsedMs < 2_000L, "uncaught re-entrancy took ${uncaughtElapsedMs}ms")
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, uncaughtFailure.evidence)
                val innerCause = uncaughtFailure.cause as? PortalCallException
                assertEquals(PortalInvocationEvidence.NOT_STARTED, innerCause?.evidence)
                assertTrue(innerCause?.message.orEmpty().contains("re-entrant"))
                // Honest worker survives HOST_ABORT cleanly with same PID.
                assertEquals(pidBefore, portal.health().workerPids.single())
            }
    }

    private fun isLinux(): Boolean = System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")
}
