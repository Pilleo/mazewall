package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.memory.FaultingNativeArena
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.daemon.LoopAction
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class SupervisorReplyAllocationTest {
    @TestFactory
    fun `reply preparation failure disposes unconsumed effects and terminates`(): List<DynamicTest> =
        listOf(false).flatMap { async ->
            listOf(false, true).flatMap { failCreation ->
                listOf(false, true).map { fatal ->
                    DynamicTest.dynamicTest("${if (async) "async accept" else "sync open"} ${if (failCreation) "arena" else "buffer"} ${if (fatal) "fatal" else "ordinary"}") {
                        verifyFailure(async, failCreation, fatal)
                    }
                }
            }
        }

    private class AcceptWorkerSync {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val worker = AtomicReference<Thread>()
        val uncaught = AtomicReference<Throwable>()
        val fatalObserved = CountDownLatch(1)
    }

    private data class FailureExpectation(
        val async: Boolean,
        val fatal: Boolean,
        val failure: Throwable,
    )

    private data class FailureObservation(
        val handled: Boolean?,
        val escaped: Throwable?,
        val uncaught: Throwable?,
        val faults: Int,
        val finalAction: LoopAction,
        val nextHandled: Boolean,
    )

    private fun verifyFailure(
        async: Boolean,
        failCreation: Boolean,
        fatal: Boolean,
    ) {
        val fixture = SupervisorBoundaryFixture()
        val failure = if (fatal) OutOfMemoryError("reply preparation failed") else IllegalStateException("reply preparation failed")
        val faults = AtomicInteger()
        val sync = AcceptWorkerSync()
        configureAcceptWorker(fixture, sync)
        val handler = createFaultingReplyHandler(fixture, failCreation, failure, faults)
        NativeArena.ofConfined().use { arena ->
            var handled: Boolean? = null
            val escaped = try {
                handled = handler.processNotification(
                    fixture.notification(arena, if (async) Arch.AMD64.accept else Arch.AMD64.open),
                    arena.allocate(Layouts.SECCOMP_NOTIF_RESP),
                )
                null
            } catch (error: Throwable) {
                error
            } finally {
                if (async) sync.release.countDown()
            }
            awaitAsyncAcceptCompletion(fixture, sync, async, fatal)
            val finalAction = with(arena) {
                handler.handleActiveListener(arena.allocate(Layouts.POLLFD, 2), arena.allocate(Layouts.SECCOMP_NOTIF), arena.allocate(Layouts.SECCOMP_NOTIF_RESP))
            }
            fixture.responseId = 43
            val next = fixture.notification(arena, Arch.AMD64.clone).also { it.writeLong(0, 43) }
            val nextHandled = handler.processNotification(next, arena.allocate(Layouts.SECCOMP_NOTIF_RESP))
            assertFailureOutcome(
                fixture = fixture,
                expected = FailureExpectation(async, fatal, failure),
                observed = FailureObservation(handled, escaped, sync.uncaught.get(), faults.get(), finalAction, nextHandled),
            )
        }
    }

    private fun configureAcceptWorker(
        fixture: SupervisorBoundaryFixture,
        sync: AcceptWorkerSync,
    ) {
        fixture.engine.networking.onAccept4 = { _, _, _, _ ->
            sync.worker.set(Thread.currentThread())
            Thread.currentThread().uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, error ->
                sync.uncaught.set(error)
                sync.fatalObserved.countDown()
            }
            sync.entered.countDown()
            sync.release.awaitOrFail("release accept after reply callback registration")
            SupervisorBoundaryFixture.success(51004)
        }
    }

    private fun createFaultingReplyHandler(
        fixture: SupervisorBoundaryFixture,
        failCreation: Boolean,
        failure: Throwable,
        faults: AtomicInteger,
    ) = fixture.handlerWithReplyArena {
        if (failCreation) {
            faults.incrementAndGet()
            throw failure
        }
        FaultingNativeArena.failingAllocation(1) {
            faults.incrementAndGet()
            throw failure
        }
    }

    private fun awaitAsyncAcceptCompletion(
        fixture: SupervisorBoundaryFixture,
        sync: AcceptWorkerSync,
        async: Boolean,
        fatal: Boolean,
    ) {
        if (!async) return
        sync.entered.awaitOrFail("accept worker entered")
        fixture.awaitSessionClosed()
        if (fatal) sync.fatalObserved.awaitOrFail("fatal completion delivered to uncaught handler")
    }

    private fun assertFailureOutcome(
        fixture: SupervisorBoundaryFixture,
        expected: FailureExpectation,
        observed: FailureObservation,
    ) {
        val (async, fatal, failure) = expected
        assertAll(
            { if (async) assertTrue(observed.handled == true) else assertEquals(if (fatal) null else false, observed.handled) },
            { assertSame(if (fatal && !async) failure else null, observed.escaped) },
            { assertSame(if (fatal && async) failure else null, observed.uncaught) },
            { assertEquals(1, observed.faults) },
            { assertEquals(LoopAction.Break, observed.finalAction) },
            { assertFalse(observed.nextHandled) },
            { assertEquals(emptyList<KernelReply>(), fixture.replies) },
            { assertEquals(if (async) listOf(51005, 51006, 51004) else emptyList(), fixture.closed, "unconsumed effect owns its source descriptor") },
            { assertEquals(if (async) 1 else 0, fixture.writeCount) },
            { assertEquals(1, fixture.sockets.closeCalledCount.get()) },
        )
    }
}
