package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.internal.execution.RuntimeLegacyControl
import io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSynthetic
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.syscall.Arch
import org.junit.jupiter.api.Test
import java.lang.reflect.Modifier
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Real runtime, owners, sockets and resource pins; only irreversible installs and H effects are controlled. */
internal class ConfinedHelperRuntimeDrainTest : ConfinedHelperRuntimeWhiteBoxHarness() {
    companion object {
        internal fun runSupportCloseProbe(
            directory: Path,
            mode: String,
        ) {
            val jar = directory.resolve("operation.jar")
            if (!Files.isRegularFile(jar)) {
                Files.write(jar, compiledDrainOperationJar)
            }
            ChildProbePool.runIsolated(ConfinedHelperRuntimeDrainTest::class.java.name, "ownership", directory, mode, "support-close-$mode.log")
        }

        internal fun runSingleProbe(
            directory: Path,
            mode: String,
        ) {
            when {
                mode == "worker_refused" -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { refusedWorkerRegistrationProbe(false) } }
                mode == "worker_wrong_identity" -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { refusedWorkerRegistrationProbe(true) } }
                mode.startsWith("worker_retire_") -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { workerRetirementIncompleteProbe(mode) } }
                mode == "receiver_retirement" -> LiveReceiverAndStandaloneTransportProbe().run { runAsProbe(directory) { receiverRetirementProbe() } }
                mode == "b6_unprepared_receiver" || mode.startsWith("b6_handshake_frame_") ->
                    LiveReceiverAndStandaloneTransportProbe().run { runAsProbe(directory) { standaloneTransportProbe(mode) } }
                mode.startsWith("task_begin") -> LiveInvocationBeginProbe().run { runAsProbe(directory) { liveInvocationBeginProbe(mode) } }
                mode.startsWith("b6_handshake") -> LiveHandshakeAndObservationProbe().run { runAsProbe(directory) { liveHandshakeProbe(mode) } }
                mode == "history_only" -> LiveInvocationBeginProbe().run { runAsProbe(directory) { historyOnlyProbe() } }
                mode.startsWith("live_session") -> LiveSessionRetirementAndNativeRetentionTest().run { runAsProbe(directory) { liveSessionRetirementProbe(mode) } }
                else -> LiveWorkerLifecycleAndSupportCloseTest().run { runAsProbe(directory) { failedSupportCloseProbe(mode) } }
            }
        }

        @JvmStatic
        fun main(args: Array<String>) {
            try {
                if (args.firstOrNull() == ChildProbePool.BATCH_ARG) {
                    ChildProbePool.serve(::runSingleProbe)
                    kotlin.system.exitProcess(0)
                }
                runSingleProbe(Path.of(args[0]), args[1])
                kotlin.system.exitProcess(0)
            } catch (failure: Throwable) {
                System.err.print(failure.stackTraceToString())
                kotlin.system.exitProcess(1)
            }
        }
    }

    @Test
    fun `live installation lifetime exposes no public thread returning method`() {
        val exposed = LiveInstallationLifetime::class.java
            .declaredMethods
            .filter {
                Modifier.isPublic(it.modifiers) && it.returnType == Thread::class.java
            }
        assertTrue(exposed.isEmpty(), "Live lifetime exposes receiver threads: $exposed")
    }

    // The socket and task are genuine component authorities. This does not exercise a kernel notification.

    private fun withClosedDrainBoundary(
        body: (
            ManagedRuntime,
            ManagedRuntime.RuntimeOperations,
            RuntimeOperationsPermit,
            RuntimeLegacyControl,
            ScopingPreparation,
            RecordingCapture,
            RuntimeFixture,
        ) -> Unit,
    ) = withRuntime { fixture ->
        val recording = RecordingCapture(completeCapture = true)
        val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
            captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {},
        )
        val shared = runtimeState(fixture.runtime)
        val preparation = checkNotNull(shared.scoping.preparation)
        ready.value.close()
        assertIs<DrainReport.Complete>(fixture.runtime.drain(timeout))
        body(
            fixture.runtime,
            runtimeOperations(fixture.runtime),
            runtimeOperationsPermit(fixture.runtime),
            runtimeLegacyControl(fixture.runtime),
            preparation,
            recording,
            fixture,
        )
    }

    @Test
    fun `closed original scoping release boundary observes without effects`() =
        withClosedDrainBoundary { runtime, operations, permit, control, preparation, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            operations.awaitScopingDrainRelease(permit, control, preparation, Deadline.afterDuration(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed original confined sweep boundary observes without effects`() =
        withClosedDrainBoundary { runtime, operations, permit, control, _, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            operations.awaitConfinedSweep(permit, control, Deadline.afterDuration(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed original helper sweep boundary observes without effects`() =
        withClosedDrainBoundary { runtime, _, _, control, _, recording, fixture ->
            val manager = runtimeManager(fixture.runtime)
            val before = recording.retireCalls.get()
            val reaps = fixture.relay.reaps.get()
            val tasks = manager.taskCount
            awaitHelperSweep(runtime, control, Deadline.afterDuration(timeout))
            assertIs<DrainReport.Complete>(runtime.drain(timeout))
            assertEquals(before, recording.retireCalls.get())
            assertEquals(reaps, fixture.relay.reaps.get())
            assertEquals(tasks, manager.taskCount)
        }

    @Test
    fun `closed drain boundaries reject real foreign ownership`() =
        withClosedDrainBoundary { runtime, operations, permit, control, preparation, recording, fixture ->
            val originalDirectory = directory
            directory = Files.createTempDirectory(originalDirectory, "foreign-drain-fixture-")
            try {
                withRuntime { foreignFixture ->
                    val foreignRecording = RecordingCapture(completeCapture = true)
                    val foreignReady = assertIs<LiveSetup.Ready<PreparedStackScoping>>(
                        captureSynthetic(foreignFixture.runtime, foreignFixture.reviewed, foreignFixture.resources, foreignRecording) {},
                    )
                    try {
                        val foreignState = runtimeState(foreignFixture.runtime)
                        val foreignPreparation = checkNotNull(foreignState.scoping.preparation)
                        val foreignControl = runtimeLegacyControl(foreignFixture.runtime)
                        val deadline = Deadline.afterDuration(timeout)
                        val manager = runtimeManager(fixture.runtime)
                        val before = recording.retireCalls.get()
                        val reaps = fixture.relay.reaps.get()
                        val tasks = manager.taskCount
                        for (call in listOf<() -> Unit>(
                            { operations.awaitConfinedSweep(RuntimeOperationsPermit(), control, deadline) },
                            { operations.awaitConfinedSweep(permit, foreignControl, deadline) },
                            { operations.awaitScopingDrainRelease(permit, foreignControl, preparation, deadline) },
                            { operations.awaitScopingDrainRelease(permit, control, foreignPreparation, deadline) },
                            { operations.awaitScopingDrainRelease(RuntimeOperationsPermit(), control, preparation, deadline) },
                        )) {
                            assertFailsWith<IllegalStateException> { call() }
                        }
                        assertFailsWith<IllegalStateException> { awaitHelperSweep(runtime, foreignControl, deadline) }
                        assertIs<DrainReport.Complete>(runtime.drain(timeout))
                        assertEquals(before, recording.retireCalls.get())
                        assertEquals(reaps, fixture.relay.reaps.get())
                        assertEquals(tasks, manager.taskCount)
                    } finally {
                        foreignReady.value.close()
                    }
                }
            } finally {
                directory = originalDirectory
            }
        }

    @Test
    fun `closed drain preserves retained unknown failure`() =
        withClosedDrainBoundary { runtime, _, _, _, _, recording, fixture ->
            val state = runtimeState(runtime)
            val lock = state.lock
            val failure = IllegalStateException("retained unknown observation")
            val before = recording.retireCalls.get()
            val manager = runtimeManager(fixture.runtime)
            val tasks = manager.taskCount
            try {
                synchronized(lock) {
                    state.scoping.checkedUnknown = true
                    state.scoping.checkedRawFailure = failure
                }
                assertSame(failure, assertIs<DrainReport.Incomplete>(runtime.drain(timeout)).cleanupFailure)
                assertEquals(before, recording.retireCalls.get())
                assertEquals(tasks, manager.taskCount)
            } finally {
                synchronized(lock) {
                    state.scoping.checkedUnknown = false
                    state.scoping.checkedRawFailure = null
                }
            }
        }

    @Test
    fun `fatalAggregateClosePropagatesAndRemainsUnknownWithoutRepeat`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val ready = assertIs<LiveSetup.Ready<PreparedStackScoping>>(captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording) {})
            val original = OutOfMemoryError("controlled real owned-close fatal")
            countOwnedCloses.set(true)
            fatalOwnedClose.set(original)
            val manager = runtimeManager(fixture.runtime)
            try {
                assertSame(original, assertFailsWith<OutOfMemoryError> { ready.value.close() })
                assertTrue(fatalOwnedCloseObserved.get())
                skipFixtureResourceClose = true
                val attempts = ownedCloseCalls.get()
                val report = assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertSame(original, report.cleanupFailure)
                assertFalse(manager.isShutdown)
                assertSame(original, assertFailsWith<IllegalStateException> { ready.value.close() }.cause)
                assertEquals(attempts, ownedCloseCalls.get())
            } finally {
                if (fatalOwnedCloseObserved.get()) skipFixtureResourceClose = true
                fatalOwnedClose.set(null)
                countOwnedCloses.set(false)
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `laterFatalNativeFailurePreservesEarlierFatalHistory`() =
        withRuntime { fixture ->
            val recording = RecordingCapture(completeCapture = true)
            val original = OutOfMemoryError("earlier construction fatal")
            val later = LinkageError("later native fatal")
            val wrapper = java.util.concurrent.atomic
                .AtomicReference<PreparedStackScoping>()
            assertSame(
                original,
                assertFailsWith<OutOfMemoryError> {
                captureSynthetic(fixture.runtime, fixture.reviewed, fixture.resources, recording, {
                    wrapper.set(assertIs<LiveSetup.Ready<PreparedStackScoping>>(it).value)
                    throw original
                }, {})
            },
            )
            recording.invalidateFailure.set(later)
            val manager = runtimeManager(fixture.runtime)
            try {
                assertSame(original, assertFailsWith<OutOfMemoryError> { wrapper.get().close() })
                assertTrue(original.suppressed.any { it === later })
                assertEquals(1, recording.retireCalls.get())
                assertIs<DrainReport.Incomplete>(fixture.runtime.drain(timeout))
                assertEquals(1, recording.retireCalls.get())
                fixture.resources.validate()
            } finally {
                if (!manager.isShutdown) {
                    manager.submit { }.get(5, TimeUnit.SECONDS)
                    manager.shutdown()
                }
                assertTrue(manager.awaitTermination(5, TimeUnit.SECONDS))
            }
        }

    @Test
    fun `interrupted drain retains fatal retry sweep failure and original retirement failure`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        f.relay.failReap.set(true)
        val first = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
        val original = assertNotNull(first.cleanupFailure)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val fatal = LinkageError("controlled retry clock failure")
        beforeNative = { nr ->
            if (Thread.currentThread() === f.managerThread && nr == Arch.current().clock_gettime.toLong()) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                throw fatal
            }
        }
        val result = CompletableFuture<Pair<DrainReport, Boolean>>()
        val caller = Thread.ofPlatform().start {
            result.complete(f.runtime.drain(timeout) to Thread.currentThread().isInterrupted)
        }
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            caller.interrupt()
            caller.join(2000)
            assertFalse(caller.isAlive)
            val interrupted = result.get(1, TimeUnit.SECONDS)
            assertIs<DrainReport.Incomplete>(interrupted.first)
            assertTrue(interrupted.second)
        } finally {
            release.countDown()
            caller.join(6000)
            beforeNative = {}
        }
        val manager = runtimeManager(f.runtime)
        manager.submit {}.get(2, TimeUnit.SECONDS)
        f.relay.failReap.set(false)
        val later = assertIs<DrainReport.Incomplete>(f.runtime.drain(timeout))
        assertEquals(0, later.liveWorkers)
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertSame(fatal, later.cleanupFailure)
        assertTrue(fatal.suppressed.any { it === original })
        assertEquals(later, f.runtime.drain(timeout))
    }

    @Test
    fun `cancelled queued helper preparation cannot strand the retained manager admission`() =
        withRuntime { f ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val manager = runtimeManager(f.runtime)
        val blocked = manager.submit {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
        lateinit var quiescence: CountDownLatch
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            f.startPreparation()
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (manager.queue.isEmpty() && System.nanoTime() < deadline) Thread.yield()
            assertEquals(1, manager.queue.size)
            assertEquals(0, manager.queue.remainingCapacity())
            val queued = manager.queue.single()
            quiescence = queuedPreparationQuiescence(f, queued)
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertTrue(f.managerThread.isAlive)
            assertFalse(manager.isShutdown, "Queue-full drain must retain the original manager")
            requireNotNull(f.preparing).interrupt()
            assertIs<InterruptedException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        } finally {
            release.countDown()
        }
        blocked.get(2, TimeUnit.SECONDS)
        assertTrue(quiescence.await(2, TimeUnit.SECONDS))
        assertTrue(manager.queue.isEmpty(), "cancelled preparation must leave the bounded queue")
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(f.managerThread.isAlive)
        f.resources.validate()
        assertEquals(1, installs.get())
    }

    @Test
    fun `healthy helper first drain closes originals and joins owners before Complete`() =
        withRuntime { f ->
        f.startPreparation()
        val domain = f.completeSetup()
        val worker = f.runtime
            .submit(domain, Callable { Thread.currentThread() })
            .result()
            .toCompletableFuture()
            .get(2, TimeUnit.SECONDS)
        val manager = runtimeManager(f.runtime)
        val submitted = manager.taskCount
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(worker.isAlive || f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, f.relay.reaps.get())
        assertEquals(submitted + 1, manager.taskCount)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertEquals(submitted + 1, manager.taskCount)
    }

    @Test
    fun `drain before domain publication waits for claimed preparation rollback on the original manager`() =
        withRuntime { f ->
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        beforeNative = { nr ->
            if (Thread.currentThread() === f.managerThread && nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
        }
        try {
            f.startPreparation()
            check(entered.await(2, TimeUnit.SECONDS))
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertTrue(f.managerThread.isAlive)
            assertFalse(runtimeManager(f.runtime).isShutdown)
            f.resources.validate()
        } finally {
            release.countDown()
        }
        assertIs<java.util.concurrent.RejectedExecutionException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, installs.get(), "Unpublished rejected preparation must not install a worker")
    }

    @Test
    fun `timeout and interrupted callers reuse the same in flight drain without cancelling its owner`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        f.relay.beforeReap = {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
        }
        val result = CompletableFuture<DrainReport>()
        val draining = Thread.ofPlatform().start { result.complete(f.runtime.drain(timeout)) }
        try {
            check(entered.await(2, TimeUnit.SECONDS))
            val manager = runtimeManager(f.runtime)
            val submitted = manager.taskCount
            assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertEquals(submitted, manager.taskCount)
            val interrupted = CompletableFuture<Pair<DrainReport, Boolean>>()
            val caller = Thread.ofPlatform().start {
                Thread.currentThread().interrupt()
                interrupted.complete(f.runtime.drain(timeout) to Thread.currentThread().isInterrupted)
            }
            caller.join(2000)
            assertFalse(caller.isAlive)
            val observed = interrupted.get(1, TimeUnit.SECONDS)
            assertIs<DrainReport.Incomplete>(observed.first)
            assertTrue(observed.second)
            assertEquals(submitted, manager.taskCount)
            assertFalse(manager.isShutdown)
            f.resources.validate()
        } finally {
            release.countDown()
            draining.join(6000)
            assertFalse(draining.isAlive)
        }
        assertEquals(DrainReport.Complete, result.get(1, TimeUnit.SECONDS))
        assertFalse(f.managerThread.isAlive)
        assertEquals(1, f.relay.reaps.get())
    }

    @Test
    fun `drain during shutdown waits for queued manager work and never resubmits or recloses`() =
        withRuntime { f ->
        f.startPreparation()
        f.completeSetup()
        val reapEntered = CountDownLatch(1)
        val allowReap = CountDownLatch(1)
        val queuedEntered = CountDownLatch(1)
        val allowTermination = CountDownLatch(1)
        f.relay.beforeReap = {
            reapEntered.countDown()
            check(allowReap.await(5, TimeUnit.SECONDS))
        }
        val result = CompletableFuture<DrainReport>()
        val draining = Thread.ofPlatform().start { result.complete(f.runtime.drain(timeout)) }
        try {
            check(reapEntered.await(2, TimeUnit.SECONDS))
            val manager = runtimeManager(f.runtime)
            manager.submit {
                queuedEntered.countDown()
                check(allowTermination.await(5, TimeUnit.SECONDS))
            }
            allowReap.countDown()
            check(queuedEntered.await(2, TimeUnit.SECONDS))
            assertTrue(manager.isShutdown)
            assertFalse(manager.isTerminated)
            val submitted = manager.taskCount
            val report = assertIs<DrainReport.Incomplete>(f.runtime.drain(Duration.ofMillis(30)))
            assertEquals(1, report.liveWorkers)
            assertEquals(submitted, manager.taskCount)
            assertEquals(1, f.relay.reaps.get())
            assertFails { f.resources.validate() }
        } finally {
            allowReap.countDown()
            allowTermination.countDown()
            draining.join(6000)
            assertFalse(draining.isAlive)
        }
        assertEquals(DrainReport.Complete, result.get(1, TimeUnit.SECONDS))
        assertFalse(f.managerThread.isAlive)
        assertEquals(DrainReport.Complete, f.runtime.drain(timeout))
    }

    @Test
    fun `helper admission rejects concurrent and mixed preparation before acquiring another generation`() =
        withRuntime { f ->
        f.startPreparation()
        val cap = ConfinedDeadline.mint(f.relay.native) { 5_000_000_000 }
        val helper = f.relay.helper
        assertIs<Frame.Setup>(helper.receiveFrame(cap).frame)
        val manager = runtimeManager(f.runtime)
        val tasks = manager.taskCount
        assertFailsWith<IllegalStateException> { f.prepare() }
        assertFailsWith<IllegalStateException> { f.runtime.prepare(Policy.NO_EXEC_HOTSPOT, DomainLimits(1, 1)) }
        assertEquals(tasks, manager.taskCount)
        assertEquals(1, installs.get())
        requireNotNull(f.preparing).interrupt()
        assertIs<InterruptedException>(assertFailsWith<ExecutionException> { f.prepared.get(2, TimeUnit.SECONDS) }.cause)
        f.runtime.drain(timeout)
        f.runtime.drain(timeout)
        assertFalse(f.managerThread.isAlive)
        assertFails { f.resources.validate() }
        assertEquals(1, installs.get())
    }
}
