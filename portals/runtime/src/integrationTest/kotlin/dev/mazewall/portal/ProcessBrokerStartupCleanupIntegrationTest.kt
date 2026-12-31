package dev.mazewall.portal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.internal.IncompleteBrokerCleanupException
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@Execution(ExecutionMode.SAME_THREAD)
class ProcessBrokerStartupCleanupIntegrationTest {
    @Test
    fun `failed launch preserves ordinary and fatal identity and closes actual listener once`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        for (fatalLaunch in listOf(false, true)) {
            for (cleanupFailure in listOf(null, java.io.IOException("listener close denied"), AssertionError("fatal listener close"))) {
                assertFailedLaunchCase(fatalLaunch, cleanupFailure)
            }
        }
    }

    private fun assertFailedLaunchCase(
        fatalLaunch: Boolean,
        cleanupFailure: Throwable?,
    ) {
        val primary: Throwable = if (fatalLaunch) AssertionError("fatal launch") else java.io.IOException("launch denied")
        val listeners = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val closed = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val paths = mutableListOf<String>()
        val launches = AtomicInteger()
        val closeAttempts = AtomicInteger()
        var rejectedOwner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
        val sockets = object : SocketManager by RealSocketManager {
            override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
                RealSocketManager.createUnixServer(socketPath).also {
                    listeners.add(it)
                    paths.add(socketPath)
                }

            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (closeAttempts.incrementAndGet() == 1 && cleanupFailure != null) {
                    rejectedOwner = fd
                    throw cleanupFailure
                }
                RealSocketManager.close(fd)
                closed.add(fd)
            }
        }
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                launches.incrementAndGet()
                throw primary
            }
        }
        val broker = ProcessBroker(launcher = launcher, sockets = sockets)
        try {
            val result = runCatching { broker.start() }
            val expected = if (cleanupFailure is Error && primary !is Error) cleanupFailure else primary
            assertSame(expected, result.exceptionOrNull(), "actual startup Result must preserve cleanup precedence and exact identity")
            if (cleanupFailure != null) {
                assertEquals(1, expected.suppressed.size)
                assertSame(if (expected === primary) cleanupFailure else primary, expected.suppressed.single())
                assertSame(listeners.single(), rejectedOwner, "pre-native failure must belong to the actual acquired listener")
            }
            assertEquals(1, launches.get(), "failure must occur at the actual launcher boundary")
            assertEquals(1, listeners.size)
            assertEquals(1, closeAttempts.get(), "startup rollback must attempt the listener cleanup")
            assertEquals(if (cleanupFailure == null) 1 else 0, closed.size)
            if (cleanupFailure == null) assertSame(listeners.single(), closed.single(), "close must consume the actual acquired listener")
            assertFalse(Files.exists(Path.of(paths.single())), "rollback must unlink the actual socket")
            assertFalse(Files.exists(Path.of(paths.single()).parent), "rollback must remove the private endpoint directory")
            assertEquals(if (cleanupFailure == null) 0 else 1, broker.provisionalWorkers(), "only the rejected listener owner remains pending after endpoint cleanup")
            assertEquals(0, broker.trackedWorkers())
            assertEquals(0, broker.spawnedWorkers(), "failed launch must not publish a worker")
        } finally {
            broker.close()
        }
        val expectedAttempts = if (cleanupFailure == null) 1 else 2
        assertEquals(expectedAttempts, closeAttempts.get(), "later close retries only the rejected listener")
        assertEquals(0, broker.provisionalWorkers())
        assertSame(listeners.single(), closed.single(), "retry must retire the same actual listener owner")
        assertEquals(1, closed.size, "later broker close must not close the retired listener again")
        broker.close()
        assertEquals(expectedAttempts, closeAttempts.get(), "completed retirement must not be dispatched again")
    }

    @Test
    fun `fatal checkout retires child before propagating original error and suppresses cleanup`() {
        val children = java.util.concurrent.CopyOnWriteArrayList<Process>()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process = RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also(children::add)
        }
        val cleanup = java.io.IOException("listener cleanup failed")
        val failClose = AtomicBoolean(false)
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (failClose.compareAndSet(true, false)) throw cleanup
                RealSocketManager.close(fd)
            }
        }
        val broker = ProcessBroker(launcher = launcher, sockets = sockets)
        broker.start()
        val child = children.single()
        val runtime = LinuxNative.snapshot()
        val fatal = AssertionError("fatal request write")
        LinuxNative.setEngine(object : dev.mazewall.platform.engine.NativeEngine by runtime {
            override val memory = object : dev.mazewall.platform.engine.NativeMemory by runtime.memory {
                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: dev.mazewall.ffi.memory.ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw fatal

                override fun writev(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    iov: dev.mazewall.ffi.memory.ManagedSegment,
                    iovcnt: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw fatal
            }
        })
        try {
            failClose.set(true)
            assertSame(fatal, assertThrows(AssertionError::class.java) { broker.echo("fail") })
            assertFalse(child.isAlive, "fatal return must not leave checked-out process alive")
            assertTrue(fatal.suppressed.contains(cleanup), "channel cleanup must preserve fatal identity")
        } finally {
            LinuxNative.resetToDefault()
            broker.close()
        }
    }

    @Test
    fun `join timeout retains late process publication until it is reaped`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val launchEntered = CountDownLatch(1)
        val setupObserved = CountDownLatch(1)
        val releaseLaunch = CountDownLatch(1)
        var lateChild: Process? = null
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                launchEntered.countDown()
                setupObserved.countDown()
                assertTrue(releaseLaunch.await(5, TimeUnit.SECONDS))
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also { lateChild = it }
            }
        }
        // Only close/join is under a short deadline; real prelaunch measurement uses the normal startup budget.
        val broker = ProcessBroker(launcher = launcher, limits = PortalRuntimeLimits(closeTimeout = java.time.Duration.ofMillis(100L)))
        val startup = CompletableFuture.runAsync { broker.start() }
        startup.whenComplete { _, _ -> setupObserved.countDown() }
        var primaryFailure: Throwable? = null
        try {
            val observed = setupObserved.await(5, TimeUnit.SECONDS)
            if (!observed || launchEntered.count != 0L) {
                val failure = if (startup.isDone) runCatching { startup.get(0, TimeUnit.SECONDS) }.exceptionOrNull() else null
                throw AssertionError(
                    "launcher entry not observed: startupDone=${startup.isDone}, state=${broker.lifecycleState()}, provisional=${broker.provisionalWorkers()}",
                    failure?.cause ?: failure,
                )
            }

            assertThrows(IncompleteBrokerCleanupException::class.java) { broker.close() }

            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertEquals(1, broker.provisionalWorkers(), "active acquisition must remain registered after join timeout")
            releaseLaunch.countDown()
            assertThrows(Exception::class.java) { startup.get(10, TimeUnit.SECONDS) }
            awaitCondition(java.time.Duration.ofSeconds(5), "late child reaped") { lateChild?.isAlive == false }
            broker.close()
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            assertEquals(0, broker.provisionalWorkers())
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            releaseLaunch.countDown()
            finishLatePublicationFixture(
                primaryFailure,
                awaitStartup = { startup.handle { _, _ -> Unit }.get(10, TimeUnit.SECONDS) },
                closeBroker = { broker.close() },
            )
        }
    }

    private fun finishLatePublicationFixture(
        primaryFailure: Throwable?,
        awaitStartup: () -> Unit,
        closeBroker: () -> Unit,
    ) {
        val cleanupFailures = listOfNotNull(
            runCatching(awaitStartup).exceptionOrNull(),
            runCatching(closeBroker).exceptionOrNull(),
        )
        val reportedFailure = primaryFailure ?: cleanupFailures.firstOrNull() ?: return
        cleanupFailures.filterNot { it === reportedFailure }.forEach(reportedFailure::addSuppressed)
        if (primaryFailure == null) throw reportedFailure
    }

    @Test
    fun `late publication cleanup retains settlement and close failures`() {
        val failure = AssertionError("fixture assertion")
        val settlement = java.util.concurrent.TimeoutException("startup settlement")
        val close = IllegalStateException("broker close")

        finishLatePublicationFixture(failure, { throw settlement }, { throw close })
        assertEquals(listOf(settlement, close), failure.suppressed.toList())

        val reported = assertThrows(java.util.concurrent.TimeoutException::class.java) {
            finishLatePublicationFixture(null, { throw settlement }, { throw close })
        }
        assertSame(settlement, reported)
        assertEquals(listOf(close), reported.suppressed.toList())
    }

    @Test
    fun `interrupted close retains active acquisition for later cleanup`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val launchEntered = CompletableFuture<Unit>()
        val releaseLaunch = CountDownLatch(1)
        var lateChild: Process? = null
        val socketReceipts = SocketReceipts()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                launchEntered.complete(Unit)
                // The fixture owns the release. A launcher timeout would settle the acquisition under test.
                releaseLaunch.await()
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also { lateChild = it }
            }
        }
        val broker = ProcessBroker(launcher = launcher, sockets = socketReceipts, limits = PortalRuntimeLimits(startupTimeout = java.time.Duration.ofMillis(5_000L)))
        val startup = CompletableFuture.runAsync { broker.start() }
        val closeReturned = CountDownLatch(1)
        val closeResult = AtomicReference<Result<Unit>?>()
        val closeInterrupted = AtomicBoolean()
        val closer = Thread.ofPlatform().unstarted {
            try {
                closeResult.set(runCatching { broker.close() })
            } finally {
                closeInterrupted.set(Thread.currentThread().isInterrupted)
                closeReturned.countDown()
            }
        }
        var primaryFailure: Throwable? = null
        try {
            CompletableFuture.anyOf(launchEntered, startup).get(5, TimeUnit.SECONDS)
            assertTrue(launchEntered.isDone, "startup finished before entering the launcher")
            closer.start()
            awaitCondition(java.time.Duration.ofSeconds(2), "close in awaitBrokerStartup for active launcher acquisition") {
                val stack = closer.stackTrace
                stack.any {
                    it.className == "dev.mazewall.portal.internal.ProcessBrokerAwaitHelpersKt" &&
                        it.methodName.startsWith("awaitBrokerStartup")
                } &&
                    stack.any { it.className == "java.util.concurrent.CountDownLatch" && it.methodName == "await" }
            }
            assertFalse(startup.isDone, "startup must still own the acquisition at interruption")
            assertEquals(1, broker.provisionalWorkers())
            closer.interrupt()
            assertTrue(closeReturned.await(2, TimeUnit.SECONDS), "close did not return: state=${closer.state}, interrupt=${closer.isInterrupted}, failure=${closeResult.get()?.exceptionOrNull()}")
            val failure = requireNotNull(closeResult.get()).exceptionOrNull()
            if (failure != null && failure !is IncompleteBrokerCleanupException) throw failure
            assertTrue(failure is IncompleteBrokerCleanupException, "actual failure=${failure?.stackTraceToString()}, interrupt=${closeInterrupted.get()}")
            assertTrue(closeInterrupted.get(), "close must preserve interrupt; actual failure=$failure")

            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertEquals(1, broker.provisionalWorkers())
            releaseLaunch.countDown()
            assertThrows(Exception::class.java) { startup.get(10, TimeUnit.SECONDS) }
            awaitCondition(java.time.Duration.ofSeconds(5), "late interrupted-close child reaped") { lateChild?.isAlive == false }
            broker.close()
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            assertFalse(requireNotNull(lateChild).isAlive, "retry must retire the actual late publication")
            assertEquals(0, broker.provisionalWorkers(), "retry must discharge retained acquisition ownership")
            socketReceipts.assertAllRetired()
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            releaseLaunch.countDown()
            finishLatePublicationFixture(
                primaryFailure,
                awaitStartup = {
                    closer.join(2000)
                    assertFalse(closer.isAlive, "interrupted close thread must exit")
                    startup.handle { _, _ -> Unit }.get(10, TimeUnit.SECONDS)
                },
                closeBroker = { broker.close() },
            )
        }
    }

    @Test
    fun `interrupted close while worker reap is active classifies as incomplete cleanup and retries cleanly`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val reapEntered = CountDownLatch(1)
        val releaseReap = CountDownLatch(1)
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        val launcher = object : ProcessLauncher by receipts {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                val child = receipts.startProcess(args, redirectErrorStream, preparation)
                return object : Process() {
                    override fun getOutputStream() = child.outputStream

                    override fun getInputStream() = child.inputStream

                    override fun getErrorStream() = child.errorStream

                    override fun waitFor() = child.waitFor()

                    override fun waitFor(
                        timeout: Long,
                        unit: TimeUnit,
                    ): Boolean {
                        reapEntered.countDown()
                        if (!releaseReap.await(timeout, unit)) return false
                        return child.waitFor(timeout, unit)
                    }

                    override fun exitValue() = child.exitValue()

                    override fun destroy() = child.destroy()

                    override fun destroyForcibly() = apply { child.destroyForcibly() }

                    override fun isAlive() = child.isAlive

                    override fun toHandle() = child.toHandle()

                    override fun pid() = child.pid()
                }
            }
        }
        val broker = ProcessBroker(launcher = launcher, sockets = socketReceipts, limits = PortalRuntimeLimits(closeTimeout = java.time.Duration.ofMillis(5_000L)))
        val closeReturned = CountDownLatch(1)
        val closeResult = AtomicReference<Result<Unit>?>()
        val closeInterrupted = AtomicBoolean()
        val closer = Thread.ofPlatform().unstarted {
            try {
                closeResult.set(runCatching { broker.close() })
            } finally {
                closeInterrupted.set(Thread.currentThread().isInterrupted)
                closeReturned.countDown()
            }
        }
        try {
            broker.start()
            closer.start()
            assertTrue(reapEntered.await(5, TimeUnit.SECONDS), "close did not enter worker reap")
            closer.interrupt()
            assertTrue(closeReturned.await(5, TimeUnit.SECONDS), "interrupted close did not return")
            val failure = requireNotNull(closeResult.get()).exceptionOrNull()
            assertTrue(failure is IncompleteBrokerCleanupException, "actual failure=${failure?.stackTraceToString()}")
            assertTrue(closeInterrupted.get(), "close must preserve interrupt status")
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertEquals(1, broker.trackedWorkers(), "unreaped slot must remain retained for retry")

            releaseReap.countDown()
            broker.close()
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            assertEquals(0, broker.trackedWorkers())
            assertTrue(receipts.children.none(Process::isAlive))
            socketReceipts.assertAllRetired()
        } finally {
            releaseReap.countDown()
            if (closer.state != Thread.State.NEW) closer.join(5_000)
            broker.close()
        }
    }

    @Test
    fun `fatal close still publishes failure and releases concurrent close waiter`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val closeEntered = CountDownLatch(1)
        val releaseClose = CountDownLatch(1)
        val fatal = AssertionError("fatal pre-native close")
        val attempts = AtomicInteger()
        val socketReceipts = SocketReceipts()
        val childReceipts = ChildReceipts()
        var failedOwner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
        val sockets = object : SocketManager by socketReceipts {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (attempts.incrementAndGet() == 1) {
                    failedOwner = fd
                    closeEntered.countDown()
                    assertTrue(releaseClose.await(30, TimeUnit.SECONDS))
                    throw fatal
                }
                socketReceipts.close(fd)
            }
        }
        val broker = ProcessBroker(sockets = sockets, launcher = childReceipts)
        broker.start()
        val first = CompletableFuture.runAsync({ broker.close() }, { Thread.ofPlatform().start(it) })
        val waiterResult = CompletableFuture<Unit>()
        val waiter = Thread.ofPlatform().unstarted {
            try {
                broker.close()
                waiterResult.complete(Unit)
            } catch (failure: Throwable) {
                waiterResult.completeExceptionally(failure)
            }
        }
        try {
            assertTrue(closeEntered.await(30, TimeUnit.SECONDS))
            waiter.start()
            awaitCondition(java.time.Duration.ofSeconds(30), "concurrent closer joined shared close") {
                val stack = waiter.stackTrace
                stack.any {
                    it.className == "dev.mazewall.portal.internal.ProcessBrokerAwaitHelpersKt" &&
                        it.methodName.startsWith("awaitBrokerCloseOperation")
                } &&
                    stack.any { it.className == "java.util.concurrent.CompletableFuture" && it.methodName == "get" }
            }
            releaseClose.countDown()

            val thrown = assertThrows(Exception::class.java) { first.get(10, TimeUnit.SECONDS) }
            assertSame(fatal, thrown.cause)
            val waiterThrown = assertThrows(Exception::class.java) { waiterResult.get(5, TimeUnit.SECONDS) }
            assertSame(fatal, waiterThrown.cause, "every closer must observe the shared cleanup failure")
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertFalse(childReceipts.children.single().isAlive, "fatal socket close must not prevent actual child retirement")
            assertTrue(socketReceipts.retired.none { it === failedOwner }, "pre-native fatal must not discharge the failed socket owner")

            broker.close()
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            socketReceipts.assertAllRetired()
            assertEquals(1, socketReceipts.retired.count { it === failedOwner }, "retry must retire the exact owner rejected by fatal close")
        } finally {
            releaseClose.countDown()
            try {
                first.handle { _, _ -> Unit }.get(30, TimeUnit.SECONDS)
                if (waiter.state != Thread.State.NEW) waiter.join(30_000)
            } finally {
                broker.close()
            }
        }
    }

    @Test
    fun `close waits for cancelled startup and reaps every provisional child`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val secondLaunchEntered = CountDownLatch(1)
        val releaseSecondLaunch = CountDownLatch(1)
        val children = java.util.concurrent.CopyOnWriteArrayList<Process>()
        val starts = AtomicInteger()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                if (starts.incrementAndGet() == 2) {
                    secondLaunchEntered.countDown()
                    assertTrue(releaseSecondLaunch.await(30, TimeUnit.SECONDS))
                }
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also(children::add)
            }
        }
        val broker = ProcessBroker(limits = PortalRuntimeLimits(workers = 2), launcher = launcher)
        val startup = CompletableFuture.runAsync({ broker.start() }, { Thread.ofPlatform().start(it) })
        val closing = CompletableFuture<Unit>()
        val closer = Thread.ofPlatform().unstarted {
            try {
                broker.close()
                closing.complete(Unit)
            } catch (failure: Throwable) {
                closing.completeExceptionally(failure)
            }
        }
        try {
            assertTrue(secondLaunchEntered.await(30, TimeUnit.SECONDS))
            closer.start()
            awaitCondition(java.time.Duration.ofSeconds(30), "close awaiting cancelled startup") {
                val stack = closer.stackTrace
                broker.lifecycleState() == ProcessBrokerLifecycle.Closing &&
                    stack.any {
                        it.className == "dev.mazewall.portal.internal.ProcessBrokerAwaitHelpersKt" &&
                            it.methodName.startsWith("awaitBrokerStartup")
                    } &&
                    stack.any { it.className == "java.util.concurrent.CountDownLatch" && it.methodName == "await" }
            }
            assertFalse(closing.isDone, "close must join the startup owner before publishing Closed")
            releaseSecondLaunch.countDown()

            assertThrows(Exception::class.java) { startup.get(10, TimeUnit.SECONDS) }
            closing.get(10, TimeUnit.SECONDS)
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            assertTrue(children.none(Process::isAlive), "all provisional children must be reaped")
        } finally {
            releaseSecondLaunch.countDown()
            try {
                startup.handle { _, _ -> Unit }.get(30, TimeUnit.SECONDS)
                if (closer.state != Thread.State.NEW) closer.join(30_000)
            } finally {
                broker.close()
            }
        }
    }

    @Test
    fun `failed provisional rollback is retained for close retry`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val starts = AtomicInteger()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                if (starts.incrementAndGet() == 2) error("second worker launch failed")
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation)
            }
        }
        val closes = AtomicInteger()
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (closes.incrementAndGet() == 1) throw java.io.IOException("pre-native channel close")
                RealSocketManager.close(fd)
            }
        }
        val broker = ProcessBroker(limits = PortalRuntimeLimits(workers = 2), launcher = launcher, sockets = sockets)

        assertThrows(IllegalStateException::class.java) { broker.start() }
        assertEquals(1, broker.provisionalWorkers(), "unfinished rollback owner must remain registered")

        broker.close()

        assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
        assertEquals(0, broker.provisionalWorkers())
        assertEquals(4, closes.get(), "retry only the provisional listener whose pre-native close failed")
    }

    @Test
    fun `fatal provisional rollback remains retryable after startup publishes failure`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val starts = AtomicInteger()
        val primary = IllegalStateException("second worker launch failed")
        var firstChild: Process? = null
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                if (starts.incrementAndGet() == 2) throw primary
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also { firstChild = it }
            }
        }
        val fatal = AssertionError("fatal provisional listener close")
        val closes = AtomicInteger()
        var failedOwner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>? = null
        val retiredOwners = mutableListOf<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (closes.incrementAndGet() == 1) {
                    failedOwner = fd
                    throw fatal
                }
                RealSocketManager.close(fd)
                retiredOwners.add(fd)
            }
        }
        val broker = ProcessBroker(limits = PortalRuntimeLimits(workers = 2), launcher = launcher, sockets = sockets)

        assertSame(fatal, assertThrows(AssertionError::class.java) { broker.start() })
        assertTrue(fatal.suppressed.any { it === primary }, "fatal listener cleanup must retain the exact failed-launch primary")
        assertFalse(requireNotNull(firstChild).isAlive, "fatal rollback must still physically retire the already acquired child")
        assertTrue(retiredOwners.none { it === failedOwner }, "pre-native fatal close must retain its actual owner for retry")
        assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
        assertEquals(1, broker.provisionalWorkers())

        broker.close()

        assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
        assertEquals(0, broker.provisionalWorkers())
        assertEquals(1, retiredOwners.count { it === failedOwner }, "retry must close the exact retained listener once")
        assertTrue(retiredOwners.indices.all { index -> retiredOwners.take(index).none { it === retiredOwners[index] } }, "no actual socket owner may be closed twice")
        broker.close()
        assertEquals(1, retiredOwners.count { it === failedOwner }, "idempotent close must not repeat native retirement")
    }

    @Test
    fun `second worker startup failure rolls back the unpublished first worker`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val starts = AtomicInteger()
        var first: Process? = null
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                if (starts.incrementAndGet() == 2) error("second worker launch failed")
                return RealProcessLauncher.startProcess(args, redirectErrorStream, preparation).also { first = it }
            }
        }
        val broker = ProcessBroker(limits = PortalRuntimeLimits(workers = 2), launcher = launcher)

        assertThrows(IllegalStateException::class.java) { broker.start() }

        assertEquals(ProcessBrokerLifecycle.Failed("second worker launch failed"), broker.lifecycleState())
        assertEquals(0, broker.trackedWorkers())
        assertEquals(0, broker.idleSize())
        assertTrue(first?.isAlive == false, "provisional first worker must be destroyed and reaped")
        broker.close()
    }

    @Test
    fun `worker connection and readiness share one bounded startup deadline`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val launcherEntered = AtomicBoolean()
        val child = AtomicReference<Process>()
        val launcher = object : ProcessLauncher by RealProcessLauncher {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: JvmLaunchPreparation,
            ): Process {
                launcherEntered.set(true)
                return ProcessBuilder("sleep", "60").start().also(child::set)
            }
        }
        val reapFixtureChild = AutoCloseable {
            child.get()?.takeIf(Process::isAlive)?.let { process ->
                process.destroyForcibly()
                check(process.waitFor(5, TimeUnit.SECONDS)) { "Fixture worker ${process.pid()} did not retire" }
            }
        }

        reapFixtureChild.use {
            ProcessBroker(launcher = launcher, limits = PortalRuntimeLimits(startupTimeout = java.time.Duration.ofMillis(150L))).use { broker ->
                val startedAt = System.nanoTime()
                val startupFailure = assertThrows(IllegalStateException::class.java) { broker.start() }
                val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
                val worker = child.get()
                    ?: throw AssertionError("Startup failed without a published worker (launcher entered=${launcherEntered.get()})", startupFailure)
                if (worker.isAlive) throw AssertionError("Timed-out worker ${worker.pid()} is still alive", startupFailure)
                if (elapsedMs >= 3_000) throw AssertionError("Startup deadline escaped after ${elapsedMs}ms", startupFailure)
                assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            }
        }
    }

    @Test
    fun `worker checkout consumes the same budget as the subsequent RPC`() {
        ProcessBroker(limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(2_000L))).use { broker ->
            broker.start()
            val secondReady = CountDownLatch(1)
            val startSecond = CountDownLatch(1)
            val firstWrite = CountDownLatch(1)
            val releaseWrite = CountDownLatch(1)
            val firstThread = AtomicReference<Thread>()
            val gateOnce = AtomicBoolean(true)
            val secondResult = CompletableFuture<Unit>()
            val second = Thread.ofPlatform().start {
                try {
                    secondReady.countDown()
                    assertTrue(startSecond.await(30, TimeUnit.SECONDS))
                    val failure = assertThrows(PortalCallException::class.java) { broker.sleep(1_500) }
                    assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failure.evidence)
                    assertTrue(failure.cause is PortalReadTimeoutException, "Second request must reach reply wait after checkout: $failure")
                    secondResult.complete(Unit)
                } catch (failure: Throwable) {
                    secondResult.completeExceptionally(failure)
                }
            }
            val runtime = LinuxNative.snapshot()
            LinuxNative.setEngine(object : dev.mazewall.platform.engine.NativeEngine by runtime {
                override val memory = object : dev.mazewall.platform.engine.NativeMemory by runtime.memory {
                    override fun write(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        buf: dev.mazewall.ffi.memory.ManagedSegment,
                        count: Long,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (Thread.currentThread() === firstThread.get() && gateOnce.compareAndSet(true, false)) {
                            firstWrite.countDown()
                            check(releaseWrite.await(2, TimeUnit.SECONDS))
                        }
                        return runtime.memory.write(fd, buf, count)
                    }

                    override fun writev(
                        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                        iov: dev.mazewall.ffi.memory.ManagedSegment,
                        iovcnt: Int,
                    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        if (Thread.currentThread() === firstThread.get() && gateOnce.compareAndSet(true, false)) {
                            firstWrite.countDown()
                            check(releaseWrite.await(2, TimeUnit.SECONDS))
                        }
                        return runtime.memory.writev(fd, iov, iovcnt)
                    }
                }
            })
            var first: CompletableFuture<Void>? = null
            try {
                assertTrue(secondReady.await(30, TimeUnit.SECONDS))
                first = CompletableFuture.runAsync({
                    firstThread.set(Thread.currentThread())
                    broker.sleep(1_500)
                }, { Thread.ofPlatform().start(it) })
                assertTrue(firstWrite.await(2, TimeUnit.SECONDS), "first caller must reach request write after checkout")
                startSecond.countDown()
                awaitCondition(java.time.Duration.ofSeconds(2), "second caller blocked in checkout") {
                    val stack = second.stackTrace
                    stack.any {
                        (it.className == "dev.mazewall.portal.ProcessBroker" || it.className == "dev.mazewall.portal.internal.PortalRecycleCoordinator") &&
                            it.methodName.startsWith("checkoutWorker")
                    } &&
                        stack.any { it.className == "java.util.concurrent.ArrayBlockingQueue" && it.methodName == "poll" }
                }
                releaseWrite.countDown()
                secondResult.get(5, TimeUnit.SECONDS)
                first.get(5, TimeUnit.SECONDS)
            } finally {
                startSecond.countDown()
                releaseWrite.countDown()
                try {
                    first?.handle { _, _ -> Unit }?.get(10, TimeUnit.SECONDS)
                    second.join(10_000)
                } finally {
                    LinuxNative.setEngine(runtime)
                }
            }
        }
    }

    @Test
    fun `interrupted capability admission preserves interruption and never reuses the partial-frame worker`() {
        val fixture = Files.createTempFile("mazewall-portal-interrupt-", ".txt")
        Files.writeString(fixture, "blocked grant")
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        ProcessBroker(
            launcher = receipts,
            sockets = socketReceipts,
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(5_000L)),
            grantRoots = PortalGrantRoots.of(PortalGrantRoot(PROCESS_BROKER_FIXTURE_ROOT, fixture.parent)),
        ).use { broker ->
            broker.start()
            val interruptedChild = receipts.children.single()
            val capability = broker.openReadOnly(PROCESS_BROKER_FIXTURE_ROOT, fixture.fileName.toString())
            val grantedFdPath = capability.borrow { fd ->
                Path.of("/proc/self/fd/${fd.value}").also { path ->
                    assertEquals(fixture.toRealPath(), Files.readSymbolicLink(path), "native grant must pin the actual fixture")
                }
            }
            val borrowEntered = CountDownLatch(1)
            val releaseBorrow = CountDownLatch(1)
            val borrower = CompletableFuture.runAsync {
                capability.borrow {
                    borrowEntered.countDown()
                    assertTrue(releaseBorrow.await(5, TimeUnit.SECONDS))
                }
            }
            assertTrue(borrowEntered.await(2, TimeUnit.SECONDS))
            val interrupted = AtomicReference<Result<Int>?>()
            val interruptPreserved = AtomicBoolean()
            val waiting = Thread.ofPlatform().start {
                interrupted.set(runCatching { broker.checksum(capability) })
                interruptPreserved.set(Thread.currentThread().isInterrupted)
            }
            awaitCondition(java.time.Duration.ofSeconds(2), "caller admitted channel before blocked capability") {
                broker.idleSize() == 0 && waiting.state == Thread.State.TIMED_WAITING
            }
            waiting.interrupt()
            waiting.join(2_000)
            releaseBorrow.countDown()
            borrower.get(2, TimeUnit.SECONDS)
            capability.close()
            val remainingTarget = try {
                Files.readSymbolicLink(grantedFdPath)
            } catch (_: java.nio.file.NoSuchFileException) {
                null
            }
            assertFalse(remainingTarget == fixture.toRealPath(), "actual kernel-issued grant must retire before fixture deletion; integer reuse for another owner is permitted")
            Files.deleteIfExists(fixture)

            assertFalse(waiting.isAlive)
            val failure = requireNotNull(interrupted.get()).exceptionOrNull()
            if (failure != null && failure !is PortalCallException) throw failure
            assertTrue(interruptPreserved.get(), "broker must restore the interrupted flag")
            assertTrue(failure is PortalCallException)
            assertTrue(failure?.cause is InterruptedException)
            awaitCondition(java.time.Duration.ofSeconds(10), "interrupted partial-frame worker replaced") {
                broker.idleSize() == 1 && broker.spawnedWorkers() == 2
            }
            assertFalse(interruptedChild.isAlive, "replacement must follow physical partial-frame retirement")
            assertEquals("still-usable", broker.echo("still-usable"))
        }
        assertTrue(receipts.children.all { !it.isAlive }, "close must reap both original and replacement receipts")
        socketReceipts.assertAllRetired()
    }

    @Test
    fun `interrupted idle checkout preserves interruption without retiring an unclaimed worker`() {
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        ProcessBroker(launcher = receipts, sockets = socketReceipts, limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(5_000L))).use { broker ->
            broker.start()
            val activeChild = receipts.children.single()
            val activeOwners = socketReceipts.acquired.toList()
            val active = CompletableFuture.runAsync { broker.sleep(2_000) }
            awaitCondition(java.time.Duration.ofSeconds(2), "worker checked out") { broker.idleSize() == 0 }
            val interrupted = AtomicReference<Result<String>?>()
            val interruptPreserved = AtomicBoolean()
            val waiting = Thread.ofPlatform().start {
                interrupted.set(runCatching { broker.echo("must-not-run") })
                interruptPreserved.set(Thread.currentThread().isInterrupted)
            }
            awaitCondition(java.time.Duration.ofSeconds(2), "second caller waiting for worker") {
                waiting.state == Thread.State.TIMED_WAITING || waiting.state == Thread.State.WAITING
            }
            waiting.interrupt()
            waiting.join(2_000)

            assertFalse(waiting.isAlive)
            val failure = requireNotNull(interrupted.get()).exceptionOrNull()
            if (failure != null && failure !is PortalCallException) throw failure
            assertTrue(interruptPreserved.get(), "broker must restore the interrupted flag")
            assertTrue(failure is PortalCallException)
            assertTrue(failure?.cause is InterruptedException)
            assertTrue(activeChild.isAlive, "unclaimed waiter interruption must not retire the active caller's child")
            assertTrue(activeOwners.none { owner -> socketReceipts.retired.any { it === owner } }, "unclaimed interruption must not close the active worker's actual sockets")
            active.get(5, TimeUnit.SECONDS)
            assertEquals(1, broker.spawnedWorkers())
            assertEquals("still-usable", broker.echo("still-usable"))
        }
        assertFalse(receipts.children.single().isAlive, "owner close must reap the same retained child")
        socketReceipts.assertAllRetired()
    }
}
