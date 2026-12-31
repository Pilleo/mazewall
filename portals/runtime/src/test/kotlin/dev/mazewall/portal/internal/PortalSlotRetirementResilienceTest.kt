package dev.mazewall.portal.internal

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.PortalCgroupUnavailableException
import dev.mazewall.portal.PortalCgroupUsage
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalRestartBudget
import dev.mazewall.portal.PortalWorkerLifecycle
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalIncompleteFrameException
import dev.mazewall.portal.spi.PortalReadTimeoutException
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.wire.PortalReplyBudget
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PortalSlotRetirementResilienceTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `LocalPortalCgroupController release polls cgroup procs before deleting`() {
        val dir = Files.createDirectory(tempDir.resolve("cg-poll"))
        val responses = ArrayDeque(listOf("1234\n", "1234\n", ""))
        val reads = AtomicInteger()
        val sleeps = mutableListOf<Long>()
        val controller = LocalPortalCgroupController(
            readProcs = {
                reads.incrementAndGet()
                responses.removeFirst()
            },
            sleepMillis = { millis -> sleeps.add(millis) },
        )

        controller.release(PortalCgroupHandle(dir))

        assertFalse(Files.exists(dir))
        assertEquals(3, reads.get())
        assertEquals(listOf(20L, 20L), sleeps)
    }

    @Test
    fun `LocalPortalCgroupController release restores interrupt flag when interrupted while busy`() {
        val dir = Files.createDirectory(tempDir.resolve("cg-interrupt"))
        val controller = LocalPortalCgroupController(
            readProcs = { "1234\n" },
            sleepMillis = { throw InterruptedException("stop polling") },
        )

        try {
            assertFailsWith<PortalCgroupUnavailableException> {
                controller.release(PortalCgroupHandle(dir))
            }
            assertTrue(Thread.currentThread().isInterrupted)
            assertTrue(Files.exists(dir))
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `WorkerRetirementTracker retirePump closes pending output stream on finalizeAbsent`() {
        val tracker = WorkerRetirementTracker()
        val closeCount = AtomicInteger()
        val output = object : InputStream() {
            override fun read(): Int = -1

            override fun close() {
                closeCount.incrementAndGet()
            }
        }
        val cleanup = ResourceRetirement()

        tracker.retirePump(
            cleanup = cleanup,
            label = "provisional worker output",
            output = output,
            deadline = null,
            unstoppedMessage = { "unstopped" },
            finalizeAbsent = false,
        )
        assertEquals(0, closeCount.get())
        assertEquals(ResourceSlot.Pending, tracker.pump)

        tracker.retirePump(
            cleanup = cleanup,
            label = "provisional worker output",
            output = output,
            deadline = null,
            unstoppedMessage = { "unstopped" },
            finalizeAbsent = true,
        )
        assertEquals(1, closeCount.get())
        assertEquals(ResourceSlot.Retired, tracker.pump)

        tracker.retirePump(
            cleanup = cleanup,
            label = "provisional worker output",
            output = output,
            deadline = null,
            unstoppedMessage = { "unstopped" },
            finalizeAbsent = true,
        )
        assertEquals(1, closeCount.get())
    }

    @Test
    fun `PortalInvocationRetirement awaitRetirement returns within budget for uncompleted future`() {
        val identity = Any()
        val retirement = PortalInvocationRetirement(identity, Deadline.afterMillis(5_000L))
        val pending = CompletableFuture<Unit>()

        retirement.run(
            Callable {
                PortalInvocationRetirement.retain(pending)
            },
        )
        val startNanos = System.nanoTime()
        val failure = retirement.awaitRetirement(timeoutMillis = 100L)
        val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)

        assertIs<TimeoutException>(assertNotNull(failure))
        assertTrue(elapsedMs < 1_000L, "awaitRetirement exceeded budget: ${elapsedMs}ms")
    }

    @Test
    fun `PortalInvocationRetirement awaitRetirement breaks cleanly on interruption`() {
        val identity = Any()
        val retirement = PortalInvocationRetirement(identity, Deadline.afterMillis(5_000L))
        val interrupting = object : CompletableFuture<Unit>() {
            override fun get(
                timeout: Long,
                unit: TimeUnit,
            ) {
                throw InterruptedException("caller cancelled")
            }
        }
        val second = CompletableFuture<Unit>()

        retirement.run(
            Callable {
                PortalInvocationRetirement.retain(interrupting)
                PortalInvocationRetirement.retain(second)
            },
        )
        try {
            val failure = retirement.awaitRetirement(timeoutMillis = 1_000L)
            assertIs<InterruptedException>(assertNotNull(failure))
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `WorkerOwnership retries transient cleanup failure in retiringSlots and replaces worker`() {
        val releaseAttempts = AtomicInteger()
        val cgroups = failingCgroupController {
            if (releaseAttempts.incrementAndGet() == 1) {
                throw PortalCgroupUnavailableException("transient EBUSY")
            }
        }
        val harness = ownershipHarness(cgroups)
        val dead = harness.newSlot(pid = 101L)
        val fresh = harness.newSlot(pid = 202L)
        val replacementPublished = CountDownLatch(1)
        harness.nextReplacement = {
            AcquiredWorker(fresh, PortalWorkerLifecycle(dev.mazewall.portal.PortalWorkerLifecycleState.STARTED, 202L))
        }
        harness.onStarted = { replacementPublished.countDown() }
        harness.registries.trackedSlots.add(dead)

        try {
            harness.ownership.scheduleRecycle(dead)
            assertTrue(replacementPublished.await(5, TimeUnit.SECONDS))
            val retiredFailure = assertFailsWith<ExecutionException> { dead.retired.get(5, TimeUnit.SECONDS) }
            assertIs<PortalCgroupUnavailableException>(retiredFailure.cause)
            assertEquals(2, releaseAttempts.get())
            assertTrue(harness.registries.retiringSlots.isEmpty())
            assertEquals(setOf(fresh), harness.registries.trackedSlots.toSet())
            assertEquals(ProcessBrokerLifecycle.Running, harness.lifecycle.get())
        } finally {
            harness.close(fresh)
        }
    }

    @Test
    fun `WorkerOwnership attempts replacement and detects depletion when retiring slot fails persistently`() {
        val releaseAttempts = AtomicInteger()
        val allowRelease = AtomicBoolean(false)
        val spawnAttempted = CountDownLatch(1)
        val lifecycleFailed = CountDownLatch(1)
        val cgroups = failingCgroupController {
            if (allowRelease.get()) return@failingCgroupController
            releaseAttempts.incrementAndGet()
            throw PortalCgroupUnavailableException("persistent EBUSY")
        }
        val harness = ownershipHarness(cgroups)
        harness.onLifecycleChanged = { next ->
            if (next is ProcessBrokerLifecycle.Failed) lifecycleFailed.countDown()
        }
        val dead = harness.newSlot(pid = 303L)
        harness.nextReplacement = {
            spawnAttempted.countDown()
            error("replacement spawn failed")
        }
        harness.registries.trackedSlots.add(dead)

        try {
            harness.ownership.scheduleRecycle(dead)
            assertTrue(spawnAttempted.await(5, TimeUnit.SECONDS))
            assertTrue(lifecycleFailed.await(5, TimeUnit.SECONDS))
            assertEquals(3, releaseAttempts.get())
            assertIs<ProcessBrokerLifecycle.Failed>(harness.lifecycle.get())
            assertTrue(harness.registries.trackedSlots.isEmpty())
            assertEquals(setOf(dead), harness.registries.retiringSlots.toSet())
            assertFalse(harness.ownership.allOwnedResourcesRetired(ResourceRetirement()))
        } finally {
            allowRelease.set(true)
            harness.close(dead)
        }
    }

    @Test
    fun `WorkerOwnership cools down without terminal Failed and exempts caller timeouts`() {
        val cgroups = failingCgroupController {}
        val spawnedPids = AtomicInteger(1000)
        val harness = ownershipHarness(cgroups, PortalRestartBudget(maxRestarts = 1, window = Duration.ofMillis(150)))
        harness.nextReplacement = {
            val pid = spawnedPids.incrementAndGet().toLong()
            val slot = harness.newSlot(pid)
            AcquiredWorker(slot, PortalWorkerLifecycle(dev.mazewall.portal.PortalWorkerLifecycleState.STARTED, pid))
        }
        val firstDead = harness.newSlot(pid = 900L)
        harness.registries.trackedSlots.add(firstDead)
        val extraSlots = mutableListOf<WorkerSlot>()
        try {
            // Crash 1 consumes the single budget slot and replaces immediately.
            harness.ownership.scheduleRecycle(firstDead, RecycleReason.WORKER_FAILURE)
            val afterCrash1 = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))
            extraSlots.add(afterCrash1)
            assertEquals(ProcessBrokerLifecycle.Running, harness.lifecycle.get())

            // Caller timeouts do not consume the crash-loop budget.
            harness.registries.idle.remove(afterCrash1)
            harness.ownership.scheduleRecycle(afterCrash1, RecycleReason.CALLER_TIMEOUT)
            val afterTimeout1 = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))
            extraSlots.add(afterTimeout1)
            assertEquals(ProcessBrokerLifecycle.Running, harness.lifecycle.get())

            // Crash 2 hits cooldown instead of permanently locking the broker into Failed, then recovers after the window.
            harness.registries.idle.remove(afterTimeout1)
            harness.ownership.scheduleRecycle(afterTimeout1, RecycleReason.WORKER_FAILURE)
            val afterCooldown = assertNotNull(harness.registries.idle.poll(5, TimeUnit.SECONDS))
            extraSlots.add(afterCooldown)
            assertEquals(ProcessBrokerLifecycle.Running, harness.lifecycle.get())
            assertEquals(setOf(afterCooldown), harness.registries.trackedSlots.toSet())
        } finally {
            harness.close(*extraSlots.toTypedArray())
        }
    }

    @Test
    fun `recycleReasonFor exempts only alive read timeouts and not incomplete frames`() {
        assertEquals(RecycleReason.CALLER_TIMEOUT, recycleReasonFor(processAlive = true, PortalReadTimeoutException()))
        assertEquals(RecycleReason.WORKER_FAILURE, recycleReasonFor(processAlive = true, PortalIncompleteFrameException()))
        assertEquals(RecycleReason.WORKER_FAILURE, recycleReasonFor(processAlive = false, PortalReadTimeoutException()))
        assertEquals(RecycleReason.WORKER_FAILURE, recycleReasonFor(processAlive = true, java.io.IOException("transport")))
    }

    private fun ownershipHarness(
        cgroups: PortalCgroupController,
        restartBudget: PortalRestartBudget = PortalRestartBudget(maxRestarts = 5, window = Duration.ofMinutes(1)),
    ): OwnershipHarness {
        val registries = BrokerRegistries(
            idle = ArrayBlockingQueue(2),
            trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
            provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
            acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
            lifecycleGate = Any(),
            retiringSlots = Collections.newSetFromMap(ConcurrentHashMap()),
        )
        val lifecycle = AtomicReference<ProcessBrokerLifecycle>(ProcessBrokerLifecycle.Running)
        val logger = Logger.getLogger("PortalSlotRetirementResilienceTest")
        val destroyer = SlotDestroyer(RealSocketManager, cgroups, registries, logger, onRetiredLifecycle = {})
        lateinit var harness: OwnershipHarness
        val ownership = WorkerOwnership(
            policy = PortalBrokerPolicy(
                instanceMode = PortalInstanceMode.STATELESS,
                restartBudget = restartBudget,
                audit = null,
                rawLaunch = null,
                replyBytes = PortalReplyBudget().group(),
            ),
            registries = registries,
            destroyer = destroyer,
            spawnWorkerFn = {
                val acquired = harness.nextReplacement()
                registries.provisionalSlots.add(acquired.slot)
                acquired
            },
            getLifecycle = { lifecycle.get() },
            setLifecycle = { next ->
                lifecycle.set(next)
                harness.onLifecycleChanged(next)
            },
            onStartedLifecycle = { harness.onStarted() },
            logger = logger,
        )
        harness = OwnershipHarness(registries, destroyer, ownership, lifecycle)
        return harness
    }

    private class OwnershipHarness(
        val registries: BrokerRegistries,
        val destroyer: SlotDestroyer,
        val ownership: WorkerOwnership,
        val lifecycle: AtomicReference<ProcessBrokerLifecycle>,
    ) {
        lateinit var nextReplacement: () -> AcquiredWorker
        var onStarted: () -> Unit = {}
        var onLifecycleChanged: (ProcessBrokerLifecycle) -> Unit = {}

        fun newSlot(pid: Long): WorkerSlot {
            val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-resilience-", "portal.sock")
            val server = RealSocketManager.createUnixServer(endpoint.path)
            val client = RealSocketManager.connect(endpoint.path)
            val peer = RealSocketManager.accept(server)
            RealSocketManager.close(client)
            val channel = PortalChannel(peer, RealSocketManager)
            val process = FakeLaunchHandle(pid)
            val pump = PortalWorkerOutput(ByteArrayInputStream(byteArrayOf()))
            val cgroup = PortalCgroupHandle(endpoint.dir.resolve("cg-$pid"))
            return WorkerSlot(process, channel, server, pump, DirectWorkerResources(endpoint, cgroup, null))
        }

        fun close(vararg extraSlots: WorkerSlot) {
            ownership.maintenance.shutdownNow()
            ownership.maintenance.awaitTermination(5, TimeUnit.SECONDS)
            extraSlots.forEach { slot -> destroyer.destroySlot(slot) }
        }
    }

    private class FakeLaunchHandle(
        override val brokerPid: Long,
    ) : PortalWorkerLaunchHandle {
        override val workerPid: Long = brokerPid
        override val isolatedIdentity = null
        override val isAlive: Boolean = false
        override val output: InputStream = ByteArrayInputStream(byteArrayOf())

        override fun exitCodeOrNull(): Int? = null

        override fun terminate(deadline: Deadline?) = Unit

        override fun awaitExit(
            timeout: Long,
            unit: TimeUnit,
        ): Boolean = true
    }

    private fun failingCgroupController(onRelease: (PortalCgroupHandle) -> Unit): PortalCgroupController =
        object : PortalCgroupController {
            override fun createAndAttach(
                root: Path,
                pid: Long,
                profile: PortalWorkerProfile,
            ) = error("unused")

            override fun createAndAttachOwned(
                root: Path,
                pid: Long,
                profile: PortalWorkerProfile,
            ) = error("unused")

            override fun verifyTaskCount(
                handle: PortalCgroupHandle,
                maxTasks: Int,
            ) = error("unused")

            override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage = PortalCgroupUsage(handle.directory.toString(), null, emptyMap(), null)

            override fun release(handle: PortalCgroupHandle) = onRelease(handle)
        }
}
