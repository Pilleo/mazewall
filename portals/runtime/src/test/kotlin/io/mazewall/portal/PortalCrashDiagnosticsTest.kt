package io.mazewall.portal

import io.mazewall.enforcer.diagnostics.DiagnosticEventListener
import io.mazewall.enforcer.diagnostics.MazewallEvents
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.SlotRetirementReason
import io.mazewall.portal.internal.BrokerRegistries
import io.mazewall.portal.internal.DirectWorkerResources
import io.mazewall.portal.internal.PortalCgroupController
import io.mazewall.portal.internal.PortalCgroupHandle
import io.mazewall.portal.internal.PortalSlotCrashReporter
import io.mazewall.portal.internal.PortalWorkerLaunchHandle
import io.mazewall.portal.internal.PortalWorkerOutput
import io.mazewall.portal.internal.SlotDestroyer
import io.mazewall.portal.internal.WorkerSlot
import io.mazewall.portal.internal.isPeerDeathTransportFailure
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalIncompleteFrameException
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.PortalReadTimeoutException
import io.mazewall.portal.spi.PortalRemoteFailure
import io.mazewall.portal.spi.PortalRemoteFailureCodec
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.nio.file.Path
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalCrashDiagnosticsTest {
    @Test
    fun `SlotDestroyer samples cgroup exit status and output before retiring cgroup and emits crash event once`() {
        val events = CopyOnWriteArrayList<String>()
        val observedCrashes = mutableListOf<PortalWorkerCrashReport>()
        val emitted = CopyOnWriteArrayList<MazewallEvents.PortalWorkerCrashed>()
        val listener = DiagnosticEventListener { event ->
            if (event is MazewallEvents.PortalWorkerCrashed) emitted.add(event)
        }
        MazewallEvents.register(listener)
        try {
            val cgroups =
                object : PortalCgroupController {
                    override fun createAndAttach(
                        root: Path,
                        pid: Long,
                        profile: PortalWorkerProfile,
                    ): PortalCgroupHandle? = error("unused")

                    override fun createAndAttachOwned(
                        root: Path,
                        pid: Long,
                        profile: PortalWorkerProfile,
                    ): PortalCgroupHandle = error("unused")

                    override fun verifyTaskCount(
                        handle: PortalCgroupHandle,
                        maxTasks: Int,
                    ) = error("unused")

                    override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage {
                        events.add("sample-cgroup")
                        return PortalCgroupUsage(
                            directory = handle.directory.toString(),
                            memoryCurrentBytes = 64_000_000L,
                            memoryEvents = mapOf("oom_kill" to 1L),
                            cpuUsageMicros = 500L,
                        )
                    }

                    override fun sampleMemoryPeakBytes(handle: PortalCgroupHandle): Long {
                        events.add("sample-peak")
                        return 67_108_864L
                    }

                    override fun release(handle: PortalCgroupHandle) {
                        events.add("release-cgroup")
                    }
                }
            val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-crash-unit-", "portal.sock")
            val server = RealSocketManager.createUnixServer(endpoint.path)
            val client = RealSocketManager.connect(endpoint.path)
            val peer = RealSocketManager.accept(server)
            RealSocketManager.close(client)
            val channel = PortalChannel(peer, RealSocketManager)
            val pump = PortalWorkerOutput(ByteArrayInputStream("fatal-stderr-line\n".toByteArray(Charsets.UTF_8)))
            pump.thread.join(2_000L)
            val process =
                object : PortalWorkerLaunchHandle {
                    override val brokerPid: Long = 4242L
                    override val workerPid: Long = 4242L
                    override val isolatedIdentity = null
                    override val isAlive: Boolean = false
                    override val output: InputStream = ByteArrayInputStream(byteArrayOf())

                    override fun exitCodeOrNull(): Int {
                        events.add("exit-code")
                        return 137
                    }

                    override fun terminate(deadline: Deadline?) = Unit

                    override fun awaitExit(
                        timeout: Long,
                        unit: TimeUnit,
                    ): Boolean = true
                }
            val cgroup = PortalCgroupHandle(endpoint.dir.resolve("cg-4242"))
            val slot = WorkerSlot(process, channel, server, pump, DirectWorkerResources(endpoint, cgroup, null))
            slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
            slot.crash.failureReason = "worker lost"
            val registries =
                BrokerRegistries(
                    idle = ArrayBlockingQueue(1),
                    trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                    provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                    provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
                    acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
                    lifecycleGate = Any(),
                )
            registries.trackedSlots.add(slot)
            val destroyer =
                SlotDestroyer(
                    sockets = RealSocketManager,
                    cgroupController = cgroups,
                    registries = registries,
                    logger = Logger.getLogger("PortalCrashDiagnosticsTest"),
                    onRetiredLifecycle = {},
                    onCrashObserved = { observedCrashes.add(it) },
                )

            assertTrue(destroyer.destroySlot(slot))
            assertTrue(destroyer.destroySlot(slot))

            val releaseIdx = events.indexOf("release-cgroup")
            assertTrue(releaseIdx > 0, "expected release-cgroup after sampling: $events")
            assertTrue(events.indexOf("sample-cgroup") < releaseIdx, events.toString())
            assertTrue(events.indexOf("sample-peak") < releaseIdx, events.toString())
            assertTrue(events.indexOf("exit-code") < releaseIdx, events.toString())

            val report = assertNotNull(slot.crash.report.get())
            assertEquals(4242L, report.pid)
            assertEquals(137, report.exitCode)
            assertEquals(9, report.signal)
            assertTrue(report.oomKilled)
            assertEquals(67_108_864L, report.memoryPeakBytes)
            assertEquals(listOf("fatal-stderr-line"), report.lastOutputLines)
            assertEquals(1, observedCrashes.size)
            assertEquals(1, emitted.size)
            assertEquals(report.pid, emitted.single().pid)
            assertTrue(emitted.single().oomKilled)
        } finally {
            MazewallEvents.unregister(listener)
        }
    }

    @Test
    fun `PortalRemoteFailureCodec round-trips bounded stack frames and rejects invalid frames`() {
        val frames = listOf("a.B.c(B.java:12)", "d.E.f(E.java:34)")
        val original = PortalRemoteFailure("java.lang.IllegalStateException", "boom", frames)
        val decoded = PortalRemoteFailureCodec.decode(PortalRemoteFailureCodec.encode(original))
        assertEquals(original, decoded)

        val tooMany = List(PortalRemoteFailureCodec.MAX_STACK_FRAMES + 1) { "a.B.c(B.java:$it)" }
        assertFailsWith<IllegalArgumentException> {
            PortalRemoteFailureCodec.encode(PortalRemoteFailure("java.lang.Exception", "x", tooMany))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRemoteFailureCodec.encode(PortalRemoteFailure("java.lang.Exception", "x", listOf("bad\nframe")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalRemoteFailureCodec.encode(PortalRemoteFailure("java.lang.Exception", "x", listOf("   ")))
        }
    }

    @Test
    fun `PortalServiceHealth exposes cumulative crash counters and lastCrash`() {
        val crash =
            PortalWorkerCrashReport(
                pid = 77L,
                exitCode = 159,
                signal = 31,
                oomKilled = false,
                memoryPeakBytes = null,
                lastOutputLines = listOf("sigsys"),
                truncatedLines = 0L,
                droppedLines = 2L,
                reason = "signal 31",
            )
        val health =
            PortalServiceHealth(
                isolationGroup = "grp",
                instanceMode = PortalInstanceMode.STATELESS,
                state = PortalServiceHealthState.AVAILABLE,
            ).withMetrics(
                PortalHealthMetrics(
                    spawnCount = 3L,
                    retirementCount = 2L,
                    oomKillCount = 0L,
                    crashCount = 1L,
                    lastCrash = crash,
                ),
            )
        assertEquals(3L, health.spawnCount)
        assertEquals(2L, health.retirementCount)
        assertEquals(0L, health.oomKillCount)
        assertEquals(1L, health.crashCount)
        assertEquals(crash, health.lastCrash)
        assertEquals(crash, health.withMetrics(PortalHealthMetrics(spawnCount = 4L, lastCrash = crash)).lastCrash)
        assertEquals(crash, health.copy(isolationGroup = "grp-2").lastCrash)
        assertTrue(health.toString().contains("crashCount=1"))
    }

    @Test
    fun `captureBeforeRetirement skips graceful exit wait for live protocol failures and clamps wait to deadline`() {
        val observedWaits = mutableListOf<Long>()
        val noOpCgroups =
            object : PortalCgroupController {
                override fun createAndAttach(
                    root: Path,
                    pid: Long,
                    profile: PortalWorkerProfile,
                ): PortalCgroupHandle? = error("unused")

                override fun createAndAttachOwned(
                    root: Path,
                    pid: Long,
                    profile: PortalWorkerProfile,
                ): PortalCgroupHandle = error("unused")

                override fun verifyTaskCount(
                    handle: PortalCgroupHandle,
                    maxTasks: Int,
                ) = error("unused")

                override fun sample(handle: PortalCgroupHandle): PortalCgroupUsage = PortalCgroupUsage(handle.directory.toString(), null, emptyMap(), null)

                override fun release(handle: PortalCgroupHandle) = Unit
            }

        fun newLiveSlot(awaitGracefulExit: Boolean): Pair<WorkerSlot, PrivateUnixEndpoint> {
            val endpoint = PrivateUnixEndpoint.create(RealProcessLauncher, "mw-deadline-unit-", "portal.sock")
            val server = RealSocketManager.createUnixServer(endpoint.path)
            val client = RealSocketManager.connect(endpoint.path)
            val peer = RealSocketManager.accept(server)
            RealSocketManager.close(client)
            val channel = PortalChannel(peer, RealSocketManager)
            val pump = PortalWorkerOutput(ByteArrayInputStream(byteArrayOf()))
            val process =
                object : PortalWorkerLaunchHandle {
                    private var terminated = false
                    override val brokerPid: Long = 5151L
                    override val workerPid: Long = 5151L
                    override val isolatedIdentity = null
                    override val isAlive: Boolean get() = !terminated
                    override val output: InputStream = ByteArrayInputStream(byteArrayOf())

                    override fun exitCodeOrNull(): Int? = null

                    override fun terminate(deadline: Deadline?) {
                        terminated = true
                    }

                    override fun awaitExit(
                        timeout: Long,
                        unit: TimeUnit,
                    ): Boolean {
                        if (!terminated) observedWaits.add(unit.toMillis(timeout))
                        return terminated
                    }
                }
            val slot = WorkerSlot(process, channel, server, pump, DirectWorkerResources(endpoint, null, null))
            slot.crash.retirementReason = SlotRetirementReason.WORKER_FAILURE
            slot.crash.awaitGracefulExit = awaitGracefulExit
            return slot to endpoint
        }

        val registries =
            BrokerRegistries(
                idle = ArrayBlockingQueue(1),
                trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
                acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
                lifecycleGate = Any(),
            )
        val destroyer = SlotDestroyer(RealSocketManager, noOpCgroups, registries, Logger.getLogger("PortalCrashDiagnosticsTest"), onRetiredLifecycle = {})

        val (liveProtocolSlot, _) = newLiveSlot(awaitGracefulExit = false)
        try {
            PortalSlotCrashReporter.captureBeforeRetirement(liveProtocolSlot, noOpCgroups, Logger.getLogger("PortalCrashDiagnosticsTest"), deadline = null) {}
            assertTrue(observedWaits.isEmpty(), "expected no graceful exit wait for live non-transport failure, got $observedWaits")
        } finally {
            destroyer.destroySlot(liveProtocolSlot)
        }

        val (clampedSlot, _) = newLiveSlot(awaitGracefulExit = true)
        try {
            PortalSlotCrashReporter.captureBeforeRetirement(
                clampedSlot,
                noOpCgroups,
                Logger.getLogger("PortalCrashDiagnosticsTest"),
                deadline = Deadline.afterMillis(80L),
            ) {}
            assertEquals(1, observedWaits.size)
            assertTrue(observedWaits.single() in 1L..80L, "expected clamped wait in 1..80ms, got $observedWaits")
        } finally {
            destroyer.destroySlot(clampedSlot)
        }

        observedWaits.clear()
        val (expiredSlot, _) = newLiveSlot(awaitGracefulExit = true)
        try {
            PortalSlotCrashReporter.captureBeforeRetirement(
                expiredSlot,
                noOpCgroups,
                Logger.getLogger("PortalCrashDiagnosticsTest"),
                deadline = Deadline.afterMillis(0L),
            ) {}
            assertTrue(observedWaits.isEmpty(), "expected zero wait when deadline already expired, got $observedWaits")
        } finally {
            destroyer.destroySlot(expiredSlot)
        }
    }

    @Test
    fun `peer death classification and legacy exception constructors preserve compatibility`() {
        assertTrue(isPeerDeathTransportFailure(PortalPeerClosedException()))
        assertTrue(isPeerDeathTransportFailure(EOFException("eof")))
        assertTrue(isPeerDeathTransportFailure(IOException("reset")))
        assertFalse(isPeerDeathTransportFailure(PortalReadTimeoutException()))
        assertFalse(isPeerDeathTransportFailure(PortalIncompleteFrameException()))
        assertFalse(isPeerDeathTransportFailure(PortalMalformedPayloadException("bad")))

        val cause = IOException("boom")
        val callEx = PortalCallException("rpc", PortalInvocationEvidence.UNKNOWN_COMPLETION, cause)
        assertEquals(cause, callEx.cause)
        assertNull(callEx.workerCrash)

        val remoteEx = PortalRemoteCallException("java.lang.IllegalArgumentException", "bad")
        assertEquals("java.lang.IllegalArgumentException", remoteEx.remoteType)
        assertEquals("bad", remoteEx.remoteMessage)
        assertTrue(remoteEx.stackSummary.isEmpty())
    }
}
