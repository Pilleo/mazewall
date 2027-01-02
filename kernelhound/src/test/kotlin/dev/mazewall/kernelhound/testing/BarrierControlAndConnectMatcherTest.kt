@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.DiagnosticSyscallMatcher
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.PathOpenSyscallMatcher
import dev.mazewall.kernelhound.api.StackAwareSyscallMatcher
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.internal.testing.BarrierReleaseSink
import dev.mazewall.kernelhound.internal.testing.PendingBarrierArrival
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierInspection
import dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMode
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.time.Duration.Companion.milliseconds

class BarrierControlAndConnectMatcherTest {
    @Test
    fun `daemon rule mask marks Syscall CONNECT with RULE_BARRIER_OPEN`() {
        val arch = Arch.current()
        val connectNr = Syscall.CONNECT.numberFor(arch)
        assertTrue(connectNr >= 0, "Expected valid syscall number for connect on $arch")
        val maskByNr = TestSupervisorDaemonMode.buildForwardRuleMaskByNr(arch)
        val mask = maskByNr[connectNr]
        assertNotNull(mask, "Expected connect syscall ($connectNr) in forwardRuleMaskByNr")
        assertTrue(
            (mask!! and TestProfilerRuntime.RULE_BARRIER_OPEN) != 0,
            "Expected RULE_BARRIER_OPEN bit on connect mask $mask",
        )
    }

    @Test
    fun `connectFromStack and connectToPort are PathOpenSyscallMatchers inspected by barrier and fault coordinators`() {
        val byStack = SyscallMatchers.connectFromStack("com.example.NetClient")
        val byStackPort = SyscallMatchers.connectFromStack("com.example.NetClient", "dial", 5432)
        val byPort = SyscallMatchers.connectToPort(5432)

        assertTrue(byStack is PathOpenSyscallMatcher)
        assertTrue(byStack is StackAwareSyscallMatcher)
        assertTrue(byStackPort is PathOpenSyscallMatcher)
        assertTrue(byStackPort is StackAwareSyscallMatcher)
        assertTrue(byPort is PathOpenSyscallMatcher)
        assertFalse(byPort is StackAwareSyscallMatcher)

        assertEquals(
            TestProfilerRuntime.RULE_BARRIER or TestProfilerRuntime.RULE_BARRIER_OPEN,
            SyscallBarrierInspection.ruleMaskFor(byStack),
        )
        assertEquals(
            TestProfilerRuntime.RULE_BARRIER or TestProfilerRuntime.RULE_BARRIER_OPEN,
            SyscallBarrierInspection.ruleMaskFor(byPort),
        )

        assertTrue(SyscallBarrierInspection.shouldInspectSyscall(byStack, Syscall.CONNECT))
        assertTrue(SyscallBarrierInspection.shouldInspectSyscall(byStackPort, Syscall.CONNECT))
        assertTrue(SyscallBarrierInspection.shouldInspectSyscall(byPort, Syscall.CONNECT))
        assertTrue(SyscallFaultCoordinator.shouldInspectSyscall(byStack, Syscall.CONNECT))
        assertTrue(SyscallFaultCoordinator.shouldInspectSyscall(byStackPort, Syscall.CONNECT))
        assertTrue(SyscallFaultCoordinator.shouldInspectSyscall(byPort, Syscall.CONNECT))
    }

    @Test
    fun `connectFromStack and connectToPort validate inputs, match connect context, and format diagnostics`() {
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("") }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("   ") }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("com.example", "") }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("com.example", " \t ") }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("com.example", port = -1) }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("com.example", port = 0) }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectFromStack("com.example", port = 65_536) }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectToPort(-1) }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectToPort(0) }
        assertThrows<IllegalArgumentException> { SyscallMatchers.connectToPort(65_536) }

        val stack =
            listOf(
                StackTraceElement("sun.nio.ch.Net", "connect0", "Net.java", -2),
                StackTraceElement("com.example.NetClient", "dial", "NetClient.kt", 33),
            )
        val peer5432 = ObservedFdMetadata(11, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 1L, 1L, 11L)
        val peer9999 = ObservedFdMetadata(12, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 9999), 2L, 1L, 12L)

        val connect5432 = matchContext("connect", peer5432, stack)
        val connect9999 = matchContext("connect", peer9999, stack)
        val write5432 = matchContext("write", peer5432, stack, isWriteLike = true)

        val classOnly = SyscallMatchers.connectFromStack("com.example.NetClient")
        val classMethodPort = SyscallMatchers.connectFromStack("com.example.NetClient", "dial", 5432)
        val wrongMethod = SyscallMatchers.connectFromStack("com.example.NetClient", "close", 5432)
        val portOnly = SyscallMatchers.connectToPort(5432)

        assertTrue(classOnly.matches(connect5432))
        assertTrue(classOnly.matches(connect9999))
        assertFalse(classOnly.matches(write5432))
        assertTrue(classMethodPort.matches(connect5432))
        assertFalse(classMethodPort.matches(connect9999))
        assertFalse(wrongMethod.matches(connect5432))
        assertTrue(portOnly.matches(connect5432))
        assertFalse(portOnly.matches(connect9999))
        assertFalse(portOnly.matches(write5432))

        assertEquals(stack[1], (classMethodPort as StackAwareSyscallMatcher).findMatchingFrame(stack))
        assertEquals(
            "connectFromStack(classPrefix=\"com.example.NetClient\")",
            (classOnly as DiagnosticSyscallMatcher).describeForDiagnostics(),
        )
        assertEquals(
            "connectFromStack(port=5432, classPrefix=\"com.example.NetClient\", method=\"dial\")",
            (classMethodPort as DiagnosticSyscallMatcher).describeForDiagnostics(),
        )
        assertEquals(
            "connectToPort(port=5432)",
            (portOnly as DiagnosticSyscallMatcher).describeForDiagnostics(),
        )
    }

    @Test
    fun `manualRelease holds 1-party arrival in ArrivedHeld, wakes awaitParties, and releases idempotently`() {
        val released = CopyOnWriteArrayList<LongArray>()
        val staggered = CopyOnWriteArrayList<Pair<Long, List<Long>>>()
        val barrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(2))
                .matcher(SyscallMatchers.connectToPort(5432))
                .build()
        val coord = SyscallBarrierCoordinator(barrier, recordingSink(released, staggered), manualRelease = true)
        val control = coord.control()

        assertEquals(0, control.arrivedCount)
        assertFalse(control.isReleased)
        // Calling release while still Waiting must be a safe no-op.
        assertTrue(control.release().isEmpty())
        assertFalse(control.isReleased)

        val arrivedRef = AtomicReference<List<dev.mazewall.kernelhound.api.BarrierArrival>>()
        val waiterStarted = CountDownLatch(1)
        val waiterDone = CountDownLatch(1)
        val waiter =
            Thread.ofPlatform().start {
                waiterStarted.countDown()
                arrivedRef.set(control.awaitParties())
                waiterDone.countDown()
            }
        assertTrue(waiterStarted.await(1, TimeUnit.SECONDS))

        val arrival =
            PendingBarrierArrival(
                tid = 4100,
                threadName = "worker-1",
                isVirtualThread = false,
                syscallName = "connect",
                target = "peer=127.0.0.1:5432",
                payloadSnippet = null,
                matchedFrame = null,
            )
        assertTrue(coord.onCandidateMatched(100L, observedTls = false, arrival = arrival))
        coord.onCommit(100L, valid = true)

        assertTrue(waiterDone.await(2, TimeUnit.SECONDS))
        waiter.join(1_000L)
        assertEquals(1, control.arrivedCount)
        assertFalse(control.isReleased)
        assertTrue(released.isEmpty(), "manualRelease must hold notification until release()")
        assertEquals(1, arrivedRef.get().size)
        assertEquals(4100, arrivedRef.get()[0].tid)
        assertNull(coord.timeoutExceptionOrNull(), "ArrivedHeld must not raise early-exit BarrierTimeoutException")

        val firstRelease = control.release()
        val secondRelease = control.release()
        assertTrue(control.isReleased)
        assertEquals(1, firstRelease.size)
        assertEquals(1, secondRelease.size)
        assertEquals(1, released.size, "release() must be idempotent")
        assertEquals(listOf(100L), released[0].toList())
    }

    @Test
    fun `manualRelease holds 2 parties and honors FIFO_STAGGERED release, plus safe release while Waiting`() {
        val released = CopyOnWriteArrayList<LongArray>()
        val staggered = CopyOnWriteArrayList<Pair<Long, List<Long>>>()
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(2))
                .releaseOrder(BarrierReleaseOrder.FIFO_STAGGERED)
                .staggerDelay(Duration.ofMillis(15L))
                .matcher(SyscallMatchers.connectToPort(5432))
                .build()
        val coord = SyscallBarrierCoordinator(barrier, recordingSink(released, staggered), manualRelease = true)
        val control = coord.control()

        assertTrue(coord.onCandidateMatched(201L, observedTls = false))
        coord.onCommit(201L, valid = true)
        assertEquals(1, control.arrivedCount)
        assertFalse(control.isReleased)
        assertTrue(control.release().isEmpty(), "release() while Waiting must not release partial arrivals")
        assertFalse(control.isReleased)
        assertTrue(released.isEmpty())
        assertTrue(staggered.isEmpty())

        assertTrue(coord.onCandidateMatched(202L, observedTls = false))
        coord.onCommit(202L, valid = true)
        assertEquals(2, control.arrivedCount)
        assertFalse(control.isReleased)
        assertTrue(released.isEmpty())
        assertTrue(staggered.isEmpty())

        // Extra concurrent commit after reaching ArrivedHeld is released immediately.
        assertTrue(control.awaitParties(Duration.ofMillis(200)).isEmpty())
        control.release()
        assertTrue(control.isReleased)
        assertTrue(released.isEmpty())
        assertEquals(listOf(15L to listOf(201L, 202L)), staggered.toList())
    }

    @Test
    fun `manualRelease normal exit in ArrivedHeld drains cleanly, early exit throws, timeout releases ArrivedHeld`() {
        val released = CopyOnWriteArrayList<LongArray>()
        val sink = recordingSink(released, CopyOnWriteArrayList())
        val barrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(5))
                .matcher(SyscallMatchers.connectToPort(5432))
                .build()

        // Normal block exit after awaitParties() without explicit release() drains cleanly with no exception.
        val drainCoord = SyscallBarrierCoordinator(barrier, sink, manualRelease = true)
        val result =
            SyscallBarrierCoordinator.executeWithRunner(
                coordinator = drainCoord,
                watchdogTimeoutMs = 5_000L,
                withHandler = { it() },
            ) {
                assertTrue(drainCoord.onCandidateMatched(301L, observedTls = false))
                drainCoord.onCommit(301L, valid = true)
                drainCoord.control().awaitParties(500.milliseconds)
                "ok"
            }
        assertEquals("ok", result)
        assertTrue(drainCoord.control().isReleased)
        assertTrue(released.any { 301L in it })

        // Early exit while still Waiting fails closed with BarrierTimeoutException(timedOut = false).
        val earlyCoord = SyscallBarrierCoordinator(barrier, sink, manualRelease = true)
        val earlyEx =
            assertThrows<BarrierTimeoutException> {
                SyscallBarrierCoordinator.executeWithRunner(
                    coordinator = earlyCoord,
                    watchdogTimeoutMs = 5_000L,
                    withHandler = { it() },
                ) {
                    assertThrows<IllegalArgumentException> { earlyCoord.control().awaitParties(Duration.ZERO) }
                    assertThrows<IllegalArgumentException> { earlyCoord.control().awaitParties(Duration.ofMillis(-1)) }
                    assertThrows<BarrierTimeoutException> { earlyCoord.control().awaitParties(Duration.ofMillis(20)) }
                }
            }
        assertFalse(earlyEx.timedOut)

        // Local awaitParties(timeout) expiry with 1 of 2 parties held throws timedOut=true without releasing partial hold.
        val partialReleased = CopyOnWriteArrayList<LongArray>()
        val twoPartyBarrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(5))
                .matcher(SyscallMatchers.connectToPort(5432))
                .build()
        val partialCoord = SyscallBarrierCoordinator(twoPartyBarrier, recordingSink(partialReleased, CopyOnWriteArrayList()), manualRelease = true)
        assertTrue(partialCoord.onCandidateMatched(351L, observedTls = false))
        partialCoord.onCommit(351L, valid = true)
        val partialWaitEx =
            assertThrows<BarrierTimeoutException> {
                partialCoord.control().awaitParties(Duration.ofMillis(20))
            }
        assertTrue(partialWaitEx.timedOut)
        assertEquals(1, partialWaitEx.arrivedParties)
        assertFalse(partialCoord.control().isReleased)
        assertTrue(partialReleased.isEmpty(), "Local awaitParties(timeout) must not release partial held notifications")
        partialCoord.drainAllRemaining()
        assertTrue(partialCoord.control().isReleased)
        assertTrue(partialReleased.any { 351L in it })

        // Watchdog timeout while in ArrivedHeld releases held notifications and transitions to WatchdogReleased.
        val heldTimeoutCoord = SyscallBarrierCoordinator(barrier, sink, manualRelease = true)
        assertTrue(heldTimeoutCoord.onCandidateMatched(401L, observedTls = false))
        heldTimeoutCoord.onCommit(401L, valid = true)
        heldTimeoutCoord.onTimeout()
        assertTrue(heldTimeoutCoord.control().isReleased)
        assertTrue(heldTimeoutCoord.timeoutExceptionOrNull()?.timedOut == true)
        assertTrue(released.any { 401L in it })
        // awaitParties() after watchdog release surfaces BarrierTimeoutException(timedOut = true).
        val heldTimeoutEx =
            assertThrows<BarrierTimeoutException> {
                heldTimeoutCoord.control().awaitParties()
            }
        assertTrue(heldTimeoutEx.timedOut)

        // Watchdog timeout while Waiting wakes awaitParties with BarrierTimeoutException(timedOut = true).
        val waitTimeoutCoord = SyscallBarrierCoordinator(barrier, sink, manualRelease = true)
        val waitExRef = AtomicReference<BarrierTimeoutException?>()
        val waiterDone = CountDownLatch(1)
        val waiter =
            Thread.ofPlatform().start {
                try {
                    waitTimeoutCoord.control().awaitParties()
                } catch (ex: BarrierTimeoutException) {
                    waitExRef.set(ex)
                } finally {
                    waiterDone.countDown()
                }
            }
        waitTimeoutCoord.onTimeout()
        assertTrue(waiterDone.await(2, TimeUnit.SECONDS))
        waiter.join(1_000L)
        assertNotNull(waitExRef.get())
        assertTrue(waitExRef.get()!!.timedOut)
    }

    @Test
    fun `isNearMissCandidate and recordNearMissIfApplicable capture Syscall CONNECT peer and stack origin`() {
        val peerMeta = ObservedFdMetadata(20, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 9999), 3L, 1L, 20L)
        val emptyMeta = ObservedFdMetadata(21, FdKind.OTHER, false, null, null, 0L, 0L, 21L)
        val connectPort = SyscallMatchers.connectToPort(5432)
        val connectStack = SyscallMatchers.connectFromStack("com.example.NetClient", port = 5432)
        val writeOnly = SyscallMatchers.socketWriteToPort(5432)

        assertTrue(SyscallBarrierInspection.isNearMissCandidate(connectPort, isWriteIntent = false, fdMeta = peerMeta, path = null, syscall = Syscall.CONNECT))
        assertTrue(SyscallBarrierInspection.isNearMissCandidate(connectStack, isWriteIntent = false, fdMeta = peerMeta, path = null, syscall = Syscall.CONNECT))
        assertTrue(SyscallBarrierInspection.isNearMissCandidate(connectPort, isWriteIntent = false, fdMeta = null, path = "/tmp/sock", syscall = Syscall.CONNECT))
        assertFalse(SyscallBarrierInspection.isNearMissCandidate(connectPort, isWriteIntent = false, fdMeta = emptyMeta, path = null, syscall = Syscall.CONNECT))
        assertFalse(SyscallBarrierInspection.isNearMissCandidate(writeOnly, isWriteIntent = false, fdMeta = peerMeta, path = null, syscall = Syscall.CONNECT))
        assertFalse(SyscallBarrierInspection.isNearMissCandidate(connectPort, isWriteIntent = false, fdMeta = peerMeta, path = null, syscall = Syscall.READ))

        val stackBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(1))
                .matcher(connectStack)
                .build()
        val stackCoord = SyscallBarrierCoordinator(stackBarrier, recordingSink(CopyOnWriteArrayList(), CopyOnWriteArrayList()), manualRelease = true)
        val stackCtx =
            matchContext(
                syscallName = "connect",
                fdMeta = peerMeta,
                stack = listOf(StackTraceElement("com.example.OtherClient", "dial", "OtherClient.kt", 17)),
            )
        SyscallBarrierInspection.recordNearMissIfApplicable(
            matcher = connectStack,
            coordinator = stackCoord,
            isWriteIntent = false,
            fdMeta = peerMeta,
            path = null,
            payload = null,
            matchCtx = stackCtx,
            syscall = Syscall.CONNECT,
        )
        val stackEx = stackCoord.timeoutExceptionOrNull()
        assertNotNull(stackEx)
        val stackMsg = stackEx!!.message.orEmpty()
        assertTrue(stackMsg.contains("Near misses: 1"), stackMsg)
        assertTrue(stackMsg.contains("peer=127.0.0.1:9999"), stackMsg)
        assertTrue(stackMsg.contains("com.example.OtherClient.dial(OtherClient.kt:17)"), stackMsg)

        val portBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(1))
                .matcher(connectPort)
                .build()
        val portCoord = SyscallBarrierCoordinator(portBarrier, recordingSink(CopyOnWriteArrayList(), CopyOnWriteArrayList()), manualRelease = true)
        val portCtx =
            SyscallMatchContext(
                syscallName = "connect",
                isWriteLike = false,
                fdMetadata = peerMeta,
                pathOperand = null,
                payloadPreview = "",
                looksLikeTlsAppData = false,
                stackProvider = { error("connectToPort near miss must not walk stack") },
            )
        SyscallBarrierInspection.recordNearMissIfApplicable(
            matcher = connectPort,
            coordinator = portCoord,
            isWriteIntent = false,
            fdMeta = peerMeta,
            path = null,
            payload = null,
            matchCtx = portCtx,
            syscall = Syscall.CONNECT,
        )
        val portEx = portCoord.timeoutExceptionOrNull()
        assertNotNull(portEx)
        val portMsg = portEx!!.message.orEmpty()
        assertTrue(portMsg.contains("Near misses: 1"), portMsg)
        assertTrue(portMsg.contains("peer=127.0.0.1:9999"), portMsg)
        assertFalse(portMsg.contains("last write origin:"), portMsg)
    }

    private fun matchContext(
        syscallName: String,
        fdMeta: ObservedFdMetadata?,
        stack: List<StackTraceElement>,
        isWriteLike: Boolean = false,
    ): SyscallMatchContext =
        SyscallMatchContext(
            syscallName = syscallName,
            isWriteLike = isWriteLike,
            fdMetadata = fdMeta,
            pathOperand = null,
            payloadPreview = "",
            looksLikeTlsAppData = false,
            stackProvider = { stack },
        )

    private fun recordingSink(
        immediate: MutableList<LongArray>,
        staggered: MutableList<Pair<Long, List<Long>>>,
    ): BarrierReleaseSink =
        object : BarrierReleaseSink {
            override fun release(notifIds: LongArray) {
                immediate += notifIds
            }

            override fun scheduleStaggered(
                delayMillis: Long,
                notifIds: LongArray,
            ) {
                staggered += delayMillis to notifIds.toList()
            }
        }
}
