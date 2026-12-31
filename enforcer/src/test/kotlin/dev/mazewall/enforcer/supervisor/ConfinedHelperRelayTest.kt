package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperJob.Command
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ControlTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ResultTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.RootTag
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.networking.ConfinedHelperChannelTest
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.io.EOFException
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ConfinedHelperRelayTest {
    private val manifest = ConfinedHelperTestData.manifest()
    private val binding = manifest.binding

    internal enum class RelayCase {
        Complete,
        RootAdoptedCancel,
        RootAdoptedEof,
        RootCloseFailure,
        BeforeClaim,
        AfterClaim,
        AfterForward,
        AfterUpstreamReceipt,
        IntermediateCloseFailure,
        HelperEofBeforeDone,
        ParentDoneSendFailure,
        ClaimedRetirement,
        LocalRootDeadline,
        LocalFrameDeadline,
        LocalStageDeadline,
        LocalResultDeadline,
        EarlyReceipt,
        EarlyDuplicate,
        EarlyWrongBinding,
        EarlyWrongId,
        EarlyWrongDeadline,
        EarlyCancel,
        EarlyTimeout,
        EarlyForwardFailure,
        EarlyForwardException,
        ;

        val isEarly: Boolean
            get() =
                when (this) {
                    EarlyReceipt,
                    EarlyDuplicate,
                    EarlyWrongBinding,
                    EarlyWrongId,
                    EarlyWrongDeadline,
                    EarlyCancel,
                    EarlyTimeout,
                    EarlyForwardFailure,
                    EarlyForwardException,
                    -> true
                    else -> false
                }
    }

    @ParameterizedTest
    @EnumSource(RelayCase::class)
    internal fun `shared relay retains each staged owner through failure and physical retirement`(case: RelayCase) {
        ConfinedHelperChannelTest.Fixture(81100, 813).use { parent ->
            ConfinedHelperChannelTest.Fixture(81101, 814).use { helper ->
                RelayHarness(parent, helper).run(case)
            }
        }
    }

    private inner class RelayHarness(
        private val parent: ConfinedHelperChannelTest.Fixture,
        private val helper: ConfinedHelperChannelTest.Fixture,
    ) : AutoCloseable {
        private val turns = ArrayBlockingQueue<CompletableFuture<Unit>>(1)
        private val entered = CountDownLatch(1)
        private val observed = CompletableFuture<ConfinedHelperJob>()
        private val activeRead = AtomicReference<ConfinedReadExchange>()
        private val reaps = AtomicInteger()
        private val readyPublishedAtOutgoingBytes = AtomicInteger(-1)
        private var creates = 0
        private val cap = ConfinedDeadline(5_000_000_000)
        private val localCap = ConfinedDeadline(2_000_000_000)
        private val readCap = ConfinedDeadline(4_000_000_000)
        private val pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) { createHelper() }
        private lateinit var session: SocketHelperPool.Session
        private lateinit var relay: ConfinedHelperRelay

        fun run(case: RelayCase) {
            use {
                pool.prewarm()
                session = pool.reserveConfined(manifest, cap)
                assertTrue(entered.await(2, TimeUnit.SECONDS))
                relay = ConfinedHelperRelay(
                    parent.channel,
                    session,
                    {},
                    { capability, fd ->
                        assertTrue(capability.index in 0..1)
                        assertEquals(813, fd.handle.value)
                    },
                    { readyPublishedAtOutgoingBytes.set(parent.outgoing.size()) },
                )
                if (!runSetupPhase(case)) return
                val beforeReceipt = runReadPhase(case) ?: return
                if (!runEarlyPhase(case, beforeReceipt)) return
                runFinalPhase(case, beforeReceipt)
            }
        }

        private fun runSetupPhase(case: RelayCase): Boolean {
            helper.input(ConfinedHelperProtocol.encode(Frame.Control(ControlTag.SetupAccepted, binding, cap)))
            if (case in setOf(RelayCase.LocalRootDeadline, RelayCase.LocalFrameDeadline, RelayCase.LocalStageDeadline)) {
                receiveParent(Frame.Setup(manifest, cap), localCap)
            } else {
                relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Setup(manifest, cap), cap))
            }
            assertEquals(0, parent.outgoing.size())
            if (case == RelayCase.LocalStageDeadline) return verifyLocalStageDeadline()
            advance()
            if (case == RelayCase.LocalFrameDeadline) return verifyLocalFrameDeadline()
            relay.accept(ConfinedRelayEvent.Tick)
            val accepted = ConfinedHelperProtocol.encode(Frame.Control(ControlTag.SetupAccepted, binding, cap))
            assertContentEquals(accepted, parent.outgoing.toByteArray())
            parent.input(0)
            parent.receiveRightsAt = 0
            helper.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Expected, binding, 0, cap)))
            helper.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Received, binding, 0, cap)))
            if (case == RelayCase.LocalRootDeadline) return verifyLocalRootDeadline(accepted)
            return verifyRootAdoption(case, accepted)
        }

        private fun verifyLocalStageDeadline(): Boolean {
            parent.now = localCap.nanos
            try {
                assertFailsWith<TimeoutException> { relay.accept(ConfinedRelayEvent.Tick) }
                assertTrue(observed.join().cancelled)
                assertEquals(0, parent.outgoing.size())
            } finally {
                stop(IOException("Stage budget exhausted"))
            }
            return false
        }

        private fun verifyLocalFrameDeadline(): Boolean {
            parent.nextError = 11
            try {
                assertFailsWith<TimeoutException> { relay.accept(ConfinedRelayEvent.Tick) }
                assertTrue(parent.now <= localCap.nanos + 25_000_000, "Setup reply exceeded local cap: ${parent.now}")
                assertEquals(0, parent.outgoing.size())
            } finally {
                stop(IOException("Setup reply stalled"))
            }
            return false
        }

        private fun verifyLocalRootDeadline(accepted: ByteArray): Boolean {
            parent.native.onPoll = { fds, _, timeout ->
                parent.now += timeout * 1_000_000L
                val ready = if (parent.outgoing.size() > accepted.size) 0L else 1L
                if (ready > 0L) {
                    val pfd = PollFdSegment.of(fds)
                    pfd.setRevents(pfd.getEvents())
                }
                LinuxNative.SyscallResult.Success(ready)
            }
            try {
                assertFailsWith<TimeoutException> {
                    relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Root(RootTag.Offer, binding, 0, cap), cap))
                }
                assertTrue(parent.now <= localCap.nanos + 25_000_000, "Root delivery exceeded local cap: ${parent.now}")
                assertContentEquals(accepted + ConfinedHelperProtocol.encode(Frame.Root(RootTag.Expected, binding, 0, cap)), parent.outgoing.toByteArray())
                assertTrue(parent.closed.isEmpty(), "Unreceived rights remain kernel-owned")
            } finally {
                stop(IOException("Root delivery stalled"))
            }
            return false
        }

        private fun verifyRootAdoption(
            case: RelayCase,
            accepted: ByteArray,
        ): Boolean {
            relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Root(RootTag.Offer, binding, 0, cap), cap))
            val expected = ConfinedHelperProtocol.encode(Frame.Root(RootTag.Expected, binding, 0, cap))
            assertContentEquals(accepted + expected, parent.outgoing.toByteArray())
            assertTrue(parent.closed.isEmpty())
            if (case == RelayCase.RootCloseFailure) {
                parent.native.fileSystem.onClose = { fd ->
                    parent.closed += fd.value
                    if (fd.value == 813) LinuxNative.SyscallResult.Error(5, -1L) else LinuxNative.SyscallResult.Success(0L)
                }
                assertFails { advance() }
                observed.join().setup.get(2, TimeUnit.SECONDS)
                val failure = assertFails { relay.accept(ConfinedRelayEvent.Tick) }
                assertTrue(failure.message.orEmpty().contains("errno=5"))
                stop(failure)
                assertEquals(listOf(813), parent.closed)
                assertContentEquals(accepted + expected, parent.outgoing.toByteArray(), "Failed close must not acknowledge root adoption")
                return false
            }
            advance()
            assertEquals(listOf(813), parent.closed)
            if (case == RelayCase.RootAdoptedCancel || case == RelayCase.RootAdoptedEof) {
                stop(if (case == RelayCase.RootAdoptedEof) EOFException("Parent vanished after root adoption") else IOException("Cancel after root adoption"))
                assertContentEquals(accepted + expected, parent.outgoing.toByteArray())
                assertTrue(helper.closed.isEmpty())
                return false
            }
            relay.accept(ConfinedRelayEvent.Tick)
            val received = ConfinedHelperProtocol.encode(Frame.Root(RootTag.Received, binding, 0, cap))
            assertContentEquals(accepted + expected + received, parent.outgoing.toByteArray())
            return true
        }

        private fun runReadPhase(case: RelayCase): Int? {
            parent.input(0)
            parent.receiveRightsAt = parent.receivedBytes
            helper.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Expected, binding, 1, cap)))
            helper.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Received, binding, 1, cap)))
            relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Root(RootTag.Offer, binding, 1, cap), cap))
            advance()
            relay.accept(ConfinedRelayEvent.Tick)
            helper.input(ConfinedHelperProtocol.encode(Frame.Control(ControlTag.Ready, binding, cap)))
            relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Root(RootTag.Complete, binding, 2, cap), cap))
            advance()
            val beforeReadyOutgoing = parent.outgoing.size()
            relay.accept(ConfinedRelayEvent.Tick)
            assertEquals(
                beforeReadyOutgoing,
                readyPublishedAtOutgoingBytes.get(),
                "publishReady must run before Frame.Ready is written to parent",
            )
            assertTrue(parent.outgoing.size() > beforeReadyOutgoing, "Frame.Ready must be written to parent")

            val opened = ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Opened, binding, 1, cap))
            helper.receiveRightsAt = helper.receivedBytes + opened.size
            helper.input(opened + byteArrayOf(0))
            val readFrame = Frame.Read(ConfinedReadRequest(binding, 1L, HelperPurpose.Application, 0, "file"), cap)
            if (case == RelayCase.LocalResultDeadline) receiveParent(readFrame, readCap) else relay.accept(ConfinedRelayEvent.ParentFrame(readFrame, cap))
            advance()
            val beforeReceipt = helper.outgoing.size()
            if (case == RelayCase.BeforeClaim) {
                stop(IOException("Cancel before claim"))
                assertEquals(listOf(814), helper.closed)
                assertEquals(beforeReceipt, helper.outgoing.size())
                return null
            }
            relay.accept(ConfinedRelayEvent.Tick)
            if (case == RelayCase.AfterClaim || case == RelayCase.ClaimedRetirement) {
                if (case == RelayCase.ClaimedRetirement) verifyClaimedRetirement()
                stop(IOException("Cancel after claim"))
                assertEquals(listOf(814), helper.closed)
                assertEquals(beforeReceipt, helper.outgoing.size())
                return null
            }
            if (case == RelayCase.LocalResultDeadline) {
                verifyLocalResultDeadline(beforeReceipt)
                return null
            }
            relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Result(ResultTag.Expected, binding, 1, cap), cap))
            return beforeReceipt
        }

        private fun verifyClaimedRetirement() {
            session.cancel()
            assertFails { session.retire() }
            assertFalse(session.confinedRetired)
            assertEquals(0, reaps.get(), "A claimed relay owner still counts against retirement")
            assertTrue(helper.closed.isEmpty(), "The reaper cannot close a claimant's descriptor")
            assertFails { pool.reserveConfined(manifest, cap) }
            assertFails { pool.prewarm() }
        }

        private fun verifyLocalResultDeadline(beforeReceipt: Int) {
            val beforeForward = parent.outgoing.size()
            parent.nextError = 11
            try {
                assertFailsWith<TimeoutException> {
                    relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Result(ResultTag.Expected, binding, 1, cap), cap))
                }
                assertTrue(parent.now <= readCap.nanos + 25_000_000, "Result forwarding exceeded local cap: ${parent.now}")
                assertEquals(beforeForward, parent.outgoing.size())
                assertEquals(beforeReceipt, helper.outgoing.size(), "No upstream receipt means no helper receipt")
                assertEquals(listOf(814), helper.closed)
            } finally {
                stop(IOException("Result forwarding stalled"))
            }
        }

        private fun runEarlyPhase(
            case: RelayCase,
            beforeReceipt: Int,
        ): Boolean {
            if (!case.isEarly) return true
            val beforeDone = parent.outgoing.size()
            val received = Frame.Result(ResultTag.Received, binding, 1, cap)
            val invalid = when (case) {
                RelayCase.EarlyWrongBinding -> received.copy(binding = binding.copy(manifestDigest = "0".repeat(64)))
                RelayCase.EarlyWrongId -> received.copy(id = 2)
                RelayCase.EarlyWrongDeadline -> received.copy(deadline = ConfinedDeadline(cap.nanos - 1))
                else -> null
            }
            if (invalid != null) {
                assertFails { relay.accept(ConfinedRelayEvent.ParentFrame(invalid, cap)) }
                stop(IOException("Rejected invalid receipt"))
                assertEquals(listOf(814), helper.closed)
                assertEquals(beforeReceipt, helper.outgoing.size())
                assertEquals(beforeDone, parent.outgoing.size())
                return false
            }
            relay.accept(ConfinedRelayEvent.ParentFrame(received, cap))
            assertEquals(beforeReceipt, helper.outgoing.size(), "No helper receipt before forwarding completes")
            assertEquals(beforeDone, parent.outgoing.size(), "No DONE before forwarding completes")
            assertTrue(helper.closed.isEmpty())
            triggerEarlyFault(case, received)
            if (case == RelayCase.EarlyReceipt) return true
            stop(IOException("Stop pending receipt"))
            assertEquals(listOf(814), helper.closed)
            assertEquals(beforeReceipt, helper.outgoing.size())
            assertEquals(beforeDone, parent.outgoing.size())
            return false
        }

        private fun triggerEarlyFault(
            case: RelayCase,
            received: Frame.Result,
        ) {
            when (case) {
                RelayCase.EarlyDuplicate -> assertFails { relay.accept(ConfinedRelayEvent.ParentFrame(received, cap)) }
                RelayCase.EarlyTimeout -> {
                    parent.now = cap.nanos
                    assertFailsWith<TimeoutException> { relay.accept(ConfinedRelayEvent.Tick) }
                }
                RelayCase.EarlyForwardFailure -> {
                    observed.join().cancel(IOException("forward failed"))
                    observed.join().quiesce()
                    assertFails { relay.accept(ConfinedRelayEvent.Tick) }
                }
                RelayCase.EarlyForwardException -> {
                    val ticket = requireNotNull(observed.join().poll(helper.now))
                    assertIs<Command.ResultForwarded>(ticket.command)
                    val cause = IOException("independent forwarding failure")
                    assertTrue(ticket.reply.completeExceptionally(cause))
                    val failure = assertFailsWith<CompletionException> { relay.accept(ConfinedRelayEvent.Tick) }
                    assertSame(cause, failure.cause)
                }
                else -> Unit
            }
        }

        private fun runFinalPhase(
            case: RelayCase,
            beforeReceipt: Int,
        ) {
            advance()
            relay.accept(ConfinedRelayEvent.Tick)
            val beforeDone = parent.outgoing.size()
            assertTrue(helper.closed.isEmpty(), "Claimed intermediate remains live until upstream receipt")
            relay.accept(ConfinedRelayEvent.Tick)
            assertEquals(beforeReceipt, helper.outgoing.size())
            assertEquals(beforeDone, parent.outgoing.size())
            if (case == RelayCase.AfterForward) {
                stopWithClearedOutputs(EOFException("Parent vanished before result receipt"), beforeReceipt, beforeDone)
                return
            }
            if (!case.isEarly) relay.accept(ConfinedRelayEvent.ParentFrame(Frame.Result(ResultTag.Received, binding, 1, cap), cap))
            advance()
            assertTrue(helper.closed.isEmpty(), "UpstreamAccepted must precede the claimant's close")
            if (case == RelayCase.AfterUpstreamReceipt) {
                stopWithClearedOutputs(IOException("Cancel before intermediate close"), beforeReceipt, beforeDone)
                return
            }
            if (case == RelayCase.IntermediateCloseFailure) {
                verifyIntermediateCloseFailure(beforeReceipt, beforeDone)
                return
            }
            relay.accept(ConfinedRelayEvent.Tick)
            assertEquals(listOf(814), helper.closed)
            assertEquals(beforeReceipt, helper.outgoing.size(), "IntermediateClosed has not been interpreted yet")
            if (case == RelayCase.HelperEofBeforeDone) {
                verifyHelperEofBeforeDone(beforeDone)
                return
            }
            helper.input(ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Done, binding, 1, cap)))
            advance()
            relay.accept(ConfinedRelayEvent.Tick)
            if (case == RelayCase.ParentDoneSendFailure) {
                verifyParentDoneSendFailure(beforeDone)
                return
            }
            relay.accept(ConfinedRelayEvent.Tick)
            assertContentEquals(
                ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Received, binding, 1, cap)),
                helper.outgoing.toByteArray().copyOfRange(beforeReceipt, helper.outgoing.size()),
            )
            assertContentEquals(
                ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Done, binding, 1, cap)),
                parent.outgoing.toByteArray().copyOfRange(beforeDone, parent.outgoing.size()),
            )
            relay.accept(ConfinedRelayEvent.Cancel(IOException("Completed staged fixture")))
            session.retire()
            assertTrue(session.confinedRetired)
        }

        private fun stopWithClearedOutputs(
            cause: Throwable,
            beforeReceipt: Int,
            beforeDone: Int,
        ) {
            stop(cause)
            assertEquals(listOf(814), helper.closed)
            assertEquals(beforeReceipt, helper.outgoing.size())
            assertEquals(beforeDone, parent.outgoing.size())
        }

        private fun verifyIntermediateCloseFailure(
            beforeReceipt: Int,
            beforeDone: Int,
        ) {
            helper.native.fileSystem.onClose = { fd ->
                helper.closed += fd.value
                if (fd.value == 814) LinuxNative.SyscallResult.Error(13, -1L) else LinuxNative.SyscallResult.Success(0L)
            }
            val failure = assertFails { relay.accept(ConfinedRelayEvent.Tick) }
            assertTrue(failure.message.orEmpty().contains("errno=13"))
            stop(failure)
            assertEquals(listOf(814), helper.closed, "A retired integer must not be retried")
            assertEquals(beforeReceipt, helper.outgoing.size(), "Failed intermediate close must not acknowledge helper receipt")
            assertEquals(beforeDone, parent.outgoing.size())
        }

        private fun verifyHelperEofBeforeDone(beforeDone: Int) {
            assertFails { advance() }
            assertIs<ConfinedStage.Failed>(activeRead.get().completed.get(2, TimeUnit.SECONDS))
            relay.accept(ConfinedRelayEvent.Tick)
            val failure = assertFails { relay.accept(ConfinedRelayEvent.Tick) }
            stop(failure)
            assertEquals(listOf(814), helper.closed)
            assertEquals(beforeDone, parent.outgoing.size(), "No helper DONE means no parent DONE")
        }

        private fun verifyParentDoneSendFailure(beforeDone: Int) {
            parent.nextError = 13
            val failure = assertFails { relay.accept(ConfinedRelayEvent.Tick) }
            assertTrue(failure.message.orEmpty().contains("errno=13"))
            session.retire()
            assertTrue(session.confinedRetired)
            assertEquals(listOf(814), helper.closed)
            assertEquals(beforeDone, parent.outgoing.size())
            assertFalse(activeRead.get().result.isDone)
            assertEquals(1, reaps.get())
            assertEquals(1, creates)
        }

        private fun advance() {
            val finished = CompletableFuture<Unit>()
            check(turns.offer(finished))
            finished.get(2, TimeUnit.SECONDS)
        }

        private fun receiveParent(
            frame: Frame,
            deadline: ConfinedDeadline,
        ) {
            parent.input(ConfinedHelperProtocol.encode(frame))
            val received = parent.channel.receiveFrame(deadline)
            assertEquals(deadline, received.localDeadline)
            relay.accept(ConfinedRelayEvent.ParentFrame(received.frame, received.localDeadline))
        }

        private fun stop(cause: Throwable) {
            relay.accept(ConfinedRelayEvent.Cancel(cause))
            session.retire()
            assertTrue(session.confinedRetired)
            assertEquals(1, reaps.get())
            assertEquals(1, creates)
            assertFails { pool.reserveConfined(manifest, cap) }
            activeRead.get()?.let { read ->
                assertIs<ConfinedStage.Failed>(read.completed.get(2, TimeUnit.SECONDS))
                assertFalse(read.result.isDone, "Relay must never export a final application owner")
            }
        }

        private fun createHelper(): SocketHelper {
            creates++
            return object : SocketHelper {
                override fun execute(
                    operation: SocketOperation,
                    socket: SupervisorOwnedFd,
                ): SocketHelperResult = error("Legacy work")

                override fun runConfined(exchange: ConfinedHelperJob) {
                    val io = ConfinedHelperProcessIo(helper.channel, exchange, {}, { _, _ -> }, { _, fd -> assertEquals(814, fd.handle.value) })
                    observed.complete(exchange)
                    entered.countDown()
                    while (!exchange.cancelled) {
                        val turn = turns.poll(25, TimeUnit.MILLISECONDS) ?: continue
                        try {
                            val ticket = requireNotNull(exchange.poll(helper.now))
                            ticket.read?.let(activeRead::set)
                            io.execute(ticket)
                            turn.complete(Unit)
                        } catch (failure: Throwable) {
                            turn.completeExceptionally(failure)
                            throw failure
                        }
                    }
                }

                override fun retire() {
                    reaps.incrementAndGet()
                }
            }
        }

        override fun close() {
            pool.retire()
        }
    }
}
