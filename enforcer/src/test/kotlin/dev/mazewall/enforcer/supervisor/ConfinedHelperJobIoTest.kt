package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperJob.Command
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ControlTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.Frame
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.ResultTag
import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperProtocol.RootTag
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.ffi.enforcer.internal.duplicateHelperResource
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.networking.ConfinedHelperChannelTest
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.retireAfter
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ConfinedHelperJobIoTest {
    @TempDir lateinit var directory: Path
    private val manifest = ConfinedHelperTestData.manifest()
    private val binding = manifest.binding
    private val deadline = ConfinedDeadline(100)
    private val native = LinuxNative.snapshot()

    private fun owner(): SupervisorOwnedFd = PreparedPath.open(directory, native).retireAfter { duplicateHelperResource(it.descriptor, native) }

    private fun request(id: Long) = ConfinedReadRequest(binding, id, HelperPurpose.Application, 0, "file")

    private fun setup(delivery: ConfinedDelivery = ConfinedDelivery.Relay): ConfinedHelperJob {
        val job = ConfinedHelperJob(manifest, delivery)
        job.submit(Command.BeginSetup(manifest, deadline))
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.SetupAccepted(binding))
        repeat(2) { index ->
            val fd = owner()
            job.submit(Command.OfferRoot(index, fd, deadline))
            val ticket = requireNotNull(job.poll(1))
            fd.retire()
            job.acknowledge(ticket, ConfinedStage.RootAdopted(binding, index))
        }
        job.submit(Command.FinishSetup(2, deadline))
        job.ready(requireNotNull(job.poll(1)))
        assertEquals(ConfinedSetupResult.Ready(binding), job.setup.get(1, TimeUnit.SECONDS))
        return job
    }

    @Test
    fun `stage mailbox consumes rejected owners and root adoption requires committed intermediate close`() {
        val job = ConfinedHelperJob(manifest, ConfinedDelivery.Relay)
        val accepted = job.submit(Command.BeginSetup(manifest, deadline))
        val extra = owner()
        assertIs<ConfinedStage.Failed>(job.submit(Command.OfferRoot(0, extra, deadline)).join())
        assertFalse(extra.handle.isLiveForIo())
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.SetupAccepted(binding))
        assertEquals(ConfinedStage.SetupAccepted(binding), accepted.join())
        val root = owner()
        val adopted = job.submit(Command.OfferRoot(0, root, deadline))
        val ticket = requireNotNull(job.poll(1))
        assertFalse(adopted.isDone)
        assertFails { job.acknowledge(ticket, ConfinedStage.RootAdopted(binding, 0)) }
        assertTrue(root.handle.isLiveForIo())
        job.cancel(IOException("abort root"))
        job.quiesce()
        assertFalse(root.handle.isLiveForIo())
        assertIs<ConfinedStage.Failed>(adopted.join())
    }

    @Test
    fun `relay quarantine waits for claim forward upstream receipt and close before helper receipt`() {
        val job = setup()
        val exchange = job.beginRead(request(1), deadline)
        val fd = owner()
        job.quarantine(requireNotNull(job.poll(1)), fd)
        assertEquals(ConfinedStage.Quarantined(binding, 1), exchange.stage.join())
        assertFalse(exchange.completed.isDone)
        assertFalse(exchange.result.isDone)
        assertSame(fd, job.claimQuarantined(1))
        assertNull(job.claimQuarantined(1))
        assertFails { job.commitResult(1, deadline) }
        for ((command, stage) in listOf(
            Command.ResultForwarded(1, deadline) to ConfinedStage.Forwarded(binding, 1),
            Command.UpstreamReceived(1, deadline) to ConfinedStage.UpstreamAccepted(binding, 1),
        )) {
            val reply = job.submit(command)
            job.acknowledge(requireNotNull(job.poll(1)), stage)
            assertEquals(stage, reply.join())
            assertFails { job.commitResult(1, deadline) }
            assertTrue(fd.handle.isLiveForIo())
        }
        fd.retire()
        job.submit(Command.IntermediateClosed(1, deadline))
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.IntermediateCommitted(binding, 1))
        job.commitResult(1, deadline)
        assertFalse(exchange.completed.isDone)
        job.done(1, deadline)
        assertEquals(ConfinedStage.Done(binding, 1), exchange.completed.join())
        assertFalse(exchange.result.isDone, "Relay never publishes an application descriptor")
        job.releaseClaim(1)
        job.cancel(IOException("retire"))
        job.quiesce()
        job.awaitQuiescence { TimeUnit.SECONDS.toNanos(1) }
    }

    @Test
    fun `direct result remains quarantined until DONE and failed publication disposes it`() {
        for (cancelFuture in listOf(false, true)) {
            val job = setup(ConfinedDelivery.Direct)
            val exchange = job.beginRead(request(1), deadline)
            val fd = owner()
            job.quarantine(requireNotNull(job.poll(1)), fd)
            assertNull(job.claimQuarantined(1))
            assertFalse(exchange.result.isDone)
            job.commitResult(1, deadline)
            assertFalse(exchange.result.isDone)
            if (cancelFuture) exchange.result.cancel(false)
            job.done(1, deadline)
            if (cancelFuture) {
                assertFalse(fd.handle.isLiveForIo())
            } else {
                assertSame(fd, assertIs<SupervisorDescriptorResult.Opened>(exchange.result.join()).descriptor)
                fd.retire()
            }
            job.cancel(IOException("retire"))
            job.quiesce()
        }
    }

    @Test
    fun `read queue holds one active and one waiting request and expires waiting budget independently`() {
        val job = setup()
        val active = job.beginRead(request(1), deadline)
        val ticket = requireNotNull(job.poll(1))
        val queued = job.beginRead(request(2), ConfinedDeadline(20))
        val full = job.beginRead(request(3), deadline)
        assertIs<ConfinedStage.Failed>(full.stage.join())
        assertNull(job.poll(20))
        assertIs<ConfinedStage.Failed>(queued.completed.join())
        assertFalse(active.stage.isDone)
        job.denied(ticket, 13)
        assertEquals(ConfinedStage.Denied(binding, 1, 13), active.completed.join())
        assertIs<ConfinedStage.Failed>(job.beginRead(request(2), deadline).stage.join())
        job.cancel(IOException("retire"))
        job.quiesce()
    }

    @Test
    fun `cancel closes only unclaimed quarantine and waits for actual claimed owner quiescence`() {
        for (claim in listOf(false, true)) {
            val job = setup()
            val exchange = job.beginRead(request(1), deadline)
            val fd = owner()
            job.quarantine(requireNotNull(job.poll(1)), fd)
            if (claim) assertSame(fd, job.claimQuarantined(1))
            val cause = IOException("parent disappeared")
            job.cancel(cause)
            assertFalse(exchange.completed.isDone, "Rejection is published at I/O quiescence")
            job.quiesce()
            assertSame(cause, assertIs<ConfinedStage.Failed>(exchange.completed.join()).cause)
            assertEquals(claim, fd.handle.isLiveForIo())
            if (claim) {
                assertFails { job.awaitQuiescence { 0 } }
                fd.retire()
                job.releaseClaim(1)
            }
            job.awaitQuiescence { TimeUnit.SECONDS.toNanos(1) }
            assertNull(job.claimQuarantined(1))
        }
    }

    @Test
    fun `accepted setup still expires while waiting for the next root`() {
        val job = ConfinedHelperJob(manifest, ConfinedDelivery.Relay)
        job.submit(Command.BeginSetup(manifest, deadline))
        job.acknowledge(requireNotNull(job.poll(1)), ConfinedStage.SetupAccepted(binding))
        assertNull(job.poll(100))
        assertTrue(job.cancelled)
        job.quiesce()
        assertEquals(ConfinedRejectReason.Timeout, assertIs<ConfinedSetupResult.Rejected>(job.setup.join()).reason)
    }

    @Test
    fun `actual helper socket interpreter acknowledges root zero before root one is offered`() =
        ConfinedHelperChannelTest.Fixture().use { wire ->
            val cap = ConfinedDeadline(5_000_000_000)
            val job = ConfinedHelperJob(manifest, ConfinedDelivery.Relay)
            val observed = mutableListOf<String>()
            val io = ConfinedHelperProcessIo(
                wire.channel,
                job,
                {
                    assertTrue(wire.outgoing.size() == 0)
                    observed += "setup"
                },
                { capability, fd ->
                    assertTrue(fd.handle.isLiveForIo())
                    observed += "root${capability.index}"
                },
                { _, _ -> error("Unexpected read") },
            )
            wire.input(ConfinedHelperProtocol.encode(Frame.Control(ControlTag.SetupAccepted, binding, cap)))
            val accepted = job.submit(Command.BeginSetup(manifest, cap))
            io.execute(requireNotNull(job.poll(wire.now)))
            assertEquals(ConfinedStage.SetupAccepted(binding), accepted.join())
            val root = owner()
            try {
                wire.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Expected, binding, 0, cap)))
                wire.input(ConfinedHelperProtocol.encode(Frame.Root(RootTag.Received, binding, 0, cap)))
                val adopted = job.submit(Command.OfferRoot(0, root, cap))
                io.execute(requireNotNull(job.poll(wire.now)))
                assertEquals(ConfinedStage.RootAdopted(binding, 0), adopted.join())
                assertFalse(root.handle.isLiveForIo())
                assertFalse(job.setup.isDone)
                assertEquals(listOf("setup", "root0"), observed)
                assertNull(job.poll(wire.now), "Root one is still withheld")
            } finally {
                job.cancel(IOException("finish fixture"))
                job.quiesce()
                root.retire()
            }
        }

    @Test
    fun `helper socket receipt is withheld until staged upstream receipt and intermediate close`() =
        ConfinedHelperChannelTest.Fixture().use { wire ->
            val job = setup()
            val cap = ConfinedDeadline(5_000_000_000)
            val exchange = job.beginRead(request(1), cap)
            val opened = ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Opened, binding, 1, cap))
            wire.input(opened + byteArrayOf(0))
            wire.receiveRightsAt = opened.size
            val io = ConfinedHelperProcessIo(
                wire.channel,
                job,
                { error("Already set up") },
                { _, _ -> error("Already rooted") },
                { _, fd -> assertEquals(812, fd.handle.value) },
            )
            io.execute(requireNotNull(job.poll(wire.now)))
            assertEquals(ConfinedStage.Quarantined(binding, 1), exchange.stage.join())
            val beforeReceipt = wire.outgoing.size()
            val intermediate = requireNotNull(job.claimQuarantined(1))
            try {
                for (command in listOf(Command.ResultForwarded(1, cap), Command.UpstreamReceived(1, cap))) {
                    job.submit(command)
                    io.execute(requireNotNull(job.poll(wire.now)))
                    assertEquals(beforeReceipt, wire.outgoing.size())
                    assertTrue(intermediate.handle.isLiveForIo())
                    assertFalse(exchange.completed.isDone)
                }
                intermediate.retire()
                wire.input(ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Done, binding, 1, cap)))
                val committed = job.submit(Command.IntermediateClosed(1, cap))
                io.execute(requireNotNull(job.poll(wire.now)))
                assertEquals(ConfinedStage.IntermediateCommitted(binding, 1), committed.join())
                assertEquals(ConfinedStage.Done(binding, 1), exchange.completed.join())
                assertContentEquals(
                    ConfinedHelperProtocol.encode(Frame.Result(ResultTag.Received, binding, 1, cap)),
                    wire.outgoing.toByteArray().copyOfRange(beforeReceipt, wire.outgoing.size()),
                )
                assertEquals(listOf(812), wire.closed)
            } finally {
                intermediate.retire()
                job.releaseClaim(1)
                job.cancel(IOException("finish fixture"))
                job.quiesce()
            }
        }

    @ParameterizedTest(name = "Session preserves typed seal rejection for errno={0}")
    @ValueSource(ints = [1, 13, 5])
    fun `Session preserves the typed seal rejection through actual helper IO quiescence`(errno: Int) {
        ConfinedHelperChannelTest.Fixture(81120L + errno).use { wire ->
            val permits = java.util.concurrent.Semaphore(0)
            val cap = ConfinedDeadline(5_000_000_000)
            val reason = if (errno == 5) ConfinedRejectReason.RuntimeClosure else ConfinedRejectReason.Permission
            var creates = 0
            val pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
                creates++
                object : SocketHelper {
                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("Legacy work")

                    override fun runConfined(exchange: ConfinedHelperJob) {
                        val io = ConfinedHelperProcessIo(wire.channel, exchange, {}, { _, _ -> }, { _, _ -> error("No read") })
                        while (!exchange.cancelled) {
                            check(permits.tryAcquire(2, TimeUnit.SECONDS))
                            exchange.poll(wire.now)?.let(io::execute)
                        }
                    }

                    override fun retire() = Unit
                }
            }

            fun feed(frame: Frame) = wire.input(ConfinedHelperProtocol.encode(frame))
            try {
                pool.prewarm()
                val session = pool.reserveConfined(manifest, cap)
                feed(Frame.Control(ControlTag.SetupAccepted, binding, cap))
                val accepted = session.beginSetup(manifest, cap)
                permits.release()
                assertIs<ConfinedStage.SetupAccepted>(accepted.get(2, TimeUnit.SECONDS))
                repeat(2) { index ->
                    feed(Frame.Root(RootTag.Expected, binding, index, cap))
                    feed(Frame.Root(RootTag.Received, binding, index, cap))
                    val adopted = session.offerRoot(index, owner(), cap)
                    permits.release()
                    assertEquals(ConfinedStage.RootAdopted(binding, index), adopted.get(2, TimeUnit.SECONDS))
                }
                feed(Frame.Rejected(binding, reason, errno, cap))
                val result = session.finishSetup(2, cap)
                permits.release()
                val rejected = assertIs<ConfinedSetupResult.Rejected>(result.get(2, TimeUnit.SECONDS))
                assertEquals(reason, rejected.reason)
                assertEquals(errno, rejected.errno)
                assertEquals(errno, assertIs<ConfinedHelperRejection>(rejected.cause).errno)
                session.retire()
                assertTrue(session.confinedRetired)
                assertEquals(1, creates)
            } finally {
                permits.release()
                pool.retire()
            }
        }
    }
}
