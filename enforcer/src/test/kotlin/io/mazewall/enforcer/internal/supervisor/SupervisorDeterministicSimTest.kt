package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.NewFdFlags
import io.mazewall.platform.seccomp.UserNotifReplyResult
import io.mazewall.sim.SimulatedFaultProfile
import io.mazewall.sim.SimulatedLinuxKernel
import io.mazewall.sim.SimulatedMonotonicClock
import io.mazewall.sim.SimulatedRng
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

internal class SupervisorDeterministicSimTest {
    @Test
    fun `2000 seeded SupervisorReplyInterpreter schedules enforce TOCTOU and retire owned descriptors`() {
        NativeArena.ofConfined().use { arena ->
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            for (seed in 0L until SIM_SEEDS) {
                runOneSupervisorSeed(seed, arena, resp)
            }
        }
    }

    private fun runOneSupervisorSeed(
        seed: Long,
        arena: NativeArena,
        resp: io.mazewall.ffi.memory.ManagedSegment,
    ) {
        val rng = SimulatedRng(seed xor 0x5EED_6B01L)
        val clock = SimulatedMonotonicClock()
        val kernel = SimulatedLinuxKernel(clock, rng, SimulatedFaultProfile.fromSeed(rng))
        val listener = kernel.allocateOwnedListener()
        val controlSocket = kernel.allocateOwnedStreamSocket()
        val rewrite = SupervisorExecRewriteExchange(kernel, controlSocket)
        val interpreter = SupervisorReplyInterpreter(kernel, listener, rewrite)
        try {
            val notif = kernel.enqueueNotification(listener, nr = 257)
            val notifSeg = arena.allocate(Layouts.SECCOMP_NOTIF)
            val recv = io.mazewall.platform.seccomp.daemon.UserNotifReceive
                .receiveOne(kernel.raw, listener, notifSeg)
            if (recv == io.mazewall.platform.seccomp.daemon.ReceiveOutcome.Received) {
                val ctx = SupervisorReplyContext(notif.id, resp)
                val killedBeforeReply = if (rng.chance(0.25)) kernel.killNotification(listener, notif.id) else false
                val pre = with(arena) { interpreter.validatePreRead(notif.id) }
                if (killedBeforeReply && pre != null) {
                    error("Seed $seed: validatePreRead succeeded for killed notification")
                }
                when (rng.nextInt(4)) {
                    0 -> executeAddFd(arena, interpreter, kernel, ctx, notif, killedBeforeReply)
                    1 -> {
                        val outcome = with(arena) { interpreter.execute(SupervisorReplyEffect.Continue, ctx) }
                        assertReplyMatchesKillState(seed, outcome, notif, killedBeforeReply)
                    }
                    2 -> {
                        val outcome = with(arena) { interpreter.execute(SupervisorReplyEffect.Error(NativeConstants.EPERM), ctx) }
                        assertReplyMatchesKillState(seed, outcome, notif, killedBeforeReply)
                    }
                    else -> {
                        val res = interpreter.rejectOverload(ctx)
                        if (killedBeforeReply) {
                            assertTrue(res != UserNotifReplyResult.Sent, "Seed $seed overload Sent for killed notification")
                        } else if (res == UserNotifReplyResult.Sent) {
                            assertTrue(notif.replied, "Seed $seed overload Sent did not mark notif replied")
                        }
                    }
                }
            }
            kernel.close(controlSocket)
            kernel.close(listener)
            kernel.assertInvariantsAndNoLeaks()
        } finally {
            kernel.closeAllRemainingDescriptors()
        }
    }

    private fun assertReplyMatchesKillState(
        seed: Long,
        outcome: ReplyExecutionResult,
        notif: io.mazewall.sim.SimNotif,
        killedBeforeReply: Boolean,
    ) {
        if (killedBeforeReply) {
            assertTrue(outcome is ReplyExecutionResult.ReplyFailed, "Seed $seed: killed notification must never succeed")
        } else if (outcome is ReplyExecutionResult.ReplySucceeded) {
            assertTrue(notif.replied, "Seed $seed: ReplySucceeded must mark notification replied")
        }
    }

    private fun executeAddFd(
        arena: NativeArena,
        interpreter: SupervisorReplyInterpreter,
        kernel: SimulatedLinuxKernel,
        ctx: SupervisorReplyContext,
        notif: io.mazewall.sim.SimNotif,
        killedBeforeReply: Boolean,
    ) {
        val rawFile = kernel.allocateOwnedRegularFile("sim-open")
        val owned = SupervisorOwnedFd(rawFile, kernel.fileSystem)
        val outcome =
            with(arena) {
                interpreter.execute(SupervisorReplyEffect.AddFdAndReply(owned, NewFdFlags.CLOEXEC), ctx)
            }
        assertEquals(2, kernel.openFdCount(), "SupervisorOwnedFd must be retired after AddFdAndReply (only listener + controlSocket remain)")
        assertReplyMatchesKillState(0L, outcome, notif, killedBeforeReply)
    }

    private companion object {
        const val SIM_SEEDS = 2_000L
    }
}
