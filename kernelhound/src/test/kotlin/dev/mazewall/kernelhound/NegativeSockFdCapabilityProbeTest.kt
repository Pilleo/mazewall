@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.IoBoundaryCompanionInspection
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicLong

class NegativeSockFdCapabilityProbeTest {
    @Test
    fun `isNegativeSockFdCapabilityProbe matches negative 32-bit sockfd and keeps socket, socketpair, and non-negative fds fail-closed`() {
        val probeSyscalls =
            listOf(
                Syscall.SENDMMSG,
                Syscall.CONNECT,
                Syscall.BIND,
                Syscall.LISTEN,
                Syscall.ACCEPT4,
                Syscall.ACCEPT,
                Syscall.SENDTO,
                Syscall.SENDMSG,
                Syscall.RECVFROM,
                Syscall.RECVMSG,
                Syscall.RECVMMSG,
            )
        assertEquals(probeSyscalls.toSet(), IoBoundaryEffectRules.FD_SOCKET_PROBE_SYSCALLS)
        for (syscall in probeSyscalls) {
            assertTrue(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf(-1L, 0L, 0L, 0L)), "sign-extended -1L on $syscall")
            assertTrue(
                IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf(0x0000_0000_FFFF_FFFFL, 0L, 0L, 0L)),
                "zero-extended -1 on $syscall",
            )
            assertTrue(
                IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf(0x0000_0000_8000_0000L, 0L, 0L, 0L)),
                "Int.MIN_VALUE on $syscall",
            )
            assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf(9999L, 0L, 0L, 0L)), "unmapped fd 9999 on $syscall")
            assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf(0L, 0L, 0L, 0L)), "fd 0 on $syscall")
            assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(syscall, longArrayOf()), "empty args on $syscall")
        }
        assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(Syscall.SOCKET, longArrayOf(-1L, 1L, 0L)))
        assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(Syscall.SOCKETPAIR, longArrayOf(-1L, 1L, 0L, 0L)))
        assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(Syscall.SOCKET, longArrayOf(0x0000_0000_FFFF_FFFFL, 1L, 0L)))
        assertFalse(IoBoundaryEffectRules.isNegativeSockFdCapabilityProbe(Syscall.SOCKETPAIR, longArrayOf(0x0000_0000_FFFF_FFFFL, 1L, 0L, 0L)))
    }

    @Test
    fun `inspectAndEvaluate ignores zero-extended negative sockfd SENDMMSG probe and keeps positive unmapped fd fail-closed`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val selfTid = native.process.gettid().value
        val fdTable = FdDescriptorTable(native)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    val spec =
                        IoBoundarySpec
                            .builder()
                            .networkPolicy(
                                dev.mazewall.kernelhound.api.NetworkPolicy
                                    .builder()
                                    .forbidDatagrams(true)
                                    .forbidUnixSockets(true)
                                    .build(),
                            ).captureStackTraces(false)
                            .build()
                    val eval = IoBoundaryEvaluator(spec)
                    val probeCtx =
                        InspectedNotifContext(
                            notifId = 1L,
                            tid = selfTid,
                            syscall = Syscall.SENDMMSG,
                            syscallNumber = Syscall.SENDMMSG.numberFor(arch),
                            args = longArrayOf(0x0000_0000_FFFF_FFFFL, 0L, 0L, 0L),
                            native = native,
                            fdTable = fdTable,
                            payloadReader = reader,
                        )
                    IoBoundaryCompanionInspection.inspectAndEvaluate(
                        probeCtx,
                        scope.scopeId,
                        FdClassifierConfig(),
                        eval,
                        spec,
                        startNanos,
                        afterClose = false,
                    )
                    assertFalse(eval.hasPending(1L), "Negative sockfd probe must not stage pending state")
                    assertTrue(eval.violations().isEmpty(), "Expected zero violations for negative sockfd probe, got: ${eval.violations()}")

                    val unmappedFdCtx =
                        InspectedNotifContext(
                            notifId = 2L,
                            tid = selfTid,
                            syscall = Syscall.SENDMMSG,
                            syscallNumber = Syscall.SENDMMSG.numberFor(arch),
                            args = longArrayOf(9999L, 0L, 0L, 0L),
                            native = native,
                            fdTable = fdTable,
                            payloadReader = reader,
                        )
                    IoBoundaryCompanionInspection.inspectAndEvaluate(
                        unmappedFdCtx,
                        scope.scopeId,
                        FdClassifierConfig(),
                        eval,
                        spec,
                        startNanos,
                        afterClose = false,
                    )
                    eval.onCommit(2L, valid = true)
                    val rules = eval.violations().map { it.rule }
                    assertTrue(ViolationRule.FORBID_DATAGRAM_SOCKET in rules, "Expected unmapped fd 9999 to fail closed: $rules")
                    assertTrue(ViolationRule.FORBID_UNIX_DOMAIN_SOCKET in rules, "Expected unmapped fd 9999 to fail closed: $rules")
                }
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }
}
