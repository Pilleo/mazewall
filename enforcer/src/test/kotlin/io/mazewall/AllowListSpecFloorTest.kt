package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.engine.JvmFloorPresets
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Regression tests for issue-20260823-190000 follow-up: ALLOW_LIST specs must seed the
 * canonical JVM floor by construction. A bare EPERM-default allow-list without the floor
 * corrupts lazy bootstrap classloads (missing PREAD64) and deadlocks coordination.
 */
class AllowListSpecFloorTest {
    private val arch = Arch.AMD64

    @Test
    fun `allowList seeds the full JVM floor without operator effort`() {
         val policy = ProcessPolicyBuilder
             .allowList(RuntimeProfile.HOTSPOT_JIT)
             .apply {
            allow(Syscall.CONNECT) // operator asks for exactly one thing
         }.build()

        val program = BpfFilter.build(arch, policy.definition).instructions

        // Every floor member is allowed despite not being named by the operator.
        // EXCEPTION: prctl keeps its argument inspection — unsafe options are still denied
        // even though prctl itself is a floor member.
        for (sys in JvmFloorPresets.fullJvmFloor()) {
            val nr = sys.numberFor(arch)
            if (nr < 0) continue
            val expected = if (sys == Syscall.PRCTL) {
                NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM
            } else {
                NativeConstants.SECCOMP_RET_ALLOW
            }
            assertEquals(
                expected,
                BpfSimulator.simulate(program, nr, arch),
                "floor member ${sys.name} verdict mismatch",
            )
        }
    }

    @Test
    fun `operator allows still hold and unlisted syscalls stay denied`() {
         val policy = ProcessPolicyBuilder
             .allowList(RuntimeProfile.HOTSPOT_JIT)
             .apply {
            allow(Syscall.CONNECT)
         }.build()

        val program = BpfFilter.build(arch, policy.definition).instructions
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(program, Syscall.CONNECT.numberFor(arch), arch),
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_ERRNO or NativeConstants.EPERM,
            BpfSimulator.simulate(program, Syscall.SOCKET.numberFor(arch), arch),
            "unlisted syscall must remain denied",
        )
    }

    @Test
    fun `pread64 is part of the seeded floor`() {
        assertTrue(JvmFloorPresets.fullJvmFloor().any { it == Syscall.PREAD64 })
    }
}
