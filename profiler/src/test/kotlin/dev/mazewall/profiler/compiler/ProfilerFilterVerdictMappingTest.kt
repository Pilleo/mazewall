package dev.mazewall.profiler.compiler
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.seccomp.SyscallProbeMatrix
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Pure-verdict differential layer for :profiler filters (issue-20260823-172100).
 *
 * Profiling mode rewrites every ACT_ERRNO decision to SECCOMP_RET_USER_NOTIF and force-allows
 * ioctl; the shared platform oracle (BpfSimulator) must predict exactly that, using the same
 * probe matrix as :enforcer's kernel-differential suite.
 */
class ProfilerFilterVerdictMappingTest {
    private val arch = Arch.AMD64

    @Test
    fun `profiling mode maps errno decisions to USER_NOTIF for structural probes`() {
        // NOTE: do not allow READ here — nr==0 is also the structural nr-zero-edge probe.
        val policy = WorkerPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(SeccompAction.ACT_ERRNO())
            .allow(Syscall.GETPID)
            .build()
        val program = BpfFilter.build(arch, policy.definition, profilingMode = true).instructions

        val excluded = setOf(Syscall.GETPID.numberFor(arch), arch[Syscall.IOCTL])
        for (probe in SyscallProbeMatrix.structural(arch, excluded)) {
            assertEquals(
                NativeConstants.SECCOMP_RET_USER_NOTIF,
                BpfSimulator.simulate(program, probe.nr, arch),
                "Profiling-mode filter must route ${probe.label} to USER_NOTIF",
            )
        }
        // The explicitly allowed syscall is still ALLOW even in profiling mode.
        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(program, Syscall.GETPID.numberFor(arch), arch),
        )
    }

    @Test
    fun `profiling mode force-allows ioctl for the tracer`() {
        val policy = ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .defaultAction(SeccompAction.ACT_ERRNO())
            .block(Syscall.CONNECT)
            .build()
        val program = BpfFilter.build(arch, policy.definition, profilingMode = true).instructions

        assertEquals(
            NativeConstants.SECCOMP_RET_ALLOW,
            BpfSimulator.simulate(program, arch[Syscall.IOCTL], arch),
            "ioctl must be forced to ALLOW in profiling mode",
        )
        assertEquals(
            NativeConstants.SECCOMP_RET_USER_NOTIF,
            BpfSimulator.simulate(program, Syscall.CONNECT.numberFor(arch), arch),
        )

        // Matched-policy probes are derived from the definition itself.
        val matched = SyscallProbeMatrix.matched(listOf(Syscall.CONNECT.numberFor(arch)))
        assertTrue(matched.isNotEmpty())
        for (probe in matched) {
            assertEquals(
                NativeConstants.SECCOMP_RET_USER_NOTIF,
                BpfSimulator.simulate(program, probe.nr, arch),
                "Matched probe ${probe.label} must be supervised",
            )
        }
    }
}
