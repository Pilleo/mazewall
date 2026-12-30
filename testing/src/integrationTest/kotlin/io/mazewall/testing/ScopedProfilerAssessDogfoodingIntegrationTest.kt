@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.api.SbobEffect
import io.mazewall.testing.api.ScopedProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

/**
 * Dogfooding integration check verifying Mazewall's own policy assessment and BPF simulation
 * stay offline with zero `io_uring` activity under Layer 1 `ScopedProfiler`.
 * (Note: `ContainerState` assertion stayed in `:profiler`/`:enforcer` internals since `:testing`
 * does not export or depend on `io.mazewall.enforcer.state`.)
 */
@EnabledIfLinuxAndSupported
class ScopedProfilerAssessDogfoodingIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `ScopedProfiler verifies policy assessment and BPF simulation stay offline with zero io_uring`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
        val arch = Arch.current()
        val sbob =
            ScopedProfiler.capture("mazewall-policy-assess-offline") {
                val policy =
                    ProcessPolicyBuilder
                        .denyList()
                        .allowNonThreadClone()
                        .blockNetwork()
                        .build()
                val assessment = ContainedExecutors.assessOnProcess(policy)
                assertTrue(assessment.toString().isNotEmpty(), "Process assessment must return a summary")
                val verdict =
                    BpfSimulator.simulate(
                        listOf(BpfInstruction.Ret(SeccompAction.ACT_ALLOW)),
                        Syscall.SOCKET.numberFor(arch),
                        arch,
                    )
                assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict)
            }
        sbob.assertNoTcp()
        assertTrue(
            sbob.effects.none { it is SbobEffect.IoUringActivity },
            "Offline policy assessment must not touch io_uring: ${sbob.effects}",
        )
    }
}
