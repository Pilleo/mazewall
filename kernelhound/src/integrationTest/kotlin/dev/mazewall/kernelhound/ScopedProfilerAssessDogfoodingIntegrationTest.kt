@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopedProfiler
import dev.mazewall.kernelhound.internal.testing.TestSupervisorLauncher
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

/**
 * Dogfooding integration check verifying Mazewall's own policy assessment and BPF simulation
 * stay offline with zero `io_uring` activity under Layer 1 `ScopedProfiler`.
 * (Note: `ContainerState` assertion stayed in `:profiler`/`:enforcer` internals since `:testing`
 * does not export or depend on `dev.mazewall.enforcer.state`.)
 */
@EnabledIfLinuxAndSupported
class ScopedProfilerAssessDogfoodingIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `ScopedProfiler verifies policy assessment and BPF simulation stay offline with zero io_uring`() {
        if (!TestSupervisorLauncher.isLinuxOs()) {
            assumeTrue(false, "ScopedProfiler (Layer 1) requires Linux (current OS: ${System.getProperty("os.name")})")
        } else {
            assertTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) must be supported on Linux")
        }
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
