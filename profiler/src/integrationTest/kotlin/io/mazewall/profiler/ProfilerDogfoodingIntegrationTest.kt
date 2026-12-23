@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallGroups
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopedProfiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path

/**
 * Dogfooding integration checks verifying Mazewall's own policy assessment/simulation and
 * subprocess profiler stay offline, free of `io_uring`, and leak-free with respect to
 * `seccomp notify` descriptors.
 */
@EnabledIfLinuxAndSupported
class ProfilerDogfoodingIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `ScopedProfiler verifies policy assessment and BPF simulation stay offline with zero io_uring`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
        val arch = Arch.current()
        val sbob =
            ScopedProfiler.captureScope("mazewall-policy-assess-offline") {
                val policy = Policy.NO_NETWORK
                val assessment = ContainedExecutors.assessOnProcess(policy)
                assertTrue(assessment.toString().isNotEmpty(), "Process assessment must return a summary")
                val state = ContainerState().withAppliedFilter(policy.definition)
                val verdict = BpfSimulator.simulate(listOf(BpfInstruction.Ret(SeccompAction.ACT_ALLOW)), Syscall.SOCKET.numberFor(arch), arch)
                assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict)
                assertTrue(state.filterDepth == 1)
            }
        sbob.assertNoTcp()
        assertTrue(
            sbob.effects.none { it is SbobEffect.IoUringActivity },
            "Offline policy assessment must not touch io_uring: ${sbob.effects}",
        )
    }

    @Test
    fun `MazewallProfiler profileProcess on true binary satisfies structural BoB and FD invariants`() {
        val trueBin =
            listOf("/bin/true", "/usr/bin/true")
                .map(Path::of)
                .firstOrNull { Files.isExecutable(it) }
                ?: return
        val beforeNotifyFds = countHostSeccompNotifyFds()
        assertEquals(0, beforeNotifyFds, "Host JVM must start with zero leaked seccomp notify FDs")

        val spec = MazewallProcess.builder(trueBin).buildSpec()
        val result = MazewallProfiler.profileProcess(spec)

        assertEquals(0, result.value.exitCode, "true binary must exit 0")
        assertTrue(result.coverage.complete, "Coverage must be complete: ${result.coverage.warnings}")
        assertTrue(
            result.behavior.connects.isEmpty(),
            "Hermetic /bin/true must not emit TCP connect endpoints: ${result.behavior.connects}",
        )
        assertTrue(
            result.behavior.syscalls.none { it in SyscallGroups.IO_URING },
            "Hermetic /bin/true must not invoke io_uring: ${result.behavior.syscalls}",
        )
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must end with zero leaked seccomp notify FDs")
    }

    private fun countHostSeccompNotifyFds(): Int {
        val fdDir = Path.of("/proc/self/fd")
        if (!Files.isDirectory(fdDir)) return 0
        return Files.list(fdDir).use { stream ->
            stream
                .map { entry ->
                    try {
                        Files.readSymbolicLink(entry).toString()
                    } catch (_: Exception) {
                        ""
                    }
                }.filter { it.contains("seccomp_notify") }
                .count()
                .toInt()
        }
    }
}
