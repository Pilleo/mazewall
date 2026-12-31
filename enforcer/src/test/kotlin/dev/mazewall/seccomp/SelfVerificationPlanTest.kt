package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.internal.ffi.RealPlatformProvider
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SelfVerificationPlanTest {
    private val arch = Arch.AMD64

    @Test
    fun `plans liveness and the policy denied syscall without native execution`() {
        val program =
            BpfFilter.build(
                arch,
                ProcessPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .defaultAction(SeccompAction.ACT_ALLOW)
                    .block(Syscall.CONNECT)
                    .build()
                    .definition,
            )

        val plan = SelfVerificationPlan.create(program.instructions, arch)

        assertEquals(arch[Syscall.GETPID], plan.livenessNr)
        assertTrue(plan.probeLiveness)
        assertTrue(plan.deniedProbes.contains(arch[Syscall.CONNECT] to NativeConstants.EPERM))
    }

    @Test
    fun `merged state drives union-aware denied probes without native execution`() {
        val program = BpfFilter.build(
            arch,
            ProcessPolicyBuilder
            .denyList()
            .denyExecutableMappings()
            .build()
            .definition,
        )
        val mergedState = ContainerState(
            syscallActions = mapOf(Syscall.CONNECT to SeccompAction.ACT_ERRNO(NativeConstants.EACCES)),
        )

        val plan = SelfVerificationPlan.create(
            instructions = program.instructions,
            arch = arch,
            mergedState = mergedState,
        )

        assertTrue(plan.probeLiveness)
        assertTrue(plan.deniedProbes.contains(arch[Syscall.CONNECT] to NativeConstants.EACCES))
    }

    @Test
    fun `union plan aligns clone3 ENOSYS, JVM critical allow floor, stacked arg inspections, and arch-unavailable syscalls`() {
        for (targetArch in listOf(Arch.AMD64, Arch.AARCH64)) {
            val deltaPolicy =
                ProcessPolicyBuilder
                    .denyList()
                    .denyExecutableMappings()
                    .defaultAction(SeccompAction.ACT_ALLOW)
                    .block(Syscall.GETPPID)
                    .allowUnsafePrctl()
                    .allowMmapExec()
                    .build()
                    .definition
            val deltaProgram = BpfFilter.build(targetArch, deltaPolicy)
            val criticalNrs = BpfFilter.getJvmCriticalNrs(targetArch)

            val restrictiveMerged =
                ContainerState(
                    filterDepth = 2,
                    defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                    syscallActions =
                        mapOf(
                            Syscall.GETPID to SeccompAction.ACT_ALLOW,
                            Syscall.READ to SeccompAction.ACT_ALLOW,
                            Syscall.GETPPID to SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            Syscall.ARCH_PRCTL to SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                        ),
                    allowsMmapExec = false,
                    allowsNonThreadClone = false,
                    allowsUnsafePrctl = false,
                )

            val fullPlan =
                SelfVerificationPlan.create(
                    instructions = deltaProgram.instructions,
                    arch = targetArch,
                    maxProbes = Int.MAX_VALUE,
                    mergedState = restrictiveMerged,
                )
            assertTrue(fullPlan.probeLiveness)
            assertTrue(
                fullPlan.deniedProbes.contains(targetArch[Syscall.CLONE3] to NativeConstants.ENOSYS),
                "Expected clone3 ENOSYS probe on ${targetArch.name}, got ${fullPlan.deniedProbes}",
            )
            assertFalse(
                fullPlan.deniedProbes.any { (nr, errno) -> nr == targetArch[Syscall.CLONE3] && errno != NativeConstants.ENOSYS },
                "clone3 must never expect EPERM on ${targetArch.name}",
            )
            assertFalse(
                fullPlan.deniedProbes.any { (nr, _) -> nr in criticalNrs },
                "JVM critical NRs omitted from allow-list must not be probed as denied on ${targetArch.name}",
            )
            assertTrue(
                fullPlan.deniedProbes.none { (nr, _) -> nr < 0 },
                "Arch-unavailable syscall (-1) must never be probed on ${targetArch.name}",
            )
            assertTrue(fullPlan.deniedProbes.contains(Syscall.GETPPID.numberFor(targetArch) to NativeConstants.EPERM))

            val boundedPlan =
                SelfVerificationPlan.create(
                    instructions = deltaProgram.instructions,
                    arch = targetArch,
                    mergedState = restrictiveMerged,
                )
            assertFalse(
                boundedPlan.deniedProbes.any { (nr, errno) -> nr == targetArch[Syscall.CLONE3] && errno != NativeConstants.ENOSYS },
            )

            // Stacked prior UnsafePrctlInspector / MmapExecInspector must suppress prctl and mmap even when delta allows them.
            val stackedArgMerged =
                ContainerState(
                    filterDepth = 2,
                    defaultAction = SeccompAction.ACT_ALLOW,
                    syscallActions =
                        mapOf(
                            Syscall.PRCTL to SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            Syscall.MMAP to SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            Syscall.GETPPID to SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                        ),
                    allowsMmapExec = false,
                    allowsNonThreadClone = false,
                    allowsUnsafePrctl = false,
                )
            val argPlan =
                SelfVerificationPlan.create(
                    instructions = deltaProgram.instructions,
                    arch = targetArch,
                    maxProbes = Int.MAX_VALUE,
                    mergedState = stackedArgMerged,
                )
            assertFalse(argPlan.deniedProbes.any { (nr, _) -> nr == targetArch[Syscall.PRCTL] })
            assertFalse(argPlan.deniedProbes.any { (nr, _) -> nr == targetArch[Syscall.MMAP] })
            assertFalse(argPlan.deniedProbes.any { (nr, _) -> nr in criticalNrs })
            assertTrue(argPlan.deniedProbes.contains(Syscall.GETPPID.numberFor(targetArch) to NativeConstants.EPERM))
        }
    }
}
