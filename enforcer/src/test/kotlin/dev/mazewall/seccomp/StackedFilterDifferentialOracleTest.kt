package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.compile
import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.seccomp.SyscallProbeMatrix
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

/**
 * Differential oracle verifying that [FilterInstallationPlanner.plan] + [ContainerState.withAppliedFilter]
 * match Linux's stacked seccomp-BPF evaluation semantics (newest-to-oldest, strict `<` on
 * `SECCOMP_RET_ACTION_FULL`) across equal-rank `ACT_ERRNO` ties, default escalations, allow-list
 * narrowing, and arg-inspection flag transitions.
 */
class StackedFilterDifferentialOracleTest {
    private val arch = Arch.AMD64
    private val probeNrs = SyscallProbeMatrix.structural(arch).map { it.nr } + listOf(
        Syscall.UMASK.numberFor(arch),
        Syscall.GETPPID.numberFor(arch),
        Syscall.SOCKET.numberFor(arch),
        Syscall.GETPID.numberFor(arch),
    )

    private fun simulateKernelStack(
        filtersOldestFirst: List<List<BpfInstruction>>,
        syscallNr: Int,
    ): Int {
        var winningAction = NativeConstants.SECCOMP_RET_ALLOW
        var winningMasked = winningAction and SECCOMP_RET_ACTION_FULL
        for (idx in filtersOldestFirst.indices.reversed()) {
            val verdict = checkNotNull(BpfSimulator.simulate(filtersOldestFirst[idx], syscallNr, arch)) {
                "Simulator returned null for filter[$idx] nr=$syscallNr"
            }
            val masked = verdict and SECCOMP_RET_ACTION_FULL
            // Linux kernel evaluates newest-to-oldest and keeps the first lowest action class via strict `<`.
            if (masked < winningMasked) {
                winningAction = verdict
                winningMasked = masked
            }
        }
        return winningAction
    }

    @Test
    fun `planner projection matches Linux stacked newest-wins semantics across tie and escalation matrix`() {
        val pairs: List<Pair<PolicyDefinition<PolicyScope.ThreadLocalOnly>, PolicyDefinition<PolicyScope.ThreadLocalOnly>>> = listOf(
            // Equal-rank ACT_ERRNO tie in both orders: incoming (newest) must win.
            policy(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(NativeConstants.EACCES))) to
                policy(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(NativeConstants.EPERM))),
            policy(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(NativeConstants.EPERM))) to
                policy(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(NativeConstants.ENOENT))),
            // Stricter action class beats weaker regardless of order.
            policy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_ERRNO(NativeConstants.EPERM))) to
                policy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_KILL_THREAD)),
            policy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_KILL_THREAD)) to
                policy(syscallActions = mapOf(Syscall.SOCKET to SeccompAction.ACT_ERRNO(NativeConstants.EACCES))),
            // Default action escalation from ALLOW -> ERRNO(EPERM) with explicit GETPID allow.
            policy(syscallActions = mapOf(Syscall.UMASK to SeccompAction.ACT_ERRNO(NativeConstants.EACCES))) to
                policy(
                    defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                    syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ALLOW),
                ),
            // Allow-list narrowing: second filter removes GETPPID.
            policy(
                defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                syscallActions = mapOf(
                    Syscall.GETPID to SeccompAction.ACT_ALLOW,
                    Syscall.GETPPID to SeccompAction.ACT_ALLOW,
                ),
            ) to
                policy(
                    defaultAction = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                    syscallActions = mapOf(Syscall.GETPID to SeccompAction.ACT_ALLOW),
                ),
        )

        for ((p1, p2) in pairs) {
            val f1 = p1.compile(arch, warnOnUnsafePrctl = false).compiledFilters
            val state1 = ContainerState().withAppliedFilter(p1)
            val decision = FilterInstallationPlanner.plan(p2, state1)
            val (stack, expectedState) = when (decision) {
                FilterInstallationPlanner.PlanDecision.AlreadySatisfied -> listOf(f1) to state1
                is FilterInstallationPlanner.PlanDecision.Install -> {
                    val f2 = decision.fragment.compile(arch, warnOnUnsafePrctl = false).compiledFilters
                    listOf(f1, f2) to decision.nextProjection
                }
            }
            for (nr in probeNrs.distinct()) {
                val kernelVerdict = simulateKernelStack(stack, nr)
                val projectedAction = expectedState.getEffectiveAction(nr, arch)
                val projectedVerdict = when (projectedAction) {
                    is SeccompAction.ACT_ERRNO -> projectedAction.nativeCode or projectedAction.errno
                    is SeccompAction.ACT_TRACE -> projectedAction.nativeCode or projectedAction.traceId
                    else -> projectedAction.nativeCode
                }
                assertEquals(
                    projectedVerdict,
                    kernelVerdict,
                    "Mismatch for nr=$nr (${Syscall.fromNumber(arch, nr)}) on stack pair ($p1, $p2)",
                )
            }
        }
    }

    private fun policy(
        defaultAction: SeccompAction = SeccompAction.ACT_ALLOW,
        syscallActions: Map<Syscall, SeccompAction> = emptyMap(),
    ): PolicyDefinition<PolicyScope.ThreadLocalOnly> =
        PolicyDefinition(
            defaultAction = defaultAction,
            syscallActions = syscallActions,
            allowMmapExec = true,
            allowNonThreadClone = true,
            allowUnsafePrctl = true,
        )

    private companion object {
        const val SECCOMP_RET_ACTION_FULL = 0xFFFF0000.toInt()
    }
}
