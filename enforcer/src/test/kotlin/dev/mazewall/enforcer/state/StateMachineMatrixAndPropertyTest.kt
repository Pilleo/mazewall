package dev.mazewall.enforcer.state

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.restrictFurtherWith
import dev.mazewall.enforcer.internal.supervisor.JvmVerdict
import dev.mazewall.enforcer.internal.supervisor.JvmVerdictParse
import dev.mazewall.enforcer.internal.supervisor.SupervisorNotificationRouter
import dev.mazewall.enforcer.internal.supervisor.SupervisorRoute
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.SupervisedKind
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import io.kotest.property.Arb
import io.kotest.property.arbitrary.boolean
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.map
import io.kotest.property.arbitrary.of
import io.kotest.property.checkAll
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class StateMachineMatrixAndPropertyTest {
    private val syscallSample = listOf(Syscall.SOCKET, Syscall.CONNECT, Syscall.BIND, Syscall.EXECVE, Syscall.FORK)

    private fun policyArb(): Arb<Policy<PolicyScope.ProcessWideSafe, Uncompiled>> =
        Arb.list(Arb.boolean(), 5..5).map { flags ->
            val actions = buildMap {
                for ((idx, block) in flags.withIndex()) {
                    if (block) {
                        put(syscallSample[idx], SeccompAction.ACT_ERRNO(NativeConstants.EPERM))
                    }
                }
            }
            Policy(PolicyDefinition(syscallActions = actions))
        }

    @Test
    fun `Policy restrictFurtherWith is idempotent commutative and monotonic`() {
        runBlocking<Unit> {
            checkAll(150, policyArb(), policyArb()) { left, right ->
                val self = left.restrictFurtherWith(left)
                assertEquals(left.definition.defaultAction, self.definition.defaultAction)
                for (sys in syscallSample) {
                    assertEquals(
                        left.definition.syscallActions[sys] ?: left.definition.defaultAction,
                        self.definition.syscallActions[sys] ?: self.definition.defaultAction,
                    )
                }

                val lr = left.restrictFurtherWith(right)
                val rl = right.restrictFurtherWith(left)
                for (sys in syscallSample) {
                    val a = lr.definition.syscallActions[sys] ?: lr.definition.defaultAction
                    val b = rl.definition.syscallActions[sys] ?: rl.definition.defaultAction
                    assertEquals(a, b, "Composition must be commutative for $sys")

                    val leftEff = left.definition.syscallActions[sys] ?: left.definition.defaultAction
                    val rightEff = right.definition.syscallActions[sys] ?: right.definition.defaultAction
                    assertTrue(
                        a.restrictivenessRank() >= leftEff.restrictivenessRank(),
                        "Composition must be monotonic vs left for $sys",
                    )
                    assertTrue(
                        a.restrictivenessRank() >= rightEff.restrictivenessRank(),
                        "Composition must be monotonic vs right for $sys",
                    )
                }
            }
        }
    }

    @Test
    fun `ContainmentStateRegistry mergeStates is monotonic across random filter sequences`() {
        runBlocking<Unit> {
            val actionArb = Arb.of(
                SeccompAction.ACT_ALLOW,
                SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                SeccompAction.ACT_KILL_PROCESS,
            )
            checkAll(150, Arb.list(actionArb, 1..8)) { actions ->
                var state = ContainerState()
                for ((idx, action) in actions.withIndex()) {
                    val sys = syscallSample[idx % syscallSample.size]
                    val prevRank = state.effectiveAction(sys).restrictivenessRank()
                    val incoming = Policy<PolicyScope.ProcessWideSafe, Uncompiled>(
                        PolicyDefinition(
                            syscallActions = if (action == SeccompAction.ACT_ALLOW) emptyMap() else mapOf(sys to action),
                        ),
                    )
                    val next = state.withAppliedFilter(incoming.definition)
                    assertEquals(state.filterDepth + 1, next.filterDepth)
                    assertTrue(next.effectiveAction(sys).restrictivenessRank() >= prevRank)
                    state = next
                }

                val merged = ContainmentStateRegistry.mergeStates(state, ContainerState())
                assertEquals(state.filterDepth, merged.filterDepth)
                for (sys in syscallSample) {
                    assertEquals(state.effectiveAction(sys), merged.effectiveAction(sys))
                }
            }
        }
    }

    @Test
    fun `withAppliedFilter gives incoming filter precedence on equal-rank errno ties`() {
        val enosys = SeccompAction.ACT_ERRNO(NativeConstants.ENOSYS)
        val eperm = SeccompAction.ACT_ERRNO(NativeConstants.EPERM)
        val enosysFilter = PolicyDefinition<PolicyScope.ProcessWideSafe>(
            defaultAction = enosys,
            syscallActions = mapOf(Syscall.IO_URING_SETUP to enosys),
        )
        val epermFilter = PolicyDefinition<PolicyScope.ProcessWideSafe>(
            defaultAction = eperm,
            syscallActions = mapOf(Syscall.IO_URING_SETUP to eperm),
        )

        val enosysThenEperm = ContainerState().withAppliedFilter(enosysFilter).withAppliedFilter(epermFilter)
        assertEquals(eperm, enosysThenEperm.defaultAction)
        assertEquals(eperm, enosysThenEperm.effectiveAction(Syscall.IO_URING_SETUP))

        val epermThenEnosys = ContainerState().withAppliedFilter(epermFilter).withAppliedFilter(enosysFilter)
        assertEquals(enosys, epermThenEnosys.defaultAction)
        assertEquals(enosys, epermThenEnosys.effectiveAction(Syscall.IO_URING_SETUP))
    }

    @ParameterizedTest(name = "SupervisorNotification[{0} x {1}]")
    @MethodSource("supervisorMatrix")
    internal fun `SupervisorNotificationRouter evaluates full kind x verdict matrix`(
        kind: SupervisedKind,
        verdict: JvmVerdict,
    ) {
        val route = SupervisorNotificationRouter.evaluateJvm(kind, verdict)
        when (verdict) {
            is JvmVerdict.Deny -> {
                val abort = assertIs<SupervisorRoute.Abort>(route)
                assertEquals(verdict.errorNr, abort.errno)
            }
            is JvmVerdict.InjectFd -> when (kind) {
                is SupervisedKind.Open,
                is SupervisedKind.Connect,
                -> assertEquals(SupervisorRoute.InjectFd, route)
                is SupervisedKind.Accept -> assertEquals(SupervisorRoute.Continue, route)
                is SupervisedKind.Exec,
                is SupervisedKind.Spawn,
                is SupervisedKind.Unknown,
                -> assertIs<SupervisorRoute.Abort>(route)
            }
            is JvmVerdict.Allow -> when (kind) {
                is SupervisedKind.Open,
                is SupervisedKind.Connect,
                -> assertEquals(SupervisorRoute.InjectFd, route)
                is SupervisedKind.Accept,
                is SupervisedKind.Spawn,
                -> assertEquals(SupervisorRoute.Continue, route)
                is SupervisedKind.Exec -> assertEquals(SupervisorRoute.Abort(NativeConstants.EPERM, "exec supervision unsupported via USER_NOTIF"), route)
                is SupervisedKind.Unknown -> assertIs<SupervisorRoute.Abort>(route)
            }
        }
    }

    @Test
    fun `SupervisorNotificationRouter fails closed on unknown wire verdicts`() {
        runBlocking<Unit> {
            checkAll(100, Arb.element(-99, -1, 3, 42, Int.MAX_VALUE)) { raw ->
                assertIs<JvmVerdictParse.Unknown>(SupervisorNotificationRouter.decodeJvmVerdict(raw, 0))
                val parsed = SupervisorNotificationRouter.parseJvmVerdict(raw, 0)
                assertEquals(JvmVerdict.Deny(NativeConstants.EPERM), parsed)
            }
        }
    }

    companion object {
        @JvmStatic
        fun supervisorMatrix(): Stream<Arguments> {
            val kinds = listOf(
                SupervisedKind.Open,
                SupervisedKind.Connect,
                SupervisedKind.Accept,
                SupervisedKind.Exec,
                SupervisedKind.Spawn,
                SupervisedKind.Unknown,
            )
            val verdicts = listOf(
                JvmVerdict.Deny(NativeConstants.EACCES),
                JvmVerdict.Allow,
                JvmVerdict.InjectFd,
            )
            return kinds.flatMap { k -> verdicts.map { v -> Arguments.of(k, v) } }.stream()
        }
    }
}
