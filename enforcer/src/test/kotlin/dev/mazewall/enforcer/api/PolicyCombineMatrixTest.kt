package dev.mazewall.enforcer.api

import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PolicyCombineMatrixTest {
    data class ActionPairCase(
        val first: SeccompAction,
        val second: SeccompAction,
    ) {
        override fun toString(): String = "$first x $second"
    }

    data class LandlockIoUringCase(
        val firstLandlock: Boolean,
        val secondLandlock: Boolean,
        val firstBlocksOpen: Boolean,
        val secondAllowUring: Boolean,
    ) {
        override fun toString(): String = "ll1=$firstLandlock, ll2=$secondLandlock, blockOpen=$firstBlocksOpen, allowUring=$secondAllowUring"
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("allActionPairs")
    fun `8x8 SeccompAction dominance matrix holds for explicit syscall and default actions`(case: ActionPairCase) {
        val expected =
            if (case.first.restrictivenessRank() >= case.second.restrictivenessRank()) {
                case.first
            } else {
                case.second
            }
        assertEquals(expected, case.first.stricter(case.second))

        val p1 = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.GETPID to case.first))
        val p2 = PolicyDefinition<PolicyScope.ThreadLocalOnly>(syscallActions = mapOf(Syscall.GETPID to case.second))
        val combined = PolicyDefinition.combine(p1, p2)
        assertEquals(expected, combined.syscallActions[Syscall.GETPID])

        val d1 = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = case.first)
        val d2 = PolicyDefinition<PolicyScope.ThreadLocalOnly>(defaultAction = case.second)
        val combinedDefault = PolicyDefinition.combine(d1, d2)
        assertEquals(expected, combinedDefault.defaultAction)
        assertTrue(combinedDefault.defaultAction.restrictivenessRank() >= case.first.restrictivenessRank())
        assertTrue(combinedDefault.defaultAction.restrictivenessRank() >= case.second.restrictivenessRank())
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("landlockAndIoUringCombinations")
    fun `4-axis Landlock and io_uring composition matrix preserves fail-closed invariants`(case: LandlockIoUringCase) {
        val pathA = SandboxedPath.of("/tmp/a", allowNonExistent = true)
        val pathShared = SandboxedPath.of("/tmp/shared", allowNonExistent = true)
        val pathB = SandboxedPath.of("/tmp/b", allowNonExistent = true)
        val firstReads = if (case.firstLandlock) setOf(pathA, pathShared) else emptySet()
        val secondReads = if (case.secondLandlock) setOf(pathShared, pathB) else emptySet()
        val firstSyscalls =
            if (case.firstBlocksOpen) {
                mapOf(Syscall.OPENAT to SeccompAction.ACT_ERRNO())
            } else {
                emptyMap()
            }
        val secondSyscalls =
            if (case.secondAllowUring) {
                mapOf(Syscall.IO_URING_SETUP to SeccompAction.ACT_ALLOW)
            } else {
                mapOf(Syscall.IO_URING_SETUP to SeccompAction.ACT_ERRNO())
            }

        val p1 =
            PolicyDefinition<PolicyScope.ThreadLocalOnly>().copyExtended(
                defaultAction = SeccompAction.ACT_ALLOW,
                syscallActions = firstSyscalls,
                allowedFsReadPaths = firstReads,
                enforceFilesystemLandlock = case.firstLandlock,
                allowedFsExecutePaths = if (case.firstLandlock) setOf(pathShared) else emptySet(),
                tcpConnectPolicy = if (case.firstBlocksOpen) TcpPortPolicy.allow(443) else TcpPortPolicy.Unrestricted,
            )
        val p2 =
            PolicyDefinition<PolicyScope.ThreadLocalOnly>().copyExtended(
                defaultAction = SeccompAction.ACT_ALLOW,
                syscallActions = secondSyscalls,
                allowedFsReadPaths = secondReads,
                enforceFilesystemLandlock = case.secondLandlock,
                allowedFsExecutePaths = if (case.secondLandlock) setOf(pathB) else emptySet(),
                tcpConnectPolicy = if (case.secondAllowUring) TcpPortPolicy.allow(80) else TcpPortPolicy.Unrestricted,
            )

        val combined = PolicyDefinition.combine(p1, p2)
        val anyFsLandlock = case.firstLandlock || case.secondLandlock
        assertEquals(anyFsLandlock, combined.enforceFilesystemLandlock)
        assertEquals(anyFsLandlock || case.firstBlocksOpen || case.secondAllowUring, combined.enforceLandlock)

        assertEquals(
            expectedCombinedPaths(case.firstLandlock, case.secondLandlock, firstReads, secondReads, setOf(pathShared)),
            combined.allowedFsReadPaths,
        )
        assertEquals(
            expectedCombinedPaths(case.firstLandlock, case.secondLandlock, setOf(pathShared), setOf(pathB), emptySet()),
            combined.allowedFsExecutePaths,
        )
        assertEquals(expectedTcpConnect(case), combined.tcpConnectPolicy)

        if (anyFsLandlock && !case.firstBlocksOpen) {
            assertEquals(SeccompAction.ACT_ALLOW, combined.syscallActions[Syscall.OPENAT])
        }
        if (case.firstBlocksOpen) {
            assertEquals(SeccompAction.ACT_ERRNO(), combined.syscallActions[Syscall.OPENAT])
            assertEquals(SeccompAction.ACT_ERRNO(), combined.syscallActions[Syscall.IO_URING_SETUP])
        }
    }

    private fun expectedCombinedPaths(
        firstEnabled: Boolean,
        secondEnabled: Boolean,
        first: Set<SandboxedPath>,
        second: Set<SandboxedPath>,
        intersection: Set<SandboxedPath>,
    ): Set<SandboxedPath> =
        when {
            firstEnabled && secondEnabled -> intersection
            firstEnabled -> first
            secondEnabled -> second
            else -> emptySet()
        }

    private fun expectedTcpConnect(case: LandlockIoUringCase): TcpPortPolicy =
        when {
            case.firstBlocksOpen && case.secondAllowUring -> TcpPortPolicy.DENY_ALL
            case.firstBlocksOpen -> TcpPortPolicy.allow(443)
            case.secondAllowUring -> TcpPortPolicy.allow(80)
            else -> TcpPortPolicy.Unrestricted
        }

    companion object {
        @JvmStatic
        fun allActionPairs(): Stream<ActionPairCase> {
            val actions =
                listOf(
                    SeccompAction.ACT_KILL_PROCESS,
                    SeccompAction.ACT_KILL_THREAD,
                    SeccompAction.ACT_TRAP,
                    SeccompAction.ACT_ERRNO(),
                    SeccompAction.ACT_NOTIFY,
                    SeccompAction.ACT_TRACE(7),
                    SeccompAction.ACT_LOG,
                    SeccompAction.ACT_ALLOW,
                )
            return actions.stream().flatMap { a ->
                actions.stream().map { b -> ActionPairCase(a, b) }
            }
        }

        @JvmStatic
        fun landlockAndIoUringCombinations(): Stream<LandlockIoUringCase> {
            val flags = listOf(false, true)
            return flags.stream().flatMap { ll1 ->
                flags.stream().flatMap { ll2 ->
                    flags.stream().flatMap { blockOpen ->
                        flags.stream().map { allowUring ->
                            LandlockIoUringCase(ll1, ll2, blockOpen, allowUring)
                        }
                    }
                }
            }
        }
    }
}
