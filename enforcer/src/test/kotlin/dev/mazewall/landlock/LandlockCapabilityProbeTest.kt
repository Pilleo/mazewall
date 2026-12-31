package dev.mazewall.landlock

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

internal class LandlockCapabilityProbeTest {
    @Test fun `classifies supported abi`() = assertEquals(LandlockCapabilityProbe.Outcome.Supported(1), LandlockCapabilityProbe.classify(LinuxNative.SyscallResult.Success(1L)))

    @Test fun `classifies missing kernel support`() =
        assertEquals(LandlockCapabilityProbe.Outcome.Unsupported, LandlockCapabilityProbe.classify(LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState>(NativeConstants.ENOSYS, -1)))

    @Test fun `preserves permission rejection`() {
        assertIs<LandlockCapabilityProbe.Outcome.Rejected>(
            LandlockCapabilityProbe.classify(
                LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState>(NativeConstants.EPERM, -1),
            ),
        )
    }

    enum class RequestedFeature(
        val throwsBelowAbi: Int,
        val syscallActions: Map<Syscall, SeccompAction>,
    ) {
        BASELINE(0, emptyMap()),
        REFER_RENAME(2, mapOf(Syscall.RENAME to SeccompAction.ACT_ALLOW)),
        TRUNCATE_V3(3, mapOf(Syscall.TRUNCATE to SeccompAction.ACT_ALLOW)),
        IOCTL_V5(5, mapOf(Syscall.IOCTL to SeccompAction.ACT_ALLOW)),
        NET_BIND_BLOCKED(0, mapOf(Syscall.BIND to SeccompAction.ACT_ERRNO())),
    }

    data class AbiFeatureCase(
        val abi: Int,
        val feature: RequestedFeature,
        val processWide: Boolean,
    ) {
        override fun toString(): String = "abi=$abi, feature=$feature, processWide=$processWide"
    }

    data class ProbeResultCase(
        val label: String,
        val result: LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState>,
        val expected: KernelCapability<Int>,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("probeResultMatrix")
    fun `classifyCapability distinguishes supported version missing kernel and permission rejection`(case: ProbeResultCase) {
        assertEquals(case.expected, LandlockCapabilityProbe.classifyCapability(case.result))
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("abiFeatureMatrix")
    fun `combinatorial ABI 0-to-6 x requested feature x processWide validates gating and access masks`(case: AbiFeatureCase) {
        val policy =
            PolicyDefinition<PolicyScope.ThreadLocalOnly>(
                defaultAction = SeccompAction.ACT_ERRNO(),
                syscallActions = case.feature.syscallActions,
                enforceLandlock = case.processWide,
            )
        val netMask = Landlock.getNetAccessMask(case.abi, policy)
        if (case.abi < 4) {
            assertEquals(0L, netMask)
        } else if (case.feature == RequestedFeature.NET_BIND_BLOCKED) {
            assertEquals(true, (netMask and Landlock.LANDLOCK_ACCESS_NET_BIND_TCP) != 0L)
        }

        val expectUnsupported = case.feature.throwsBelowAbi > 0 && case.abi < case.feature.throwsBelowAbi
        if (expectUnsupported) {
            assertFailsWith<UnsupportedOperationException> {
                Landlock.getAccessMask(case.abi, policy, Platform.FallbackBehavior.FAIL)
            }
            for (bypassFallback in Platform.FallbackBehavior.entries.filter { it != Platform.FallbackBehavior.FAIL }) {
                Landlock.getAccessMask(case.abi, policy, bypassFallback)
            }
        } else {
            val mask = Landlock.getAccessMask(case.abi, policy, Platform.FallbackBehavior.FAIL)
            assertEquals(case.abi >= 2, (mask and Landlock.LANDLOCK_ACCESS_FS_REFER) != 0L)
            assertEquals(case.abi >= 3, (mask and Landlock.LANDLOCK_ACCESS_FS_TRUNCATE) != 0L)
            assertEquals(case.abi >= 5, (mask and Landlock.LANDLOCK_ACCESS_FS_IOCTL_DEV) != 0L)
        }
    }

    companion object {
        @JvmStatic
        fun probeResultMatrix(): Stream<ProbeResultCase> =
            Stream.of(
                ProbeResultCase("abi 0 -> unsupported", LinuxNative.SyscallResult.Success(0L), KernelCapability.Unsupported),
                ProbeResultCase("abi -1 -> unsupported", LinuxNative.SyscallResult.Success(-1L), KernelCapability.Unsupported),
                ProbeResultCase("abi 1 -> available", LinuxNative.SyscallResult.Success(1L), KernelCapability.Available(1)),
                ProbeResultCase("abi 5 -> available", LinuxNative.SyscallResult.Success(5L), KernelCapability.Available(5)),
                ProbeResultCase(
                    "ENOSYS -> unsupported",
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOSYS, -1L),
                    KernelCapability.Unsupported,
                ),
                ProbeResultCase(
                    "EOPNOTSUPP -> unsupported",
                    LinuxNative.SyscallResult.Error(NativeConstants.EOPNOTSUPP, -1L),
                    KernelCapability.Unsupported,
                ),
                ProbeResultCase(
                    "EPERM -> rejected",
                    LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L),
                    KernelCapability.Rejected(NativeConstants.EPERM),
                ),
                ProbeResultCase(
                    "EACCES -> rejected",
                    LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L),
                    KernelCapability.Rejected(NativeConstants.EACCES),
                ),
            )

        @JvmStatic
        fun abiFeatureMatrix(): Stream<AbiFeatureCase> =
            (0..6)
                .flatMap { abi ->
                RequestedFeature.entries.flatMap { feature ->
                    listOf(false, true).map { processWide ->
                        AbiFeatureCase(abi, feature, processWide)
                    }
                }
            }.stream()
    }
}
