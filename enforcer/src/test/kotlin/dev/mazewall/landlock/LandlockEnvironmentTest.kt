package dev.mazewall.landlock

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.EnumSource
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

/**
 * Pure DI-seam tests over [LandlockEnvironment] verifying OS/ABI/fallback behavior
 * with zero global `LinuxNative.setEngine` or `System.setProperty` mutation.
 */
class LandlockEnvironmentTest {
    @ParameterizedTest(name = "os={0}, abi={1} -> supported={2}")
    @CsvSource(
        "Linux, 5, true",
        "Linux, 1, true",
        "Linux, 0, false",
        "Darwin, 5, false",
        "Windows 11, 5, false",
    )
    fun `isSupported uses injected LandlockEnvironment without global mutation`(
        osName: String,
        abi: Long,
        expected: Boolean,
    ) {
        val mock = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
                a5: NativeArg,
                a6: NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                if (nr == NativeConstants.LANDLOCK_CREATE_RULESET_NR &&
                    a3 is NativeArg.LongArg &&
                    a3.value == NativeConstants.LANDLOCK_CREATE_RULESET_VERSION
                ) {
                    LinuxNative.SyscallResult.Success(abi)
                } else {
                    super.syscall(nr, a1, a2, a3, a4, a5, a6)
                }
        }
        val env = LandlockEnvironment(
            native = mock,
            osName = osName,
            javaHome = null,
            classpath = null,
            modulePath = null,
            fallback = Platform.FallbackBehavior.FAIL,
        )
        assertEquals(expected, Landlock.isSupported(env))
    }

    @ParameterizedTest(name = "fallback={0}")
    @EnumSource(Platform.FallbackBehavior::class)
    fun `handleUnsupportedLandlock respects injected fallback behavior`(fallback: Platform.FallbackBehavior) {
        when (fallback) {
            Platform.FallbackBehavior.FAIL -> {
                assertFailsWith<UnsupportedKernelFeatureException> {
                    Landlock.handleUnsupportedLandlock(fallback)
                }
                assertIs<LandlockApplyResult.Rejected>(Landlock.handleUnsupportedLandlockOutcome(fallback))
            }
            else -> {
                Landlock.handleUnsupportedLandlock(fallback)
                assertIs<LandlockApplyResult.Bypassed>(Landlock.handleUnsupportedLandlockOutcome(fallback))
            }
        }
    }
}
