package dev.mazewall.landlock

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.SeccompMode
import dev.mazewall.enforcer.api.YamaPtraceScope
import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LandlockExceptionSafetyTest {
    @AfterEach
    fun tearDown() {
        LinuxNative.resetToDefault()
        Platform.resetToDefault()
    }

    internal object MockPlatformProvider : PlatformProvider {
        override fun getOsName(): String = "Linux"

        override fun getOsVersion(): String = "5.15.0"

        override fun getOsArch(): String = "amd64"

        override fun hasKernelSeccompSupport(): Boolean = true

        override fun getSeccompMode(): SeccompMode = SeccompMode.Disabled

        override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(22, -1)

        override fun isNoNewPrivsEnabled(): Boolean = false

        override fun getYamaPtraceScope(): YamaPtraceScope = YamaPtraceScope.Classic

        override fun getLandlockAbiVersion(): Int = 5

        override fun probeSeccompTsync(): Boolean = true

        override fun probeSeccompUserNotif(): Boolean = true

        override fun probeCetSupported(): Boolean = false

        override fun isContainer(): Boolean = false
    }

    @Test
    fun `testLandlockSessionFailedStateWithThrowable`() {
        Platform.setProvider(MockPlatformProvider)
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                // Throw an Error (not an Exception) to see if it's caught
                throw NoSuchMethodError("Simulated native error")
            }
        }
        LinuxNative.setEngine(mockEngine)

        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
            .definition,
        )
        assertFailsWith<NoSuchMethodError> {
            session.applyRuleset()
        }
        // If the bug is present, state will NOT be Failed
        assertTrue(session.state is LandlockState.Failed, "State should be Failed, but was ${session.state}")
    }

    @Test
    fun `tryApplyRuleset records Failed and rethrows fatal Error`() {
        Platform.setProvider(MockPlatformProvider)
        val mockEngine = object : MockNativeEngine() {
            override fun syscall(
                nr: Long,
                a1: dev.mazewall.platform.syscall.NativeArg,
                a2: dev.mazewall.platform.syscall.NativeArg,
                a3: dev.mazewall.platform.syscall.NativeArg,
                a4: dev.mazewall.platform.syscall.NativeArg,
                a5: dev.mazewall.platform.syscall.NativeArg,
                a6: dev.mazewall.platform.syscall.NativeArg,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw NoSuchMethodError("Simulated fatal native error")
        }
        LinuxNative.setEngine(mockEngine)

        val session = LandlockSession(
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
            .definition,
        )
        assertFailsWith<NoSuchMethodError> {
            session.tryApplyRuleset()
        }
        assertTrue(session.state is LandlockState.Failed, "State should be Failed, but was ${session.state}")
    }
}
