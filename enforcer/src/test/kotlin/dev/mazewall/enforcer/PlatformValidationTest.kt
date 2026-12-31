package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.SeccompMode
import dev.mazewall.enforcer.api.YamaPtraceScope
import dev.mazewall.enforcer.diagnostics.validateLinuxAndNotVirtual
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import kotlin.test.assertFailsWith

class PlatformValidationTest {
    @AfterEach
    fun tearDown() {
        Platform.resetToDefault()
    }

    @Test
    fun `test validateLinuxAndNotVirtual throws on non-Linux`() {
        val mockProvider = object : PlatformProvider {
            override fun getOsName(): String = "macOS"

            override fun getOsVersion(): String = "14.0"

            override fun getOsArch(): String = "aarch64"

            override fun hasKernelSeccompSupport(): Boolean = false

            override fun getSeccompMode(): SeccompMode = SeccompMode.Disabled

            override fun checkSeccompSanity(): SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> = SyscallResult.Error(38, -1)

            override fun isNoNewPrivsEnabled(): Boolean = false

            override fun getYamaPtraceScope(): YamaPtraceScope = YamaPtraceScope.Unavailable

            override fun getLandlockAbiVersion(): Int = 0

            override fun probeSeccompTsync(): Boolean = false

            override fun probeSeccompUserNotif(): Boolean = false

            override fun probeCetSupported(): Boolean = false

            override fun isContainer(): Boolean = false
        }

        Platform.setProvider(mockProvider)
        assertFailsWith<dev.mazewall.enforcer.api.UnsupportedPlatformException> {
            validateLinuxAndNotVirtual()
        }
    }
}
