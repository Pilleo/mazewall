package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PlatformTest {
    @Test
    fun `test Platform support`() {
        val osName = System.getProperty("os.name")
        if (osName.equals("Linux", ignoreCase = true)) {
            // Can't invoke private isSeccompSanityCheckPassing()
            // However, we just need to test that on linux, it can be evaluated without crashing
            assertTrue(Platform.isSupported(), "Platform should be supported on Linux")
        } else {
            assertFalse(Platform.isSupported())
        }
    }

    @Test
    fun `test FallbackBehavior resolution`() {
        val current = Platform.configuredFallback()
        // Default is FAIL
        assertEquals(Platform.FallbackBehavior.FAIL, current)
    }

    @Test
    fun `isArchitectureSupported returns false for unsupported architecture`() {
        assertFalse(Platform.isArchitectureSupported("mips"))
        val mipsProvider = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockOsArch = "mips"
        }
        assertFalse(Platform.isSupported(mipsProvider))
    }

    @Test
    fun `test Platform diagnostics`() {
        val diagnostics = Platform.diagnose()
        assertTrue(diagnostics.osName.isNotEmpty())
        assertTrue(diagnostics.osVersion.isNotEmpty())
        assertTrue(diagnostics.osArch.isNotEmpty())

        val osName = System.getProperty("os.name")
        if (osName.equals("Linux", ignoreCase = true)) {
            assertEquals(true, diagnostics.isLinux)
        } else {
            assertEquals(false, diagnostics.isLinux)
        }

        // Run toString() to cover Diagnostics formatting code paths
        val output = diagnostics.toString()
        assertTrue(output.contains("Mazewall Platform Diagnostics"))
        assertTrue(output.contains("OS Name:"))
        assertTrue(output.contains("Architecture:"))
        assertTrue(output.contains("no_new_privs Enabled:"))
        assertTrue(output.contains("Container Detected:"))
    }

    @Test
    fun `test Platform validations throw on non-Linux mock`() {
        val mockProvider = object : PlatformProvider {
            override fun getOsName(): String = "macOS"

            override fun getOsVersion(): String = "14.0"

            override fun getOsArch(): String = "aarch64"

            override fun hasKernelSeccompSupport(): Boolean = false

            override fun getSeccompMode(): SeccompMode = SeccompMode.Disabled

            override fun checkSeccompSanity(): dev.mazewall.platform.engine.LinuxNative.SyscallResult<Long, dev.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled> =
                dev.mazewall.platform.engine.LinuxNative.SyscallResult
                .Error(38, -1)

            override fun isNoNewPrivsEnabled(): Boolean = false

            override fun getYamaPtraceScope(): YamaPtraceScope = YamaPtraceScope.Unavailable

            override fun getLandlockAbiVersion(): Int = 0

            override fun probeSeccompTsync(): Boolean = false

            override fun probeSeccompUserNotif(): Boolean = false

            override fun probeCetSupported(): Boolean = false

            override fun isContainer(): Boolean = false
        }

        org.junit.jupiter.api.assertThrows<dev.mazewall.enforcer.api.UnsupportedPlatformException> {
            Platform.validateLinux(mockProvider)
        }

        org.junit.jupiter.api.assertThrows<dev.mazewall.enforcer.api.UnsupportedPlatformException> {
            Platform.validateSupported(mockProvider)
        }
    }

    @Test
    fun `featureMatrix cetSupported comes from provider probeCetSupported`() {
        val mockProviderWithCet = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockCetSupported = true
        }
        val mockProviderWithoutCet = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockCetSupported = false
        }

        val matrixWithCet = Platform.featureMatrix(mockProviderWithCet)
        assertTrue(matrixWithCet.cetSupported)

        val matrixWithoutCet = Platform.featureMatrix(mockProviderWithoutCet)
        assertFalse(matrixWithoutCet.cetSupported)
    }

    @Test
    fun `InstallationAssessor respects cetSupported from featureMatrix`() {
        val mockProvider = MockPlatformProvider().apply {
            mockOsName = "Linux"
            mockKernelSeccompSupport = true
            mockSeccompSanityCheckResult = LinuxNative.SyscallResult.Error(22, -1L)
            mockCetSupported = false
        }

        val policy = PolicyDefinition<PolicyScope.ThreadLocalOnly>(
            lockIntelCet = true,
        )

        val assessment =
            InstallationAssessor.assess(
                policy,
                processWide = false,
                provider = mockProvider,
                fallback = Platform.FallbackBehavior.FAIL,
            )
        assertTrue(assessment.blockedStages.contains(InstallationStage.INTEL_CET))
        assertTrue(assessment.blockingReasons.any { it.contains("Intel CET") })
    }
}
