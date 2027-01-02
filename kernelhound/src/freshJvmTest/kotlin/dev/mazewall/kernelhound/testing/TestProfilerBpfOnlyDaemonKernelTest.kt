@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.SeccompMode
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.YamaPtraceScope
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain
import dev.mazewall.kernelhound.internal.testing.TestSupervisorLauncher
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.NativeArg
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

@NeedsFreshJvm
class TestProfilerBpfOnlyDaemonKernelTest : BaseIntegrationTest() {
    @Test
    fun `bpf-only daemon launches hardened with TSYNC seccomp and no temp dirs`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "bpfOnlyDaemonLaunchBody")
    }

    @Test
    fun `default fails closed without Landlock while opt-in property runs full live KernelHound`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "optInLiveTestProfilerBody")
    }

    @Test
    fun `simulated LandlockUnavailable abi 0 fails closed by default and allows opt-in bpf-only daemon`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "simulatedLandlockUnavailableBody")
    }

    fun simulatedLandlockUnavailableBody() {
        // Restore not exposed publicly on Platform; isolated JVM exits immediately after this method.
        Platform.setProvider(FixedAbiZeroPlatformProvider())
        val defaultProbe =
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 0,
                hasAddChdirNp = true,
                allowBpfOnlyWithoutLandlock = false,
            )
        assertTrue(
            defaultProbe is TestProfilerRuntime.SupportProbeResult.Unsupported &&
                defaultProbe.featureMessage.contains(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP),
            "Expected fail-closed Unsupported mentioning ${TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP}, got: $defaultProbe",
        )
        val optInProbe =
            TestProfilerRuntime.probeSupport(
                isLinux = true,
                userNotifSupported = true,
                tsyncSupported = true,
                landlockAbi = 0,
                hasAddChdirNp = true,
                allowBpfOnlyWithoutLandlock = true,
            )
        assertEquals(
            TestProfilerRuntime.SupportProbeResult.Supported(TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY),
            optInProbe,
            "Expected SECCOMP_BPF_ONLY when opt-in is enabled with Landlock ABI 0",
        )

        val native = LinuxNative.snapshot()
        assertThrows(RuntimeException::class.java) {
            TestSupervisorLauncher
                .launch(
                    native,
                    TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK,
                ).retire()
        }

        val supervisor =
            TestSupervisorLauncher.launch(
                native,
                TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY,
            )
        try {
            val daemonPid = supervisor.daemonPidOrNull()
            assertNotNull(daemonPid, "Expected live daemon PID for opt-in BPF-only supervisor under simulated abi=0")
            val status = Files.readString(Path.of("/proc/$daemonPid/status"))
            assertEquals(1, parseStatusInt(status, "NoNewPrivs"), "Daemon NoNewPrivs must be 1:\n$status")
            assertEquals(2, parseStatusInt(status, "Seccomp"), "Daemon Seccomp mode must be 2:\n$status")
            assertTrue(parseStatusInt(status, "Seccomp_filters") >= 1, "Daemon Seccomp_filters must be >= 1:\n$status")
        } finally {
            supervisor.retire()
        }
    }

    fun bpfOnlyDaemonLaunchBody() {
        val preExistingDirs = listTempSocketDirs()
        val native = LinuxNative.snapshot()
        val supervisor =
            TestSupervisorLauncher.launch(
                native,
                TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY,
            )
        try {
            val daemonPid = supervisor.daemonPidOrNull()
            assertNotNull(daemonPid, "Expected live daemon PID for BPF-only supervisor")
            val status = Files.readString(Path.of("/proc/$daemonPid/status"))
            assertEquals(1, parseStatusInt(status, "NoNewPrivs"), "Daemon NoNewPrivs must be 1:\n$status")
            assertEquals(2, parseStatusInt(status, "Seccomp"), "Daemon Seccomp mode must be 2:\n$status")
            assertTrue(parseStatusInt(status, "Seccomp_filters") >= 1, "Daemon Seccomp_filters must be >= 1:\n$status")
            assertNoNewTempSocketDirs(preExistingDirs)
        } finally {
            supervisor.retire()
        }
    }

    fun optInLiveTestProfilerBody() {
        val preExistingDirs = listTempSocketDirs()
        val prev = System.getProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
        val hasLandlock = probeLandlockAbi() >= 1
        try {
            System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            if (!hasLandlock) {
                assertFalse(
                    KernelHound.isUserNotifSupported(),
                    "KernelHound must stay unsupported without Landlock when opt-in property is unset",
                )
                val spec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("default-fail-closed-no-landlock")
                        .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                        .orphanWindow(Duration.ZERO)
                        .build()
                assertThrows(UnsupportedKernelFeatureException::class.java) {
                    KernelHound.assertIoBoundary(spec) {
                        assertEquals(2, 1 + 1)
                    }
                }
            }

            System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, "true")
            assertTrue(
                KernelHound.isUserNotifSupported(),
                "KernelHound must be supported with opt-in property enabled on USER_NOTIF+TSYNC kernel",
            )

            val tempFile = Files.createTempFile("mazewall-bpf-only-probe-", ".tmp")
            try {
                val diskSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("bpf-only-disk-write-check")
                        .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                        .orphanWindow(Duration.ZERO)
                        .build()
                val err =
                    assertThrows(MazewallAssertionError::class.java) {
                        KernelHound.assertIoBoundary(diskSpec) {
                            Files.writeString(tempFile, "probe")
                        }
                    }
                assertTrue(
                    err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                    "Expected FORBID_DISK_IO violation, got: ${err.violations}",
                )

                val fault =
                    SyscallFault
                        .builder()
                        .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(), StackFrameFilter.Matching.of("dev.mazewall.kernelhound.testing")))
                        .errno(FaultErrno.Standard.EIO)
                        .maxInjections(1)
                        .requireMatched(true)
                        .build()
                val faultErr =
                    assertThrows(IOException::class.java) {
                        KernelHound.withFault(fault) {
                            Files.writeString(tempFile, "fault-probe")
                        }
                    }
                assertTrue(
                    faultErr.message.orEmpty().contains("Input/output error") || faultErr.message.orEmpty().contains("I/O error"),
                    "Expected EIO failure message, got: ${faultErr.message}",
                )
            } finally {
                Files.deleteIfExists(tempFile)
            }

            val daemonPid = TestProfilerRuntime.daemonPidOrNull()
            assertNotNull(daemonPid, "Expected live KernelHound daemon PID")
            val cmdlineArgs =
                Files
                    .readString(Path.of("/proc/$daemonPid/cmdline"))
                    .split('\u0000')
                    .filter { it.isNotEmpty() }
            if (hasLandlock) {
                assertFalse(
                    cmdlineArgs.contains(TestSupervisorDaemonMain.BPF_ONLY_NO_LANDLOCK_FLAG),
                    "Daemon must prefer PRE_EXEC_LANDLOCK when Landlock ABI v1+ is present, cmdline=$cmdlineArgs",
                )
            } else {
                assertTrue(
                    cmdlineArgs.contains(TestSupervisorDaemonMain.BPF_ONLY_NO_LANDLOCK_FLAG),
                    "Daemon must pass ${TestSupervisorDaemonMain.BPF_ONLY_NO_LANDLOCK_FLAG} when Landlock is absent, cmdline=$cmdlineArgs",
                )
            }
            val status = Files.readString(Path.of("/proc/$daemonPid/status"))
            assertEquals(1, parseStatusInt(status, "NoNewPrivs"), "Daemon NoNewPrivs must be 1:\n$status")
            assertEquals(2, parseStatusInt(status, "Seccomp"), "Daemon Seccomp mode must be 2:\n$status")
            assertTrue(parseStatusInt(status, "Seccomp_filters") >= 1, "Daemon Seccomp_filters must be >= 1:\n$status")
            assertNoNewTempSocketDirs(preExistingDirs)
        } finally {
            KernelHound.shutdown()
            if (prev == null) {
                System.clearProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP)
            } else {
                System.setProperty(TestProfilerRuntime.ALLOW_BPF_ONLY_DAEMON_PROP, prev)
            }
        }
    }

    private fun probeLandlockAbi(): Int {
        val res =
            LinuxNative.snapshot().raw.syscall(
                NativeConstants.LANDLOCK_CREATE_RULESET_NR,
                NativeArg.NullArg,
                NativeArg.LongArg(0L),
                NativeArg.LongArg(NativeConstants.LANDLOCK_CREATE_RULESET_VERSION),
            )
        return if (res is LinuxNative.SyscallResult.Success) res.value.toInt() else 0
    }

    private fun listTempSocketDirs(): Set<String> =
        Files.list(Path.of("/tmp")).use { entries ->
            entries
                .filter { it.fileName?.toString()?.startsWith("mazewall-test-prof-") == true }
                .map { it.toString() }
                .toList()
                .toSet()
        }

    private fun assertNoNewTempSocketDirs(preExisting: Set<String>) {
        val created = listTempSocketDirs() - preExisting
        assertTrue(created.isEmpty(), "Expected zero new /tmp/mazewall-test-prof-* dirs, found: $created")
    }

    private fun parseStatusInt(
        status: String,
        key: String,
    ): Int =
        status
            .lineSequence()
            .firstOrNull { it.startsWith("$key:") }
            ?.substringAfter(':')
            ?.trim()
            ?.toIntOrNull()
            ?: -1

    private class FixedAbiZeroPlatformProvider : PlatformProvider {
        override fun getOsName(): String = "Linux"

        override fun getOsVersion(): String = "5.10.0"

        override fun getOsArch(): String = "amd64"

        override fun hasKernelSeccompSupport(): Boolean = true

        override fun getSeccompMode(): SeccompMode = SeccompMode.Disabled

        override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, rawValue = -1L)

        override fun isNoNewPrivsEnabled(): Boolean = false

        override fun getYamaPtraceScope(): YamaPtraceScope = YamaPtraceScope.Restricted

        override fun getLandlockAbiVersion(): Int = 0

        override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Unsupported

        override fun probeSeccompTsync(): Boolean = true

        override fun probeSeccompUserNotif(): Boolean = true

        override fun probeCetSupported(): Boolean = false

        override fun isContainer(): Boolean = false
    }
}
