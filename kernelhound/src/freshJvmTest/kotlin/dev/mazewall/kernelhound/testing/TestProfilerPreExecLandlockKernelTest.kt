@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PlatformProvider
import dev.mazewall.enforcer.api.SeccompMode
import dev.mazewall.enforcer.api.YamaPtraceScope
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMain
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.subprocess.ChildStdio
import dev.mazewall.platform.subprocess.InheritedChildLaunchSpec
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

@NeedsFreshJvm
class TestProfilerPreExecLandlockKernelTest : BaseIntegrationTest() {
    @Test
    fun `pre-exec Landlock ABI v1 seam boots TestSupervisorDaemonMain --fd3 and runs live assertIoBoundary`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "abiV1Body")
    }

    @Test
    fun `pre-exec Landlock ABI v4 seam boots TestSupervisorDaemonMain --fd3 and runs live assertIoBoundary`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "abiV4Body")
    }

    @Test
    fun `unconfined TestSupervisorDaemonMain --fd3 spawn fails closed without emitting ready sentinel`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "spoofResistanceBody")
    }

    @Test
    fun `live TestSupervisorDaemonMain daemon runs hardened with zero temp socket dirs`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "daemonStatusWitnessBody")
    }

    fun abiV1Body() {
        runWithSimulatedLandlockAbi(abi = 1)
    }

    fun abiV4Body() {
        runWithSimulatedLandlockAbi(abi = 4)
    }

    fun spoofResistanceBody() {
        val native = LinuxNative.snapshot()
        val spec =
            JvmChildSpec(
                mainClass = TestSupervisorDaemonMain::class.java.name,
                mainArgs = listOf(TestSupervisorDaemonMain.FD3_FLAG),
                maxHeap = "64m",
                javaAgents = JavaAgentSelection.None,
                extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + "-XX:-UseContainerSupport",
            )
        val cmd = JvmChildProcess.commandLine(spec)
        val handle =
            InheritedFdChildProcess.spawnStream(
                engine = native,
                poller = SubprocessEpollPoller.shared(),
                spec =
                    InheritedChildLaunchSpec(
                        executablePath = cmd.first(),
                        argv = cmd,
                        envp = listOf("PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"),
                        workingDir = "/",
                        stdout = ChildStdio.Pipe,
                        stderr = ChildStdio.DevNull,
                    ),
            )
        try {
            val output = handle.stdoutStream?.use { it.readAllBytes().toString(Charsets.UTF_8) }.orEmpty()
            val exitCode = handle.awaitExit()
            assertTrue(exitCode != 0, "Expected unconfined TestSupervisorDaemonMain to exit non-zero, got $exitCode (stdout=$output)")
            assertFalse(
                output.contains(TestSupervisorDaemonMain.DAEMON_READY_SENTINEL),
                "Unconfined TestSupervisorDaemonMain must not emit ${TestSupervisorDaemonMain.DAEMON_READY_SENTINEL}",
            )
        } finally {
            handle.close()
        }
    }

    fun daemonStatusWitnessBody() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("daemon-status-witness")
                .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                .orphanWindow(Duration.ZERO)
                .build()
        try {
            KernelHound.assertIoBoundary(spec) {
                assertEquals(42, 40 + 2)
            }
            val tmpDirs =
                Files.list(Path.of("/tmp")).use { entries ->
                    entries
                        .filter { it.fileName?.toString()?.startsWith("mazewall-test-prof-") == true }
                        .map { it.toString() }
                        .toList()
                }
            assertTrue(tmpDirs.isEmpty(), "Expected zero /tmp/mazewall-test-prof-* dirs, found: $tmpDirs")

            val myPid = ProcessHandle.current().pid()
            val daemonStatus =
                ProcessHandle
                    .current()
                    .children()
                    .map { proc -> Files.readString(Path.of("/proc/${proc.pid()}/status")) }
                    .filter { status -> parseStatusInt(status, "Seccomp") == 2 }
                    .findFirst()
                    .orElseThrow {
                        val children =
                            ProcessHandle
                                .current()
                                .children()
                                .map { it.pid() }
                                .toList()
                        AssertionError("Could not locate live TestSupervisorDaemonMain --fd3 daemon child of pid=$myPid (children=$children)")
                    }

            val noNewPrivs = parseStatusInt(daemonStatus, "NoNewPrivs")
            val seccomp = parseStatusInt(daemonStatus, "Seccomp")
            val seccompFilters = parseStatusInt(daemonStatus, "Seccomp_filters")
            assertEquals(1, noNewPrivs, "Daemon NoNewPrivs must be 1:\n$daemonStatus")
            assertEquals(2, seccomp, "Daemon Seccomp mode must be 2 (filter):\n$daemonStatus")
            assertTrue(seccompFilters >= 1, "Daemon Seccomp_filters must be >= 1:\n$daemonStatus")
        } finally {
            KernelHound.shutdown()
        }
    }

    private fun runWithSimulatedLandlockAbi(abi: Int) {
        val original =
            try {
                // Restore not exposed publicly on Platform; isolated JVM exits immediately after this method.
                Platform.setProvider(FixedAbiPlatformProvider(abi))
                val spec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("landlock-abi-v$abi-seam")
                        .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                        .orphanWindow(Duration.ZERO)
                        .build()
                KernelHound.assertIoBoundary(spec) {
                    val sum = (1..10).sum()
                    assertEquals(55, sum)
                }
                true
            } finally {
                KernelHound.shutdown()
            }
        assertTrue(original)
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

    private class FixedAbiPlatformProvider(
        private val abi: Int,
    ) : PlatformProvider {
        override fun getOsName(): String = "Linux"

        override fun getOsVersion(): String = if (abi == 1) "5.13.0" else "6.8.0"

        override fun getOsArch(): String = "amd64"

        override fun hasKernelSeccompSupport(): Boolean = true

        override fun getSeccompMode(): SeccompMode = SeccompMode.Disabled

        override fun checkSeccompSanity(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, rawValue = -1L)

        override fun isNoNewPrivsEnabled(): Boolean = false

        override fun getYamaPtraceScope(): YamaPtraceScope = YamaPtraceScope.Restricted

        override fun getLandlockAbiVersion(): Int = abi

        override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(abi)

        override fun probeSeccompTsync(): Boolean = true

        override fun probeSeccompUserNotif(): Boolean = true

        override fun probeCetSupported(): Boolean = false

        override fun isContainer(): Boolean = false
    }
}
