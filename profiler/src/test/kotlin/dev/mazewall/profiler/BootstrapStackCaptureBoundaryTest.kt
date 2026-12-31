package dev.mazewall.profiler

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.api.EbpfCapability
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfilerRuntime
import dev.mazewall.profiler.api.ProfilerService
import dev.mazewall.profiler.api.ProfilerTest
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.ProfilerBypassPaths
import dev.mazewall.profiler.internal.ProfilerDaemonManager
import dev.mazewall.profiler.internal.engine.ProfilerInstallerInterface
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class BootstrapStackCaptureBoundaryTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `rejects appended bootclasspath directory outside bypass roots when synchronous stack capture is enabled`() {
        val bootExtra = Files.createDirectory(tempDir.resolve("boot-extra")).toRealPath()
        val daemonInvocations = AtomicInteger(0)
        val installer = NoOpInstaller()
        val runtime =
            ProfilerRuntime(
                daemonManager = {
                    daemonInvocations.incrementAndGet()
                    error("daemonManager must not be invoked when pre-install stack-capture boundary rejects")
                },
                installer = installer,
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:$bootExtra") },
                loaderBypassRoots = { ProfilerBypassPaths.safePaths },
            )

        val failure =
            assertFailsWith<UnsupportedOperationException> {
                ProfilerService(runtime).openSession(captureStackTraces = true)
            }

        assertEquals(0, daemonInvocations.get(), "Daemon must not spawn before boundary validation fails")
        assertEquals(0, installer.installCalls.get(), "Installer must not run when boundary validation fails")
        assertTrue(failure.message!!.contains(bootExtra.toString()))
        assertTrue(failure.message!!.contains("captureStackTraces = false"))
    }

    @Test
    fun `rejects colon-separated Xbootclasspath entry containing unsupported directory alongside valid jar`() {
        val bootJar = createEmptyZip(tempDir.resolve("boot.jar")).toRealPath()
        val badDir = Files.createDirectory(tempDir.resolve("boot-bad")).toRealPath()
        val daemonInvocations = AtomicInteger(0)
        val runtime =
            ProfilerRuntime(
                daemonManager = {
                    daemonInvocations.incrementAndGet()
                    error("daemonManager must not be invoked")
                },
                installer = NoOpInstaller(),
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:$bootJar${File.pathSeparator}$badDir") },
                loaderBypassRoots = { listOf(tempDir.resolve("other-root").let(Files::createDirectories).toRealPath()) },
            )

        val failure =
            assertFailsWith<UnsupportedOperationException> {
                ProfilerService(runtime).openSession(captureStackTraces = true)
            }

        assertEquals(0, daemonInvocations.get())
        assertTrue(failure.message!!.contains(badDir.toString()))
    }

    @Test
    fun `allows appended bootclasspath directory when captureStackTraces is false`() {
        val bootExtra = Files.createDirectory(tempDir.resolve("boot-disabled")).toRealPath()
        val manager =
            ProfilerDaemonManager(
                MockNativeEngine(),
                ProfilerTest.MockSocketManager(),
                ProfilerTest.MockProcessLauncher(),
            )
        val runtime =
            ProfilerRuntime(
                daemonManager = { manager },
                installer = NoOpInstaller(),
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:$bootExtra") },
                loaderBypassRoots = { emptyList() },
            )

        val service = ProfilerService(runtime)
        val session = service.openSession(captureStackTraces = false)
        kotlin.test.assertNotNull(session)
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.retire()
        }
    }

    @Test
    fun `allows appended bootclasspath zip archive even with captureStackTraces true`() {
        val bootJar = createEmptyZip(tempDir.resolve("boot-only.jar")).toRealPath()
        val manager =
            ProfilerDaemonManager(
                MockNativeEngine(),
                ProfilerTest.MockSocketManager(),
                ProfilerTest.MockProcessLauncher(),
            )
        val runtime =
            ProfilerRuntime(
                daemonManager = { manager },
                installer = NoOpInstaller(),
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:$bootJar") },
                loaderBypassRoots = { emptyList() },
            )

        val service = ProfilerService(runtime)
        val session = service.openSession(captureStackTraces = true)
        kotlin.test.assertNotNull(session)
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.retire()
        }
    }

    @Test
    fun `allows appended bootclasspath directory inside configured bypass roots`() {
        val bypassRoot = Files.createDirectory(tempDir.resolve("classpath-root")).toRealPath()
        val nestedBootDir = Files.createDirectory(bypassRoot.resolve("nested")).toRealPath()
        val manager =
            ProfilerDaemonManager(
                MockNativeEngine(),
                ProfilerTest.MockSocketManager(),
                ProfilerTest.MockProcessLauncher(),
            )
        val runtime =
            ProfilerRuntime(
                daemonManager = { manager },
                installer = NoOpInstaller(),
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:$nestedBootDir") },
                loaderBypassRoots = { ProfilerBypassPaths.resolveBypassRoots(javaHome = null, classPath = bypassRoot.toString()) },
            )

        val service = ProfilerService(runtime)
        val session = service.openSession(captureStackTraces = true)
        kotlin.test.assertNotNull(session)
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            session.retire()
        }
    }

    @Test
    fun `rejects invalid appended bootclasspath entry fail-closed`() {
        val manager =
            ProfilerDaemonManager(
                MockNativeEngine(),
                ProfilerTest.MockSocketManager(),
                ProfilerTest.MockProcessLauncher(),
            )
        val runtime =
            ProfilerRuntime(
                daemonManager = { manager },
                installer = NoOpInstaller(),
                tid = { Tid(42) },
                native = MockNativeEngine(),
                environment = { ProfileEnvironment("test", EbpfCapability.probe()) },
                jvmInputArguments = { listOf("-Xbootclasspath/a:/tmp/invalid\u0000entry") },
                loaderBypassRoots = { emptyList() },
            )
        val service = ProfilerService(runtime)
        val error = org.junit.jupiter.api.assertThrows<UnsupportedOperationException> {
            service.openSession(captureStackTraces = true)
        }
        assertTrue(error.message.orEmpty().contains("unresolvable -Xbootclasspath/a entry"))
    }

    private fun createEmptyZip(path: Path): Path {
        ZipOutputStream(Files.newOutputStream(path)).use { zip ->
            zip.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            zip.closeEntry()
        }
        return path
    }

    private class NoOpInstaller : ProfilerInstallerInterface {
        val installCalls = AtomicInteger(0)

        override fun installProfilingFilterForThread(
            socketPath: String,
            policy: PolicyDefinition<*>,
            accumulatedLogs: MutableList<TraceEvent>,
            stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
            pathCache: MutableMap<String, Long>,
            processWide: Boolean,
            startTraceListener: (
                FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
                MutableList<TraceEvent>,
                MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                MutableMap<String, Long>,
                ListenerStartupReporter,
            ) -> Unit,
        ) {
            installCalls.incrementAndGet()
        }
    }
}
