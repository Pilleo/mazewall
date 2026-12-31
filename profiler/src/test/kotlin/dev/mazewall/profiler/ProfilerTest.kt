package dev.mazewall.profiler.api
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.DaemonContext
import dev.mazewall.profiler.internal.ProfilerDaemonManager
import dev.mazewall.profiler.internal.ProfilerTraceListener
import dev.mazewall.profiler.internal.engine.ProfilerInstallerInterface
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.nio.file.Path
import java.nio.file.attribute.FileAttribute
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

@dev.mazewall.platform.lifecycle.GuardProcessDescriptors
class ProfilerTest {
    class MockProcess(
        private val pid: Long,
        private val stdout: String = "",
    ) : Process() {
        private var alive = true

        override fun destroy() {
            alive = false
        }

        override fun exitValue(): Int = 0

        override fun waitFor(): Int = 0

        override fun getOutputStream(): java.io.OutputStream = java.io.ByteArrayOutputStream()

        override fun getInputStream(): InputStream = ByteArrayInputStream(stdout.toByteArray())

        override fun getErrorStream(): InputStream = ByteArrayInputStream(byteArrayOf())

        override fun pid(): Long = pid

        override fun isAlive(): Boolean = alive
    }

    class MockProcessLauncher : ProcessLauncher {
        var startProcessCalled = false
        var lastArgs: List<String>? = null
        var mockProcess: Process = MockProcess(8888L, dev.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL + "\n")
        val shutdownHooks = mutableListOf<Thread>()

        override fun startProcess(
            args: List<String>,
            redirectErrorStream: Boolean,
        ): Process {
            startProcessCalled = true
            lastArgs = args
            return mockProcess
        }

        override fun addShutdownHook(hook: Thread) {
            shutdownHooks.add(hook)
        }

        override fun removeShutdownHook(hook: Thread) {
            shutdownHooks.remove(hook)
        }

        override fun createTempDirectory(
            prefix: String,
            vararg attrs: FileAttribute<*>,
        ): Path {
            return java.nio.file.Paths
                .get("/tmp/mock-profiler-dir")
        }

        override fun createTempDirectory(
            dir: Path,
            prefix: String,
            vararg attrs: FileAttribute<*>,
        ): Path {
            return java.nio.file.Paths
                .get("/tmp/fallback-mock-profiler-dir")
        }

        override fun deleteIfExists(path: Path): Boolean = true

        override fun exists(path: Path): Boolean = true
    }

    internal class MockSocketManager : SocketManager {
        var connectCalled = false
        var closeCalledCount = AtomicInteger(0)

        override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> =
            TestFileDescriptors
                .replace(20)

        override fun accept(
            serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> =
            TestFileDescriptors
            .replace(21)

        override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned> {
            connectCalled = true
            return TestFileDescriptors
                .replace(22)
        }

        override fun close(fd: FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>) {
            closeCalledCount.incrementAndGet()
        }

        override fun recvDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
        ): FileDescriptor<FileDescriptorRole.SeccompNotif, dev.mazewall.platform.fd.FdState.Open, FdOwnership.Owned>? = null

        override fun sendDescriptor(
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
            fdToSend: FileDescriptor<*, dev.mazewall.platform.fd.FdState.Open, FdOwnership>,
        ): Boolean = true
    }

    @Test
    fun `test profile with mocked daemon and installer`() {
        val launcher = MockProcessLauncher()
        val socket = MockSocketManager()
        val mockDaemonManager = ProfilerDaemonManager(
            dev.mazewall.enforcer.api
            .MockNativeEngine(),
                socket,
            launcher,
        )

        val mockInstaller = object : ProfilerInstallerInterface {
            var installCalled = false

            override fun installProfilingFilterForThread(
                socketPath: String,
                policy: PolicyDefinition<*>,
                accumulatedLogs: MutableList<TraceEvent>,
                stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                pathCache: MutableMap<String, Long>,
                processWide: Boolean,
                startTraceListener: (
                    dev.mazewall.platform.fd.FileDescriptor<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
                    MutableList<TraceEvent>,
                    MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                    MutableMap<String, Long>,
                    ListenerStartupReporter,
                ) -> Unit,
            ) {
                installCalled = true
                // Simulate successful installation without doing anything native
            }
        }

        var tidRequests = 0
        val service = ProfilerService(
            ProfilerRuntime({ mockDaemonManager }, mockInstaller, {
            tidRequests += 1
            Tid(4242)
        }),
        )

        val result = service.profile {
            "success"
        }

        assertEquals("success", result.value)
        assertTrue(mockInstaller.installCalled)
        assertEquals(1, tidRequests)
        assertNotNull(result.behavior)
    }

    @Test
    fun `profile removes worker registration when workload fails`() {
        val launcher = MockProcessLauncher()
        val socket = MockSocketManager()
        val manager = ProfilerDaemonManager(
            dev.mazewall.enforcer.api
            .MockNativeEngine(),
                socket,
            launcher,
        )
        val tid = Tid(4343)
        val installer = object : ProfilerInstallerInterface {
            override fun installProfilingFilterForThread(
                socketPath: String,
                policy: PolicyDefinition<*>,
                accumulatedLogs: MutableList<TraceEvent>,
                stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                pathCache: MutableMap<String, Long>,
                processWide: Boolean,
                startTraceListener: (
                    dev.mazewall.platform.fd.FileDescriptor<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
                    MutableList<TraceEvent>,
                    MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                    MutableMap<String, Long>,
                    ListenerStartupReporter,
                ) -> Unit,
            ) = Unit
        }

        val service = ProfilerService(ProfilerRuntime({ manager }, installer, { tid }))
        assertThrows(IllegalStateException::class.java) {
            service.profile { throw IllegalStateException("workload failed") }
        }

        assertEquals("next session", service.profile { "next session" }.value)
    }

    @Test
    fun `test wrap executor submissions with mocked providers`() {
        val launcher = MockProcessLauncher()
        val socket = MockSocketManager()
        val mockDaemonManager = ProfilerDaemonManager(
            dev.mazewall.enforcer.api
            .MockNativeEngine(),
                socket,
            launcher,
        )

        val mockInstaller = object : ProfilerInstallerInterface {
            var installCount = 0

            override fun installProfilingFilterForThread(
                socketPath: String,
                policy: PolicyDefinition<*>,
                accumulatedLogs: MutableList<TraceEvent>,
                stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                pathCache: MutableMap<String, Long>,
                processWide: Boolean,
                startTraceListener: (
                    dev.mazewall.platform.fd.FileDescriptor<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
                    MutableList<TraceEvent>,
                    MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
                    MutableMap<String, Long>,
                    ListenerStartupReporter,
                ) -> Unit,
            ) {
                installCount++
            }
        }

        val service = ProfilerService(ProfilerRuntime({ mockDaemonManager }, mockInstaller, { Tid(73) }))

        val delegate = Executors.newThreadPerTaskExecutor(Thread.ofPlatform().factory())
        try {
            val wrapper = service.wrap(
                delegate,
                true,
                dev.mazewall.enforcer.api.ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
            )

            val future1 = wrapper.submit(java.util.concurrent.Callable { "task1" })
            assertEquals("task1", future1.get())

            val future2 = wrapper.submit(Runnable { /* noop */ }, "task2")
            assertEquals("task2", future2.get())

            val future3 = wrapper.submit(Runnable { /* noop */ })
            future3.get()

            val executed = java.util.concurrent.CountDownLatch(1)
            val timeout = java.util.concurrent.TimeUnit.SECONDS
            wrapper.execute { executed.countDown() }
            assertTrue(executed.await(5, timeout))
            val tasks = listOf(java.util.concurrent.Callable { "bulk" })
            assertEquals("bulk", wrapper.invokeAll(tasks).single().get())
            assertEquals("bulk", wrapper.invokeAll(tasks, 5, timeout).single().get())
            assertEquals("bulk", wrapper.invokeAny(tasks))
            assertEquals("bulk", wrapper.invokeAny(tasks, 5, timeout))

            wrapper.shutdown()
            assertTrue(wrapper.awaitTermination(5, timeout))
            assertEquals(8, mockInstaller.installCount)
        } finally {
            delegate.shutdownNow()
        }
    }
}
