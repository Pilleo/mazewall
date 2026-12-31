package dev.mazewall.profiler.internal.engine
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import dev.mazewall.testing.awaitCondition
import dev.mazewall.testing.awaitOrFail
import org.junit.jupiter.api.Test
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertTrue

class ProfilerInstallerTest {
    private val native = MockNativeEngine().apply {
        syscallResult = LinuxNative.SyscallResult.Success(100L)
    }

    @Test
    fun `test coordinator thread handles connection retry failure`() {
        val accumulatedLogs = CopyOnWriteArrayList<TraceEvent>()
        val pathCache = ConcurrentHashMap<String, Long>()
        val errorRef = AtomicReference<Throwable?>(null)

        // Run on a dedicated thread to avoid contaminating the main JUnit thread
        val thread = Thread {
            try {
                ProfilerInstaller.installProfilingFilterForThread(
                    context = ProfilerInstallationContext(native, userNotifSupported = true),
                    socketPath = "/tmp/nonexistent-path.sock",
                    policy = dev.mazewall.profiler.api
                        .defaultProfilingFloor(),
                    accumulatedLogs = accumulatedLogs,
                    stackTracesMap = null,
                    pathCache = pathCache,
                    connectWithRetry = { _ ->
                        throw IllegalStateException("Simulated connection retry failure")
                    },
                    startTraceListener = { _, _, _, _, reportStartup -> reportStartup(SeccompListenerStartup.Ready) },
                )
            } catch (t: Throwable) {
                errorRef.set(t)
            }
        }
        thread.start()
        awaitCondition(description = "coordinator connection failure reached installer") { !thread.isAlive }

        val ex = errorRef.get()
        assertTrue(ex is IllegalStateException)
        assertTrue(ex.message?.contains("Simulated connection retry failure") == true)
    }

    @Test
    fun `test main thread waits for coordinator thread to finish`() {
        val accumulatedLogs = CopyOnWriteArrayList<TraceEvent>()
        val pathCache = ConcurrentHashMap<String, Long>()
        val errorRef = AtomicReference<Throwable?>(null)
        val coordinatorEntered = CountDownLatch(1)
        val releaseCoordinator = CountDownLatch(1)

        // Run on a dedicated thread to avoid contaminating the main JUnit thread
        val thread = Thread {
            try {
                ProfilerInstaller.installProfilingFilterForThread(
                    context = ProfilerInstallationContext(native, userNotifSupported = true),
                    socketPath = "/tmp/nonexistent-path.sock",
                    policy = dev.mazewall.profiler.api
                        .defaultProfilingFloor(),
                    accumulatedLogs = accumulatedLogs,
                    stackTracesMap = null,
                    pathCache = pathCache,
                    connectWithRetry = { _ ->
                        coordinatorEntered.countDown()
                        releaseCoordinator.awaitOrFail("test releases coordinator connection failure")
                        throw IllegalStateException("Delayed error")
                    },
                    startTraceListener = { _, _, _, _, reportStartup -> reportStartup(SeccompListenerStartup.Ready) },
                )
            } catch (t: Throwable) {
                errorRef.set(t)
            }
        }
        thread.start()
        try {
            coordinatorEntered.awaitOrFail("coordinator entered connection attempt")
            awaitCondition(description = "installer waits for coordinator completion") {
                thread.state == Thread.State.TIMED_WAITING
            }
            assertTrue(errorRef.get() == null, "installer cannot complete while the coordinator is blocked")
        } finally {
            releaseCoordinator.countDown()
            awaitCondition(description = "installer returns coordinator failure") { !thread.isAlive }
        }
        val ex = errorRef.get()

        assertTrue(ex is IllegalStateException)
        assertTrue(ex.message?.contains("Delayed error") == true)
    }

    @Test
    fun `test coordinator thread handles send descriptor failure`() {
        native.networking.sendmsgResult = LinuxNative.SyscallResult.Error(9, -1) // EBADF

        val accumulatedLogs = CopyOnWriteArrayList<TraceEvent>()
        val pathCache = ConcurrentHashMap<String, Long>()
        val errorRef = AtomicReference<Throwable?>(null)

        // Run on a dedicated thread to avoid contaminating the main JUnit thread
        val thread = Thread {
            try {
                ProfilerInstaller.installProfilingFilterForThread(
                    context = ProfilerInstallationContext(native, userNotifSupported = true),
                    socketPath = "/tmp/nonexistent-path.sock",
                    policy = dev.mazewall.profiler.api
                        .defaultProfilingFloor(),
                    accumulatedLogs = accumulatedLogs,
                    stackTracesMap = null,
                    pathCache = pathCache,
                    connectWithRetry = { _ ->
                        // Return a dummy FD that will fail sendDescriptor
                        TestFileDescriptors
                            .replace<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket>(999)
                    },
                    startTraceListener = { _, _, _, _, reportStartup -> reportStartup(SeccompListenerStartup.Ready) },
                )
            } catch (t: Throwable) {
                errorRef.set(t)
            }
        }
        thread.start()
        awaitCondition(description = "descriptor send failure reached installer") { !thread.isAlive }

        val ex = errorRef.get()
        assertTrue(ex is IllegalStateException)
        assertTrue(ex.message?.contains("Failed to send seccomp listener FD to daemon") == true)
    }
}
