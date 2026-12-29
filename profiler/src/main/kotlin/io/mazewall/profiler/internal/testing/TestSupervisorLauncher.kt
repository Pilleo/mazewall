@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.fd.close
import io.mazewall.platform.process.ChildStdoutPump
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.profiler.internal.engine.DAEMON_READY_SENTINEL
import io.mazewall.profiler.internal.engine.ProfilerDaemon
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

// @ref: docs/architecture/proposal-testing-profiler.md

internal class LaunchedTestSupervisor(
    private val native: NativeEngine,
    private val process: Process,
    val parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    // SUPPRESSION-RATIONALE: [lifecycle] Retain strong reference to keep the daemon stdout pump thread alive for the session.
    @Suppress("unused") private val stdoutPump: ChildStdoutPump,
    val shutdownHook: Thread,
    private val retired: AtomicBoolean,
) : Retireable {
    override fun retire() {
        if (!retired.compareAndSet(false, true)) return
        TestSupervisorLauncher.detachShutdownHook(shutdownHook)
        if (parentSock.isLiveForIo()) {
            parentSock.close(native.fileSystem)
        }
        process.destroyForcibly()
        try {
            process.waitFor(2L, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }
}

internal object TestSupervisorLauncher {
    private const val STARTUP_READY_TIMEOUT_SEC = 30L
    private const val MAX_DIAGNOSTIC_LINES = 64
    private const val TEST_SUPERVISOR_FLAG = "--test-supervisor"
    private const val FD3_FLAG = "--fd3"
    private const val SANITIZED_PATH_ENV = "/usr/local/bin:/usr/bin:/bin"
    private const val SANITIZED_LANG_ENV = "C.UTF-8"
    private const val USE_CONTAINER_SUPPORT_OFF = "-XX:-UseContainerSupport"

    fun buildLaunchRequest(
        command: List<String>,
        inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    ): PreExecLandlockLaunchRequest =
        PreExecLandlockLaunchRequest(
            command = command,
            workingDir = Path.of("/"),
            readOnlyPaths = setOf(Path.of("/")),
            readWritePaths = emptySet(),
            environment =
                mapOf(
                    "PATH" to SANITIZED_PATH_ENV,
                    "LANG" to SANITIZED_LANG_ENV,
                ),
            redirectErrorStream = true,
            inheritedFd3 = inheritedFd3,
        )

    fun isLinuxOs(): Boolean =
        System
            .getProperty("os.name")
            .orEmpty()
            .lowercase(java.util.Locale.ROOT)
            .contains("linux")

    fun skipOrFalse(message: String): Boolean {
        val aborted =
            try {
                Class
                    .forName("org.opentest4j.TestAbortedException")
                    .getConstructor(String::class.java)
                    .newInstance(message) as? RuntimeException
            } catch (_: ReflectiveOperationException) {
                null
            }
        if (aborted != null) throw aborted
        return false
    }

    fun detachShutdownHook(shutdownHook: Thread) {
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook)
        } catch (_: IllegalStateException) {
            // JVM shutdown already in progress.
        }
    }

    // SUPPRESSION-RATIONALE: [resource-rollback] Clean up child process, shutdown hook, and sockets on any startup failure before rethrowing.
    @Suppress("TooGenericExceptionCaught")
    fun launch(native: NativeEngine): LaunchedTestSupervisor {
        val (parentSock, childSock) =
            io.mazewall.ffi.networking.SeqpacketSocket
                .createStreamPair(native)
        var childTransferred = false
        var process: Process? = null
        val retired = AtomicBoolean(false)
        val diagLines = ArrayDeque<String>()
        val diagLock = Any()
        val shutdownHook = createShutdownHook(native, parentSock, retired) { process }
        try {
            val spec = buildChildSpec()
            val request = buildLaunchRequest(JvmChildProcess.commandLine(spec), childSock)
            childTransferred = true
            val result = PreExecLandlockLauncher.start(request)
            process = result.process
            val pump = startStdoutPump(result.process, diagLock, diagLines)
            registerShutdownHook(shutdownHook)
            awaitReadyOrThrow(result.process, pump, diagLock, diagLines)
            return LaunchedTestSupervisor(native, result.process, parentSock, pump, shutdownHook, retired)
        } catch (t: Throwable) {
            cleanupFailedLaunch(native, shutdownHook, retired, process, childSock, parentSock, childTransferred)
            throw t
        }
    }

    private fun buildChildSpec(): JvmChildSpec =
        JvmChildSpec(
            mainClass = ProfilerDaemon::class.java.name,
            mainArgs = listOf(TEST_SUPERVISOR_FLAG, FD3_FLAG),
            maxHeap = "64m",
            // JacocoOnly crashes in PreMain.premain() under pre-exec read-only Landlock when opening .exec.
            javaAgents = JavaAgentSelection.None,
            extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + USE_CONTAINER_SUPPORT_OFF,
        )

    private fun createShutdownHook(
        native: NativeEngine,
        parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        retired: AtomicBoolean,
        processProvider: () -> Process?,
    ): Thread =
        Thread {
            if (retired.compareAndSet(false, true)) {
                processProvider()?.destroyForcibly()
                if (parentSock.isLiveForIo()) parentSock.close(native.fileSystem)
            }
        }.apply { name = "mazewall-test-prof-shutdown" }

    private fun startStdoutPump(
        process: Process,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
    ): ChildStdoutPump =
        JvmChildProcess.startStdoutPump(
            process = process,
            readySentinel = DAEMON_READY_SENTINEL,
            onLine = { line ->
                synchronized(diagLock) {
                    if (diagLines.size >= MAX_DIAGNOSTIC_LINES) diagLines.removeFirst()
                    diagLines.addLast(line)
                }
            },
            threadName = "mazewall-test-daemon-out",
        )

    private fun registerShutdownHook(shutdownHook: Thread) {
        try {
            Runtime.getRuntime().addShutdownHook(shutdownHook)
        } catch (_: IllegalStateException) {
            // JVM shutdown already in progress.
        }
    }

    private fun awaitReadyOrThrow(
        process: Process,
        pump: ChildStdoutPump,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
    ) {
        val signaled = pump.ready.await(STARTUP_READY_TIMEOUT_SEC, TimeUnit.SECONDS)
        if (!signaled || !pump.readinessObserved.get()) {
            val tail = synchronized(diagLock) { diagLines.joinToString("\n") }
            val exit = if (process.isAlive) "still alive" else "exitCode=${process.exitValue()}"
            error(
                "TestProfiler --test-supervisor did not emit $DAEMON_READY_SENTINEL " +
                    "(signaled=$signaled, $exit)" + if (tail.isNotEmpty()) "\n$tail" else "",
            )
        }
    }

    private fun cleanupFailedLaunch(
        native: NativeEngine,
        shutdownHook: Thread,
        retired: AtomicBoolean,
        process: Process?,
        childSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        childTransferred: Boolean,
    ) {
        if (!retired.compareAndSet(false, true)) return
        detachShutdownHook(shutdownHook)
        process?.destroyForcibly()
        if (!childTransferred && childSock.isLiveForIo()) {
            childSock.close(native.fileSystem)
        }
        if (parentSock.isLiveForIo()) {
            parentSock.close(native.fileSystem)
        }
    }
}
