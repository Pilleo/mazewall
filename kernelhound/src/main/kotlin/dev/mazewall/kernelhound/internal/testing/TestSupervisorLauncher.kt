@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLaunchResult
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.process.ChildStdoutPump
import dev.mazewall.platform.process.JavaAgentSelection
import dev.mazewall.platform.process.JvmChildProcess
import dev.mazewall.platform.process.JvmChildSpec
import dev.mazewall.platform.subprocess.ChildStdio
import dev.mazewall.platform.subprocess.InheritedChildLaunchSpec
import dev.mazewall.platform.subprocess.InheritedFdChildProcess
import dev.mazewall.platform.subprocess.NativeChildHandle
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface SupervisorChildHandle {
    data class PreExecLandlockChild(
        val launchResult: PreExecLandlockLaunchResult,
    ) : SupervisorChildHandle

    data class BpfOnlyNativeChild(
        val handle: NativeChildHandle,
        val stderrPumpThread: Thread?,
    ) : SupervisorChildHandle
}

internal class LaunchedTestSupervisor(
    private val native: NativeEngine,
    private val childHandle: SupervisorChildHandle,
    val parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val stdoutPump: ChildStdoutPump,
    val shutdownHook: Thread,
    private val retired: AtomicBoolean,
) : Retireable {
    fun daemonPidOrNull(): Int? =
        when (childHandle) {
            is SupervisorChildHandle.PreExecLandlockChild ->
                try {
                    childHandle.launchResult.process
                        .pid()
                        .toInt()
                        .takeIf { it > 0 }
                } catch (_: UnsupportedOperationException) {
                    null
                }
            is SupervisorChildHandle.BpfOnlyNativeChild -> childHandle.handle.pid.takeIf { it > 0 }
        }

    fun awaitStdoutStopped(timeoutMs: Long = STDOUT_STOP_TIMEOUT_MS) {
        val stderrThread = (childHandle as? SupervisorChildHandle.BpfOnlyNativeChild)?.stderrPumpThread
        TestSupervisorLauncher.joinPumpThreadsWithDeferredInterrupt(
            stdoutThread = stdoutPump.thread,
            stderrThread = stderrThread,
            timeoutMs = timeoutMs,
        )
    }

    fun detachAfterPassThrough() {
        when (childHandle) {
            is SupervisorChildHandle.PreExecLandlockChild -> childHandle.launchResult.detachMonitoringAndCloseStreams()
            is SupervisorChildHandle.BpfOnlyNativeChild -> detachBpfOnlyChildStreams(childHandle.handle)
        }
    }

    override fun retire() {
        if (!retired.compareAndSet(false, true)) return
        TestSupervisorLauncher.runWithDeferredInterrupt { runInterruptible ->
            val retirement = ResourceRetirement()
            retirement.attempt { TestSupervisorLauncher.detachShutdownHook(shutdownHook) }
            retirement.attempt {
                if (parentSock.isLiveForIo()) {
                    parentSock.close(native.fileSystem)
                }
            }
            retirement.attempt { destroyAndWaitChild(childHandle, runInterruptible) }
            val stderrThread = (childHandle as? SupervisorChildHandle.BpfOnlyNativeChild)?.stderrPumpThread
            TestSupervisorLauncher.joinPumpThreads(
                retirement = retirement,
                stdoutThread = stdoutPump.thread,
                stderrThread = stderrThread,
                runInterruptible = runInterruptible,
                timeoutMs = STDOUT_STOP_TIMEOUT_MS,
            )
            retirement.attempt { detachAfterPassThrough() }
            retirement.finish()
        }
    }

    private companion object {
        const val STDOUT_STOP_TIMEOUT_MS: Long = 2_000L
        const val CHILD_EXIT_WAIT_MS: Long = 2_000L

        fun detachBpfOnlyChildStreams(handle: NativeChildHandle) {
            // Do NOT signal/kill the child or close handle.controlSocket (owned by RuntimeSession).
            val retirement = ResourceRetirement()
            retirement.attempt { handle.reaper.detach() }
            retirement.attempt { handle.stdinStream?.close() }
            retirement.attempt { handle.stdoutStream?.close() }
            retirement.attempt { handle.stderrStream?.close() }
            retirement.finish()
        }

        fun destroyAndWaitChild(
            childHandle: SupervisorChildHandle,
            runInterruptible: (() -> Unit) -> Unit,
        ) {
            when (childHandle) {
                is SupervisorChildHandle.PreExecLandlockChild -> {
                    val process = childHandle.launchResult.process
                    process.destroyForcibly()
                    runInterruptible {
                        val _ = process.waitFor(CHILD_EXIT_WAIT_MS, TimeUnit.MILLISECONDS)
                    }
                }
                is SupervisorChildHandle.BpfOnlyNativeChild -> {
                    childHandle.handle.signalKill()
                    runInterruptible {
                        val _ = childHandle.handle.awaitExit(CHILD_EXIT_WAIT_MS)
                    }
                }
            }
        }
    }
}

internal object TestSupervisorLauncher {
    private const val STARTUP_READY_TIMEOUT_SEC = 30L
    private const val MAX_DIAGNOSTIC_LINES = 64
    private const val SANITIZED_PATH_ENV = "/usr/local/bin:/usr/bin:/bin"
    private const val SANITIZED_LANG_ENV = "C.UTF-8"
    private const val USE_CONTAINER_SUPPORT_OFF = "-XX:-UseContainerSupport"
    private const val EXIT_WAIT_TIMEOUT_MS = 2_000L
    private const val STDERR_EXIT_DRAIN_TIMEOUT_MS = 250L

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

    fun launch(
        native: NativeEngine,
        confinementMode: TestSupervisorDaemonMain.DaemonConfinementMode =
            TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK,
    ): LaunchedTestSupervisor =
        when (confinementMode) {
            TestSupervisorDaemonMain.DaemonConfinementMode.PRE_EXEC_LANDLOCK -> launchPreExecLandlock(native)
            TestSupervisorDaemonMain.DaemonConfinementMode.SECCOMP_BPF_ONLY -> launchBpfOnly(native)
        }

    internal fun <T> runLaunchWithRollback(
        action: () -> T,
        cleanup: () -> Unit,
    ): T = ResourceRetirement.runWithRollback(action = action, rollback = cleanup)

    internal fun <T> runWithDeferredInterrupt(block: (runInterruptible: (() -> Unit) -> Unit) -> T): T {
        var interrupted = Thread.interrupted()
        val runInterruptible: (() -> Unit) -> Unit = { step ->
            try {
                step()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        try {
            return block(runInterruptible)
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    internal fun joinPumpThreads(
        retirement: ResourceRetirement,
        stdoutThread: Thread?,
        stderrThread: Thread?,
        runInterruptible: (() -> Unit) -> Unit,
        timeoutMs: Long = EXIT_WAIT_TIMEOUT_MS,
    ) {
        stdoutThread?.let { thread ->
            retirement.attempt { runInterruptible { thread.join(timeoutMs) } }
        }
        stderrThread?.let { thread ->
            retirement.attempt { runInterruptible { thread.join(timeoutMs) } }
        }
    }

    internal fun joinPumpThreadsWithDeferredInterrupt(
        stdoutThread: Thread?,
        stderrThread: Thread?,
        timeoutMs: Long = EXIT_WAIT_TIMEOUT_MS,
    ) {
        runWithDeferredInterrupt { runInterruptible ->
            val retirement = ResourceRetirement()
            joinPumpThreads(
                retirement = retirement,
                stdoutThread = stdoutThread,
                stderrThread = stderrThread,
                runInterruptible = runInterruptible,
                timeoutMs = timeoutMs,
            )
            retirement.finish()
        }
    }

    private fun launchPreExecLandlock(native: NativeEngine): LaunchedTestSupervisor {
        val (parentSock, childSock) =
            dev.mazewall.ffi.networking.SeqpacketSocket
                .createStreamPair(native)
        var childTransferred = false
        var launchResult: PreExecLandlockLaunchResult? = null
        val retired = AtomicBoolean(false)
        val diagLines = ArrayDeque<String>()
        val diagLock = Any()
        val shutdownHook = createPreExecShutdownHook(native, parentSock, retired) { launchResult?.process }
        return runLaunchWithRollback(
            action = {
                val spec = buildChildSpec(listOf(TestSupervisorDaemonMain.FD3_FLAG))
                val request = buildLaunchRequest(JvmChildProcess.commandLine(spec), childSock)
                val result = PreExecLandlockLauncher.start(request)
                childTransferred = true
                launchResult = result
                val pump = startStdoutPump(result.process, diagLock, diagLines)
                registerShutdownHook(shutdownHook)
                awaitReadyOrThrow(
                    isAlive = { result.process.isAlive },
                    exitCode = { result.process.exitValue() },
                    pump = pump,
                    diagLock = diagLock,
                    diagLines = diagLines,
                )
                LaunchedTestSupervisor(
                    native = native,
                    childHandle = SupervisorChildHandle.PreExecLandlockChild(result),
                    parentSock = parentSock,
                    stdoutPump = pump,
                    shutdownHook = shutdownHook,
                    retired = retired,
                )
            },
            cleanup = {
                cleanupFailedPreExecLaunch(native, shutdownHook, retired, launchResult, childSock, parentSock, childTransferred)
            },
        )
    }

    private fun launchBpfOnly(native: NativeEngine): LaunchedTestSupervisor {
        val mainArgs =
            listOf(
                TestSupervisorDaemonMain.FD3_FLAG,
                TestSupervisorDaemonMain.BPF_ONLY_NO_LANDLOCK_FLAG,
            )
        val cmd = JvmChildProcess.commandLine(buildChildSpec(mainArgs))
        val launchSpec =
            InheritedChildLaunchSpec(
                executablePath = cmd.first(),
                argv = cmd,
                envp = listOf("PATH=$SANITIZED_PATH_ENV", "LANG=$SANITIZED_LANG_ENV"),
                workingDir = "/",
                stdin = ChildStdio.DevNull,
                stdout = ChildStdio.Pipe,
                stderr = ChildStdio.Pipe,
            )
        val handle = InheritedFdChildProcess.spawnStream(native, SubprocessEpollPoller.shared(), launchSpec)
        val retired = AtomicBoolean(false)
        val diagLines = ArrayDeque<String>()
        val diagLock = Any()
        var stdoutPump: ChildStdoutPump? = null
        var stderrThread: Thread? = null
        val shutdownHook = createBpfOnlyShutdownHook(native, handle, retired)
        return runLaunchWithRollback(
            action = {
                val pump = startInputStreamPump(requireNotNull(handle.stdoutStream), diagLock, diagLines)
                stdoutPump = pump
                stderrThread = handle.stderrStream?.let { startStderrPump(it, diagLock, diagLines) }
                registerShutdownHook(shutdownHook)
                awaitReadyOrThrow(
                    isAlive = { handle.isAlive() },
                    exitCode = { handle.exitValue() },
                    pump = pump,
                    diagLock = diagLock,
                    diagLines = diagLines,
                    stderrThread = stderrThread,
                )
                LaunchedTestSupervisor(
                    native = native,
                    childHandle = SupervisorChildHandle.BpfOnlyNativeChild(handle, stderrThread),
                    parentSock = handle.controlSocket,
                    stdoutPump = pump,
                    shutdownHook = shutdownHook,
                    retired = retired,
                )
            },
            cleanup = {
                cleanupFailedBpfOnlyLaunch(shutdownHook, retired, handle, stdoutPump, stderrThread)
            },
        )
    }

    internal fun canonicalizeClasspath(
        rawClasspath: String,
        workingDir: Path = Path.of("").toAbsolutePath().normalize(),
    ): String {
        val resolvedEntries = LinkedHashSet<String>()
        for (rawEntry in rawClasspath.split(File.pathSeparatorChar)) {
            val entry = rawEntry.trim()
            if (entry.isEmpty()) continue
            val isWildcard = entry == "*" || entry.endsWith("/*") || entry.endsWith("${File.separator}*")
            if (isWildcard) {
                val dir = if (entry == "*") workingDir else workingDir.resolve(entry.dropLast(2)).normalize()
                expandWildcardClasspathDir(dir, resolvedEntries)
            } else {
                val resolved =
                    workingDir
                        .resolve(entry)
                        .normalize()
                        .toAbsolutePath()
                        .toString()
                resolvedEntries.add(resolved)
            }
        }
        return resolvedEntries.joinToString(File.pathSeparator)
    }

    private fun expandWildcardClasspathDir(
        dir: Path,
        resolvedEntries: MutableSet<String>,
    ) {
        if (!Files.isDirectory(dir)) return
        Files.list(dir).use { stream ->
            stream
                .filter { path ->
                    Files.isRegularFile(path) &&
                        path.fileName
                            .toString()
                            .lowercase(Locale.ROOT)
                            .endsWith(".jar")
                }.sorted()
                .forEach { jar ->
                    val resolved =
                        jar
                            .toAbsolutePath()
                            .normalize()
                            .toString()
                    resolvedEntries.add(resolved)
                }
        }
    }

    private fun buildChildSpec(mainArgs: List<String>): JvmChildSpec =
        JvmChildSpec(
            mainClass = TestSupervisorDaemonMain::class.java.name,
            mainArgs = mainArgs,
            maxHeap = "64m",
            // JacocoOnly crashes in PreMain.premain() under pre-exec read-only Landlock when opening .exec.
            javaAgents = JavaAgentSelection.None,
            extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + USE_CONTAINER_SUPPORT_OFF,
            classpath = canonicalizeClasspath(System.getProperty("java.class.path").orEmpty()),
        )

    private fun createPreExecShutdownHook(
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

    private fun createBpfOnlyShutdownHook(
        native: NativeEngine,
        handle: NativeChildHandle,
        retired: AtomicBoolean,
    ): Thread =
        Thread {
            if (retired.compareAndSet(false, true)) {
                handle.signalKill()
                if (handle.controlSocket.isLiveForIo()) handle.controlSocket.close(native.fileSystem)
            }
        }.apply { name = "mazewall-test-prof-shutdown" }

    private fun appendDiagLine(
        diagLock: Any,
        diagLines: ArrayDeque<String>,
        line: String,
    ) {
        synchronized(diagLock) {
            if (diagLines.size >= MAX_DIAGNOSTIC_LINES) diagLines.removeFirst()
            diagLines.addLast(line)
        }
    }

    private fun startStdoutPump(
        process: Process,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
    ): ChildStdoutPump =
        JvmChildProcess.startStdoutPump(
            process = process,
            readySentinel = TestSupervisorDaemonMain.DAEMON_READY_SENTINEL,
            onLine = { line -> appendDiagLine(diagLock, diagLines, line) },
            threadName = "mazewall-test-daemon-out",
        )

    internal fun startInputStreamPump(
        stream: InputStream,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
    ): ChildStdoutPump {
        val ready = CountDownLatch(1)
        val observed = AtomicBoolean(false)
        val thread =
            Thread {
                try {
                    stream.bufferedReader().use { reader ->
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line == TestSupervisorDaemonMain.DAEMON_READY_SENTINEL) {
                                observed.set(true)
                                ready.countDown()
                            }
                            appendDiagLine(diagLock, diagLines, line)
                        }
                    }
                } catch (_: IOException) {
                    // Child closed stdout.
                } finally {
                    ready.countDown()
                }
            }.apply {
                isDaemon = true
                name = "mazewall-test-daemon-out"
            }
        thread.start()
        return ChildStdoutPump(ready, thread, observed)
    }

    internal fun startStderrPump(
        stream: InputStream,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
    ): Thread =
        Thread {
            try {
                stream.bufferedReader().use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        appendDiagLine(diagLock, diagLines, line)
                    }
                }
            } catch (_: IOException) {
                // Child closed stderr.
            }
        }.apply {
            isDaemon = true
            name = "mazewall-test-daemon-err"
            start()
        }

    fun registerShutdownHook(shutdownHook: Thread) {
        try {
            Runtime.getRuntime().addShutdownHook(shutdownHook)
        } catch (_: IllegalStateException) {
            // JVM shutdown already in progress.
        }
    }

    internal fun awaitReadyOrThrow(
        isAlive: () -> Boolean,
        exitCode: () -> Int,
        pump: ChildStdoutPump,
        diagLock: Any,
        diagLines: ArrayDeque<String>,
        stderrThread: Thread? = null,
    ) {
        val signaled = pump.ready.await(STARTUP_READY_TIMEOUT_SEC, TimeUnit.SECONDS)
        if (!signaled || !pump.readinessObserved.get()) {
            if (stderrThread != null) {
                try {
                    stderrThread.join(STDERR_EXIT_DRAIN_TIMEOUT_MS)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
            val tail = synchronized(diagLock) { diagLines.joinToString("\n") }
            val exit = if (isAlive()) "still alive" else "exitCode=${exitCode()}"
            error(
                "TestSupervisorDaemonMain did not emit ${TestSupervisorDaemonMain.DAEMON_READY_SENTINEL} " +
                    "(signaled=$signaled, $exit)" + if (tail.isNotEmpty()) "\n$tail" else "",
            )
        }
    }

    private fun cleanupFailedPreExecLaunch(
        native: NativeEngine,
        shutdownHook: Thread,
        retired: AtomicBoolean,
        launchResult: PreExecLandlockLaunchResult?,
        childSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        parentSock: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        childTransferred: Boolean,
    ) {
        if (!retired.compareAndSet(false, true)) return
        runWithDeferredInterrupt { runInterruptible ->
            val retirement = ResourceRetirement()
            retirement.attempt { detachShutdownHook(shutdownHook) }
            val process = launchResult?.process
            if (process != null) {
                retirement.attempt { process.destroyForcibly() }
                retirement.attempt {
                    runInterruptible {
                        val _ = process.waitFor(EXIT_WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                    }
                }
            }
            if (launchResult != null) {
                retirement.attempt { launchResult.detachMonitoringAndCloseStreams() }
            }
            retirement.attempt {
                if (!childTransferred && childSock.isLiveForIo()) {
                    childSock.close(native.fileSystem)
                }
            }
            retirement.attempt {
                if (parentSock.isLiveForIo()) {
                    parentSock.close(native.fileSystem)
                }
            }
            retirement.finish()
        }
    }

    private fun cleanupFailedBpfOnlyLaunch(
        shutdownHook: Thread,
        retired: AtomicBoolean,
        handle: NativeChildHandle,
        stdoutPump: ChildStdoutPump?,
        stderrThread: Thread?,
    ) {
        if (!retired.compareAndSet(false, true)) return
        runWithDeferredInterrupt { runInterruptible ->
            val retirement = ResourceRetirement()
            retirement.attempt { detachShutdownHook(shutdownHook) }
            retirement.attempt { handle.signalKill() }
            retirement.attempt {
                runInterruptible {
                    val _ = handle.awaitExit(EXIT_WAIT_TIMEOUT_MS)
                }
            }
            // Join pump threads before closing pipe streams so close(fd) never races an in-flight read(fd).
            joinPumpThreads(
                retirement = retirement,
                stdoutThread = stdoutPump?.thread,
                stderrThread = stderrThread,
                runInterruptible = runInterruptible,
            )
            retirement.attempt { handle.reaper.detach() }
            retirement.attempt { handle.closeAllStreams() }
            retirement.finish()
        }
    }
}
