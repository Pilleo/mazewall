@file:OptIn(MazewallExperimental::class)
@file:JvmName("TrickyKernelTestingExample")

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordingFile
import java.io.IOException
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.util.Comparator
import java.util.concurrent.atomic.AtomicReference

private const val UNBOUND_EVENT_LOOP_NAME = "reactor-http-ep-1"
private const val THREAD_JOIN_MILLIS = 5_000L
private const val PTHREAD_MUTEX_BYTES = 64L
private const val PTHREAD_MUTEX_ALIGN = 8L
private const val CONTENTION_WORKERS = 4
private const val CONTENTION_WARMUP_ITERS = 1
private const val CONTENTION_MEASURED_ITERS = 3
private const val CONTENTION_MAX_FUTEX_WAITS = 2L
private const val MUTEX_ACQUISITIONS_PER_ITER = 4
private const val CONTENDED_HOLD_NANOS = 1_000_000L
private const val UNCONTENDED_HOLD_NANOS = 250_000L
private const val ZERO_COPY_PAYLOAD_BYTES = 4_096
private const val DRAIN_BUFFER_BYTES = 4_096
private const val COMMITTED_PAYLOAD = "committed-v1"
private const val CANDIDATE_PAYLOAD = "candidate-v2"
private const val TOOLING_MARKER = "Tooling:"
private const val JFR_JAVA_MONITOR_ENTER = "jdk.JavaMonitorEnter"

private val FUTEX_WAIT_DETAIL_REGEX = Regex("Observed (\\d+) contended futex wait\\(s\\)")
private val WRITE_OR_SYNC_SYSCALLS =
    setOf("write", "writev", "pwrite64", "pwritev", "pwritev2", "fsync", "fdatasync")

internal data class TrickyKernelDemoOutcome(
    val unboundRuleCaught: ViolationRule,
    val unboundThreadName: String,
    val unboundHasAppFrame: Boolean,
    val unboundAllowlistPassed: Boolean,
    val contendedFutexWaits: Long,
    val contendedHasToolingHint: Boolean,
    val contendedJfrMonitorEvents: Long?,
    val uncontendedFutexWaits: Long,
    val sendfileRulesCaught: Set<ViolationRule>,
    val mmapRuleCaught: ViolationRule,
    val mmapHasToolingHint: Boolean,
    val buggyWriterRulesCaught: Set<ViolationRule>,
    val buggyTmpLeftBehind: Boolean,
    val safeFaultSyscall: String,
    val safeFaultErrno: Int,
    val safeWriterPassed: Boolean,
    val safeTmpDeleted: Boolean,
    val safeTargetIntact: Boolean,
)

private object LegacyConfigReader {
    fun readDiskConfig(path: Path): String = Files.readString(path, StandardCharsets.UTF_8)
}

private object TempWriter {
    fun writeAndSync(
        channel: FileChannel,
        bytes: ByteArray,
    ) {
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) {
            val _ = channel.write(buffer)
        }
        channel.force(false)
    }
}

private object PosixMutexApi {
    private val linker: Linker = Linker.nativeLinker()
    private val initHandle: MethodHandle =
        downcall("pthread_mutex_init", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS))
    private val lockHandle: MethodHandle =
        downcall("pthread_mutex_lock", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS))
    private val unlockHandle: MethodHandle =
        downcall("pthread_mutex_unlock", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS))
    private val destroyHandle: MethodHandle =
        downcall("pthread_mutex_destroy", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS))

    private fun downcall(
        symbol: String,
        descriptor: FunctionDescriptor,
    ): MethodHandle = linker.downcallHandle(linker.defaultLookup().find(symbol).orElseThrow(), descriptor)

    fun init(mutex: MemorySegment) {
        val rc = initHandle.invokeExact(mutex, MemorySegment.NULL) as Int
        check(rc == 0) { "pthread_mutex_init failed with rc=$rc" }
    }

    fun lock(mutex: MemorySegment) {
        val rc = lockHandle.invokeExact(mutex) as Int
        check(rc == 0) { "pthread_mutex_lock failed with rc=$rc" }
    }

    fun unlock(mutex: MemorySegment) {
        val rc = unlockHandle.invokeExact(mutex) as Int
        check(rc == 0) { "pthread_mutex_unlock failed with rc=$rc" }
    }

    fun destroy(mutex: MemorySegment) {
        val rc = destroyHandle.invokeExact(mutex) as Int
        check(rc == 0) { "pthread_mutex_destroy failed with rc=$rc" }
    }
}

private object JfrMonitorObserver {
    fun <T> capture(block: () -> T): Pair<T, Long> {
        val dumpFile = Files.createTempFile("mazewall-tricky-jfr-", ".jfr")
        try {
            val value: T
            Recording().use { recording ->
                recording.enable(JFR_JAVA_MONITOR_ENTER).withThreshold(Duration.ZERO)
                recording.start()
                value = block()
                recording.stop()
                recording.dump(dumpFile)
            }
            val events = RecordingFile.readAllEvents(dumpFile)
            val count = events.count { it.eventType.name == JFR_JAVA_MONITOR_ENTER }.toLong()
            return value to count
        } finally {
            Files.deleteIfExists(dumpFile)
        }
    }
}

private class LoopbackDrainServer(
    bindAddress: InetAddress,
) : AutoCloseable {
    private val server: ServerSocketChannel = ServerSocketChannel.open().bind(InetSocketAddress(bindAddress, 0))
    private val acceptThread: Thread
    private val readerThreads: MutableList<Thread> = java.util.Collections.synchronizedList(mutableListOf())
    val port: Int get() = (server.localAddress as InetSocketAddress).port

    init {
        acceptThread =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("demo-drain-accept")
                .start { acceptLoop() }
    }

    private fun acceptLoop() {
        while (server.isOpen) {
            val client =
                try {
                    server.accept()
                } catch (_: IOException) {
                    break
                }
            val reader =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("demo-drain-reader")
                    .start { drainClient(client) }
            readerThreads.add(reader)
        }
    }

    private fun drainClient(client: SocketChannel) {
        client.use { channel ->
            val buf = ByteBuffer.allocate(DRAIN_BUFFER_BYTES)
            while (channel.read(buf) >= 0) {
                buf.clear()
            }
        }
    }

    override fun close() {
        server.close()
        acceptThread.join(THREAD_JOIN_MILLIS)
        check(!acceptThread.isAlive) { "LoopbackDrainServer acceptThread did not exit in time" }
        val readers = synchronized(readerThreads) { readerThreads.toList() }
        for (reader in readers) {
            reader.join(THREAD_JOIN_MILLIS)
            check(!reader.isAlive) { "LoopbackDrainServer reader thread '${reader.name}' did not exit in time" }
        }
    }
}

private data class UnboundDemoResult(
    val rule: ViolationRule,
    val threadName: String,
    val hasAppFrame: Boolean,
    val allowlistPassed: Boolean,
)

private data class ContentionDemoResult(
    val contendedFutexWaits: Long,
    val contendedHasToolingHint: Boolean,
    val jfrMonitorEvents: Long?,
    val uncontendedFutexWaits: Long,
)

private data class ZeroCopyAndMmapResult(
    val sendfileRules: Set<ViolationRule>,
    val mmapRule: ViolationRule,
    val mmapHasToolingHint: Boolean,
)

private data class AtomicEnospcResult(
    val buggyRules: Set<ViolationRule>,
    val buggyTmpLeftBehind: Boolean,
    val safeFaultSyscall: String,
    val safeFaultErrno: Int,
    val safePassed: Boolean,
    val safeTmpDeleted: Boolean,
    val safeTargetIntact: Boolean,
)

/**
 * Outreach showcase demonstrating four tricky OS-boundary checks invisible to pure-Java agents:
 * 1. Unbound 15-char truncated event-loop blocking (`reactor-http-ep`) + `allowBlockingCallsInside`.
 * 2. Native FFM `pthread_mutex_lock` contention burst contrasted with JFR `jdk.JavaMonitorEnter`.
 * 3. Zero-copy `sendfile` enforcement and fail-closed `mmap(2)` blind-spot guards.
 * 4. Atomic temp-file crash consistency under injected `-ENOSPC` on a live open descriptor.
 */
internal fun runTrickyKernelTestingDemo(): TrickyKernelDemoOutcome {
    val unbound = runUnboundEventLoopDemo()
    val contention = runNativeMutexContentionDemo()
    val zeroCopy = runZeroCopyAndMmapDemo()
    val atomic = runAtomicEnospcDemo()
    return TrickyKernelDemoOutcome(
        unboundRuleCaught = unbound.rule,
        unboundThreadName = unbound.threadName,
        unboundHasAppFrame = unbound.hasAppFrame,
        unboundAllowlistPassed = unbound.allowlistPassed,
        contendedFutexWaits = contention.contendedFutexWaits,
        contendedHasToolingHint = contention.contendedHasToolingHint,
        contendedJfrMonitorEvents = contention.jfrMonitorEvents,
        uncontendedFutexWaits = contention.uncontendedFutexWaits,
        sendfileRulesCaught = zeroCopy.sendfileRules,
        mmapRuleCaught = zeroCopy.mmapRule,
        mmapHasToolingHint = zeroCopy.mmapHasToolingHint,
        buggyWriterRulesCaught = atomic.buggyRules,
        buggyTmpLeftBehind = atomic.buggyTmpLeftBehind,
        safeFaultSyscall = atomic.safeFaultSyscall,
        safeFaultErrno = atomic.safeFaultErrno,
        safeWriterPassed = atomic.safePassed,
        safeTmpDeleted = atomic.safeTmpDeleted,
        safeTargetIntact = atomic.safeTargetIntact,
    )
}

private fun runUnboundEventLoopDemo(): UnboundDemoResult {
    val tempFile = Files.createTempFile("mazewall-tricky-cfg-", ".properties")
    try {
        Files.writeString(tempFile, "timeout=30\n", StandardCharsets.UTF_8)
        val blockedSpec =
            NonBlockingSpec
                .builder()
                .scopeName("demo-unbound-event-loop")
                .ignoreClasspathJars(true)
                .includeUnboundMatchingThreads(true)
                .build()
        val err =
            expectAssertionError("unbound event-loop file read") {
                KernelHound.assertNonBlockingThreads(blockedSpec) {
                    runOnUnboundEventLoopThread(tempFile)
                }
            }
        val expectedRule = ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD
        val matching = err.violations.filter { it.rule == expectedRule }
        check(matching.isNotEmpty()) {
            "Expected $expectedRule in ${err.message}"
        }
        val recoveredName =
            matching.firstOrNull { it.threadName == UNBOUND_EVENT_LOOP_NAME }?.threadName
                ?: matching.first().threadName
        val hasAppFrame =
            matching.any { v ->
                v.stackTrace.any { it.className.contains("LegacyConfigReader") }
            }
        check(recoveredName == UNBOUND_EVENT_LOOP_NAME || hasAppFrame) {
            "Expected recovered thread '$UNBOUND_EVENT_LOOP_NAME' or LegacyConfigReader frame in ${err.message}"
        }

        val allowlistedSpec =
            NonBlockingSpec
                .builder()
                .scopeName("demo-unbound-event-loop-allowlisted")
                .ignoreClasspathJars(true)
                .includeUnboundMatchingThreads(true)
                .allowBlockingCallsInside(LegacyConfigReader::class.java, "readDiskConfig")
                .build()
        KernelHound.assertNonBlockingThreads(allowlistedSpec) {
            runOnUnboundEventLoopThread(tempFile)
        }
        return UnboundDemoResult(
            rule = expectedRule,
            threadName = recoveredName,
            hasAppFrame = hasAppFrame,
            allowlistPassed = true,
        )
    } finally {
        Files.deleteIfExists(tempFile)
    }
}

private fun expectAssertionError(
    description: String,
    block: () -> Unit,
): MazewallAssertionError {
    try {
        block()
    } catch (err: MazewallAssertionError) {
        return err
    }
    error("Expected MazewallAssertionError for $description")
}

private fun runOnUnboundEventLoopThread(tempFile: Path) {
    val failure = AtomicReference<Throwable?>()
    val worker =
        Thread
            .ofPlatform()
            .name(UNBOUND_EVENT_LOOP_NAME)
            .start {
                try {
                    val content = LegacyConfigReader.readDiskConfig(tempFile)
                    check(content.contains("timeout=30")) { "Unexpected config content: $content" }
                } catch (err: Error) {
                    failure.set(err)
                    throw err
                } catch (ex: Exception) {
                    failure.set(ex)
                }
            }
    try {
        worker.join(THREAD_JOIN_MILLIS)
    } finally {
        if (worker.isAlive) {
            worker.join(THREAD_JOIN_MILLIS)
        }
    }
    check(!worker.isAlive) { "Thread '$UNBOUND_EVENT_LOOP_NAME' did not exit in time" }
    failure.get()?.let { throw it }
}

private fun runNativeMutexContentionDemo(): ContentionDemoResult =
    Arena.ofShared().use { arena ->
        val sharedMutex = arena.allocate(PTHREAD_MUTEX_BYTES, PTHREAD_MUTEX_ALIGN)
        var sharedInitialized = false
        val workerMutexes = List(CONTENTION_WORKERS) { arena.allocate(PTHREAD_MUTEX_BYTES, PTHREAD_MUTEX_ALIGN) }
        val workerInitialized = BooleanArray(CONTENTION_WORKERS)
        var primaryCompleted = false
        try {
            PosixMutexApi.init(sharedMutex)
            sharedInitialized = true
            for (idx in workerMutexes.indices) {
                PosixMutexApi.init(workerMutexes[idx])
                workerInitialized[idx] = true
            }
            val spec =
                ContentionBudgetSpec
                    .builder()
                    .scopeName("demo-native-mutex-contention")
                    .workers(CONTENTION_WORKERS)
                    .warmupIterations(CONTENTION_WARMUP_ITERS)
                    .measuredIterations(CONTENTION_MEASURED_ITERS)
                    .maxFutexWaits(CONTENTION_MAX_FUTEX_WAITS)
                    .build()
            val (err, jfrEvents) = captureContendedMutexWithJfr(spec, sharedMutex)
            val violation =
                err.violations.firstOrNull { it.rule == ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED }
                    ?: error("Expected FUTEX_CONTENTION_BUDGET_EXCEEDED in ${err.message}")
            val report = violation.formatReport()
            val hasToolingHint = report.contains(TOOLING_MARKER)
            check(hasToolingHint) { "Expected '$TOOLING_MARKER' hint in $report" }
            val futexWaits =
                FUTEX_WAIT_DETAIL_REGEX.find(violation.detail)?.groupValues?.get(1)?.toLong()
                    ?: error("Could not parse futex wait count from: ${violation.detail}")

            val cleanSpec =
                ContentionBudgetSpec
                    .builder()
                    .scopeName("demo-native-mutex-uncontended")
                    .workers(CONTENTION_WORKERS)
                    .warmupIterations(CONTENTION_WARMUP_ITERS)
                    .measuredIterations(CONTENTION_MEASURED_ITERS)
                    .maxFutexWaits(CONTENTION_MAX_FUTEX_WAITS)
                    .build()
            val cleanResult =
                KernelHound.assertContentionBudget(cleanSpec) { workerIndex ->
                    holdMutexAndSpin(workerMutexes[workerIndex], UNCONTENDED_HOLD_NANOS)
                } ?: error("Expected live Linux seccomp_unotify support")
            check(cleanResult.futexWaitCount <= CONTENTION_MAX_FUTEX_WAITS) {
                "Expected uncontended per-worker mutex waits <= $CONTENTION_MAX_FUTEX_WAITS, got ${cleanResult.futexWaitCount}"
            }
            primaryCompleted = true
            return ContentionDemoResult(
                contendedFutexWaits = futexWaits,
                contendedHasToolingHint = hasToolingHint,
                jfrMonitorEvents = jfrEvents,
                uncontendedFutexWaits = cleanResult.futexWaitCount,
            )
        } finally {
            var destroyError: IllegalStateException? = null
            for (idx in workerMutexes.indices) {
                if (workerInitialized[idx]) {
                    try {
                        PosixMutexApi.destroy(workerMutexes[idx])
                    } catch (ex: IllegalStateException) {
                        if (destroyError == null) destroyError = ex else destroyError.addSuppressed(ex)
                    }
                }
            }
            if (sharedInitialized) {
                try {
                    PosixMutexApi.destroy(sharedMutex)
                } catch (ex: IllegalStateException) {
                    if (destroyError == null) destroyError = ex else destroyError.addSuppressed(ex)
                }
            }
            if (destroyError != null) {
                if (primaryCompleted) throw destroyError else System.err.println("WARNING: mutex cleanup failed: ${destroyError.message}")
            }
        }
    }

private fun captureContendedMutexWithJfr(
    spec: ContentionBudgetSpec,
    sharedMutex: MemorySegment,
): Pair<MazewallAssertionError, Long?> {
    val run: () -> MazewallAssertionError = {
        expectAssertionError("contended pthread_mutex_lock") {
            val _ =
                KernelHound.assertContentionBudget(spec) { _ ->
                    holdMutexAndSpin(sharedMutex, CONTENDED_HOLD_NANOS)
                }
        }
    }
    return if (ModuleLayer.boot().findModule("jdk.jfr").isPresent) {
        JfrMonitorObserver.capture(run)
    } else {
        run() to null
    }
}

private fun holdMutexAndSpin(
    mutex: MemorySegment,
    holdNanos: Long,
) {
    repeat(MUTEX_ACQUISITIONS_PER_ITER) {
        PosixMutexApi.lock(mutex)
        try {
            val deadline = System.nanoTime() + holdNanos
            while (System.nanoTime() < deadline) {
                Thread.onSpinWait()
            }
        } finally {
            PosixMutexApi.unlock(mutex)
        }
    }
}

private fun runZeroCopyAndMmapDemo(): ZeroCopyAndMmapResult {
    val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    val tempFile = Files.createTempFile("mazewall-tricky-zc-", ".bin")
    val drainServer = LoopbackDrainServer(loopback)
    try {
        val payload = ByteArray(ZERO_COPY_PAYLOAD_BYTES) { 'M'.code.toByte() }
        Files.write(tempFile, payload)
        val payloadSize = payload.size.toLong()

        val sendfileSpec =
            IoBoundarySpec
                .builder()
                .scopeName("demo-sendfile-guard")
                .networkPolicy(NetworkPolicy.builder().forbidExternalTcp().build())
                .diskPolicy(DiskPolicy.Forbidden())
                .orphanWindow(Duration.ZERO)
                .build()
        val sendfileErr = runSendfileAssertion(sendfileSpec, tempFile, loopback, drainServer.port, payloadSize)
        val sendfileRules =
            sendfileErr.violations
                .filter { it.syscallName == "sendfile" }
                .map { it.rule }
                .toSet()
        check(
            ViolationRule.FORBID_EXTERNAL_NETWORK in sendfileRules &&
                ViolationRule.FORBID_DISK_IO in sendfileRules,
        ) {
            "Expected sendfile violations (FORBID_EXTERNAL_NETWORK and FORBID_DISK_IO) in ${sendfileErr.message}"
        }

        val mmapSpec =
            IoBoundarySpec
                .builder()
                .scopeName("demo-mmap-blind-spot")
                .orphanWindow(Duration.ZERO)
                .build()
        val mmapErr = runMmapAssertion(mmapSpec, tempFile, payloadSize)
        val mmapRule = ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP
        check(mmapErr.violations.any { it.rule == mmapRule }) {
            "Expected $mmapRule in ${mmapErr.message}"
        }
        val mmapHasToolingHint = mmapErr.message.orEmpty().contains(TOOLING_MARKER)
        check(mmapHasToolingHint) {
            "Expected '$TOOLING_MARKER' hint in ${mmapErr.message}"
        }
        return ZeroCopyAndMmapResult(
            sendfileRules = sendfileRules,
            mmapRule = mmapRule,
            mmapHasToolingHint = mmapHasToolingHint,
        )
    } finally {
        drainServer.close()
        Files.deleteIfExists(tempFile)
    }
}

private fun runSendfileAssertion(
    spec: IoBoundarySpec,
    sourceFile: Path,
    loopback: InetAddress,
    port: Int,
    payloadSize: Long,
): MazewallAssertionError =
    FileChannel.open(sourceFile, StandardOpenOption.READ).use { inChannel ->
        SocketChannel.open().use { sock ->
            sock.connect(InetSocketAddress(loopback, port))
            expectAssertionError("FileChannel.transferTo(socket)") {
                KernelHound.assertIoBoundary(spec) {
                    val _ = inChannel.transferTo(0L, payloadSize, sock)
                }
            }
        }
    }

private fun runMmapAssertion(
    spec: IoBoundarySpec,
    sourceFile: Path,
    payloadSize: Long,
): MazewallAssertionError =
    expectAssertionError("file-backed mmap(2)") {
        KernelHound.assertIoBoundary(spec) {
            FileChannel.open(sourceFile, StandardOpenOption.READ).use { channel ->
                val _ = channel.map(FileChannel.MapMode.READ_ONLY, 0L, payloadSize)
            }
        }
    }

private fun runAtomicEnospcDemo(): AtomicEnospcResult {
    val tempDir = Files.createTempDirectory("mazewall-tricky-atomic-")
    try {
        val targetFile = tempDir.resolve("target.dat")
        Files.writeString(targetFile, COMMITTED_PAYLOAD, StandardCharsets.UTF_8)
        val fault =
            SyscallFault
                .builder()
                .matcher(
                    SyscallMatcher.on(
                        SyscallTarget.FileWrite(),
                        StackFrameFilter.Matching.of(TempWriter::class.java.name, "writeAndSync"),
                    ),
                ).errno(FaultErrno.Standard.ENOSPC)
                .maxInjections(1)
                .build()
        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("demo-atomic-enospc")
                .diskPolicy(DiskPolicy.Unrestricted())
                .forbidFdLeaks(true)
                .orphanWindow(Duration.ZERO)
                .build()

        val (buggyErr, buggyTmpLeftBehind) = runBuggyAtomicWriter(tempDir, fault, ioSpec)
        val buggyRules = buggyErr.violations.map { it.rule }.toSet()
        check(ViolationRule.FD_LEAK_DETECTED in buggyRules) {
            "Expected FD_LEAK_DETECTED in ${buggyErr.message}"
        }
        check(buggyTmpLeftBehind) { "Expected buggy writer to leave temp file residue on disk" }

        val safeTmp = tempDir.resolve("target.safe.tmp")
        val (safeSyscall, safeErrno) = runCrashSafeAtomicWriter(safeTmp, targetFile, fault, ioSpec)
        val safeTmpDeleted = !Files.exists(safeTmp)
        val safeTargetIntact = Files.readString(targetFile, StandardCharsets.UTF_8) == COMMITTED_PAYLOAD
        check(safeTmpDeleted) { "Expected crash-safe writer to delete temp file $safeTmp" }
        check(safeTargetIntact) { "Expected original target.dat bytes to stay intact" }
        return AtomicEnospcResult(
            buggyRules = buggyRules,
            buggyTmpLeftBehind = buggyTmpLeftBehind,
            safeFaultSyscall = safeSyscall,
            safeFaultErrno = safeErrno,
            safePassed = true,
            safeTmpDeleted = safeTmpDeleted,
            safeTargetIntact = safeTargetIntact,
        )
    } finally {
        if (Files.exists(tempDir)) {
            Files.walk(tempDir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }
}

private fun runBuggyAtomicWriter(
    tempDir: Path,
    fault: SyscallFault,
    ioSpec: IoBoundarySpec,
): Pair<MazewallAssertionError, Boolean> {
    val buggyTmp = tempDir.resolve("target.buggy.tmp")
    var leakedChannel: FileChannel? = null
    try {
        val err =
            expectAssertionError("buggy atomic writer FD_LEAK_DETECTED") {
                KernelHound.assertIoBoundary(ioSpec) {
                    val channel = FileChannel.open(buggyTmp, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
                    leakedChannel = channel
                    val _ = invokeWriteWithExpectedEnospc(channel, fault)
                    // Deliberately omits channel.close() and temp-file deletion on IOException.
                }
            }
        return err to Files.exists(buggyTmp)
    } finally {
        leakedChannel?.close()
    }
}

private fun runCrashSafeAtomicWriter(
    safeTmp: Path,
    targetFile: Path,
    fault: SyscallFault,
    ioSpec: IoBoundarySpec,
): Pair<String, Int> {
    var injectedSyscall = ""
    var injectedErrno = 0
    KernelHound.assertIoBoundary(ioSpec) {
        try {
            FileChannel.open(safeTmp, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
                val result = invokeWriteWithExpectedEnospc(channel, fault)
                val arrival = result.injected.single()
                injectedSyscall = arrival.syscallName
                injectedErrno = arrival.errno
                if (!result.value) {
                    val _ =
                        Files.move(
                            safeTmp,
                            targetFile,
                            StandardCopyOption.REPLACE_EXISTING,
                            StandardCopyOption.ATOMIC_MOVE,
                        )
                }
            }
        } finally {
            Files.deleteIfExists(safeTmp)
        }
    }
    return injectedSyscall to injectedErrno
}

private fun invokeWriteWithExpectedEnospc(
    channel: FileChannel,
    fault: SyscallFault,
): FaultInjectionResult<Boolean> {
    val result =
        KernelHound.withFault(fault) {
            try {
                TempWriter.writeAndSync(channel, CANDIDATE_PAYLOAD.toByteArray(StandardCharsets.UTF_8))
                false
            } catch (_: IOException) {
                true
            }
        } ?: error("Expected live Linux seccomp_unotify support")
    check(result.value) { "Expected IOException from injected ENOSPC" }
    check(result.injected.size == 1) { "Expected 1 ENOSPC injection, got ${result.injected}" }
    val arrival = result.injected[0]
    check(arrival.errno == FaultErrno.Standard.ENOSPC) { "Expected ENOSPC errno, got ${arrival.errno}" }
    check(arrival.syscallName in WRITE_OR_SYNC_SYSCALLS) {
        "Expected write/sync syscall (not openat), got ${arrival.syscallName}"
    }
    return result
}

/**
 * CLI outreach showcase demonstrating [KernelHound] on four tricky OS-boundary scenarios:
 * unbound 15-char event-loop stalls, native FFM mutex contention, sendfile/mmap blind spots,
 * and atomic temp-file crash consistency under injected `-ENOSPC`.
 */
public fun main() {
    val outcome =
        try {
            runTrickyKernelTestingDemo()
        } finally {
            KernelHound.shutdown()
        }
    println(
        "1. UNBOUND 15-CHAR EVENT LOOP: caught ${outcome.unboundRuleCaught} on ${outcome.unboundThreadName} " +
            "(appFrame=${outcome.unboundHasAppFrame}, allowlistPassed=${outcome.unboundAllowlistPassed})",
    )
    val jfrSummary = outcome.contendedJfrMonitorEvents?.toString() ?: "unavailable"
    println(
        "2. FFM pthread_mutex CONTENTION: futexWaits=${outcome.contendedFutexWaits} " +
            "(toolingHint=${outcome.contendedHasToolingHint}, jfrJavaMonitorEnter=$jfrSummary, " +
            "uncontendedWaits=${outcome.uncontendedFutexWaits})",
    )
    println(
        "3. ZERO-COPY & MMAP GUARDS: sendfile=${outcome.sendfileRulesCaught}, " +
            "mmap=${outcome.mmapRuleCaught} (toolingHint=${outcome.mmapHasToolingHint})",
    )
    println(
        "4. ATOMIC -ENOSPC CONSISTENCY: buggy=${outcome.buggyWriterRulesCaught} " +
            "(tmpLeftBehind=${outcome.buggyTmpLeftBehind}), safePassed=${outcome.safeWriterPassed} " +
            "(syscall=${outcome.safeFaultSyscall}, errno=${outcome.safeFaultErrno}, " +
            "tmpDeleted=${outcome.safeTmpDeleted}, targetIntact=${outcome.safeTargetIntact})",
    )
    println("CLEANUP: KernelHound transitioned to pass-through; temp fixtures, drain server, and mutexes removed")
}
