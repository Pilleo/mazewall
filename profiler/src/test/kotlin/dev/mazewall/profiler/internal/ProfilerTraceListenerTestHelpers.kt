package dev.mazewall.profiler.internal
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import dev.mazewall.ffi.memory.*
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.compiler.BobCompiler
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame

internal fun listenerCoverage(
    observations: List<ProfileObservation>,
    dropped: Int = 0,
    drained: Boolean = true,
): ProfilingCoverage =
    ProfilingCoverage.infer(
    ProfileStrategy.USER_NOTIF,
        "listener evidence",
        false,
        observations,
        StackAttribution.CAPTURED,
    dropped,
        drained,
        ProfileEnvironment("test", EbpfLoad.Denied("test")),
)

internal fun openAtEvent(
    path: String,
    flags: Long,
    tid: Int = 7,
): SyscallEvent<SyscallEventState.Resolved> =
    SyscallEvent.fromResolution(
        Tid(tid),
        "OPENAT",
        listOf(-100L, 4096L, flags, 0L),
        PathResolution.Resolved(listOf(path)),
    )

internal fun streamFramesIntoListener(
    frames: List<ByteArray>,
    pathCache: MutableMap<String, Long>,
    evidence: BoundedSessionEvidence,
    maxDedupEntries: Int,
    threadFor: (Tid) -> Thread? = { null },
): Int {
    val bytes = byteArrayOf(0xAC.toByte()) + frames.flatMap { it.toList() }.toByteArray()
    val input = java.io.ByteArrayInputStream(bytes)
    val eof = CountDownLatch(1)
    val acks = AtomicInteger(0)
    val native = MockNativeEngine(
        memory = object : MockNativeMemory() {
            override fun read(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val chunk = input.readNBytes(count.toInt())
                chunk.forEachIndexed { index, byte -> buf.writeByte(index.toLong(), byte) }
                if (chunk.isEmpty()) eof.countDown()
                return LinuxNative.SyscallResult.Success(chunk.size.toLong())
            }

            override fun write(
                fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                buf: ManagedSegment,
                count: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                if (count == 1L && buf.readByte(0L) == 0xAC.toByte()) acks.incrementAndGet()
                return LinuxNative.SyscallResult.Success(count)
            }
        },
    )
    ProfilerTraceListener(
        socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(325),
        accumulatedLogs = mutableListOf(),
        stackTracesMap = null,
        pathCache = pathCache,
        threadFor = threadFor,
        native = native,
        evidence = evidence,
        maxDedupEntries = maxDedupEntries,
    ).retireAfter { listener ->
        listener.start {}
        assertTrue(eof.await(5, TimeUnit.SECONDS))
    }
    return acks.get()
}
