package io.mazewall.profiler.internal
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.MockNativeMemory
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.networking.SeccompListenerStartup
import io.mazewall.ffi.memory.*
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.*
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.TestFileDescriptors
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import io.mazewall.platform.syscall.*
import io.mazewall.profiler.api.*
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.ObservationConstructorContract
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileEnvironment
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.api.ProfilingCoverage
import io.mazewall.profiler.api.StackAttribution
import io.mazewall.profiler.api.TraceEvent
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.internal.engine.SyscallEventConstructorContract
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
    ).use { listener ->
        listener.start {}
        assertTrue(eof.await(5, TimeUnit.SECONDS))
    }
    return acks.get()
}
