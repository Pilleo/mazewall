package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeMemory
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.ExecArgvResolution.Reason
import dev.mazewall.profiler.api.PathResolution
import dev.mazewall.profiler.api.SyscallEvent
import dev.mazewall.profiler.api.SyscallEventState
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.internal.BoundedSessionEvidence
import dev.mazewall.profiler.internal.ProfilerTraceListener
import dev.mazewall.profiler.internal.TraceEventDecodeResult
import dev.mazewall.profiler.internal.TraceEventDecoder
import dev.mazewall.profiler.internal.TraceEventEncoder
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertIs

class ExecArgvResolverAndWireTest {
    private fun ptrBytes(addr: Long): ByteArray =
        ByteBuffer
        .allocate(Long.SIZE_BYTES)
        .order(ByteOrder.nativeOrder())
        .putLong(addr)
        .array()

    @Test
    fun `ExecArgvResolver decodes EXECVE and EXECVEAT argv and handles null, partial, EPERM, truncated, and overflow`() {
        val argvBase = 0x1000L
        val slot0 = 0x2000L
        val slot1 = 0x2100L
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? =
                    when (remoteAddr) {
                        argvBase -> ptrBytes(slot0)
                        argvBase + 8L -> ptrBytes(slot1)
                        argvBase + 16L -> ptrBytes(0L)
                        Long.MAX_VALUE - 4L -> ptrBytes(slot0)
                        0x3000L -> ByteArray(4) // short pointer read
                        else -> null
                    }

                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? =
                    when (remoteAddr) {
                        slot0 -> "/usr/bin/python3"
                        slot1 -> "-c"
                        0x4000L -> throw IllegalStateException("EPERM")
                        0x5000L ->
                            throw dev.mazewall.ffi.memory.TraceeMemoryReader
                            .TruncatedStringException(4096, "AA", "truncated")
                        0x6000L -> "a".repeat(2000)
                        else -> null
                    }

                context(arena: NativeArena)
                override fun resolveExecutable(tid: Tid): String = "/usr/bin/app"
            }

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = ExecArgvResolver(reader)
                assertEquals(ExecArgvResolution.NotApplicable, resolver.resolve(Tid(1), "OPENAT", listOf(0L)))
                assertEquals(
                    ExecArgvResolution.Resolved(listOf("/usr/bin/python3", "-c")),
                    resolver.resolve(Tid(1), "EXECVE", listOf(0L, argvBase, 0L)),
                )
                assertEquals(
                    ExecArgvResolution.Resolved(listOf("/usr/bin/python3", "-c")),
                    resolver.resolve(Tid(1), "EXECVEAT", listOf(-100L, 0L, argvBase, 0L, 0L)),
                )

                val nullPtr = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0L, 0L)))
                assertEquals(Reason.INVALID_POINTER, nullPtr.reason)

                val overflow = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, Long.MAX_VALUE - 4L)))
                assertEquals(Reason.INVALID_POINTER, overflow.reason)

                val shortPtr = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0x3000L)))
                assertEquals(Reason.MEMORY_READ_FAILED, shortPtr.reason)
            }
        }
    }

    @Test
    fun `ExecArgvResolver fails with TOO_MANY_ARGS and TRUNCATED when bounds are exceeded`() {
        val longArgAddr = 0x7000L
        val epermAddr = 0x7100L
        val truncAddr = 0x7200L
        val endlessReader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray =
                    when (remoteAddr) {
                        in 0x10000L..(0x10000L + 129L * 8L) -> ptrBytes(0x8000L)
                        0x20000L -> ptrBytes(epermAddr)
                        0x30000L -> ptrBytes(truncAddr)
                        else -> ptrBytes(longArgAddr)
                    }

                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? =
                    when (remoteAddr) {
                        0x8000L -> "x"
                        longArgAddr -> "b".repeat(2048)
                        epermAddr -> throw IllegalStateException("EPERM")
                        truncAddr ->
                            throw dev.mazewall.ffi.memory.TraceeMemoryReader
                            .TruncatedStringException(4096, "BB", "truncated")
                        else -> null
                    }
            }

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = ExecArgvResolver(endlessReader)
                val tooMany = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0x10000L)))
                assertEquals(Reason.TOO_MANY_ARGS, tooMany.reason)

                val denied = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0x20000L)))
                assertEquals(Reason.MEMORY_READ_FAILED, denied.reason)

                val truncated = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0x30000L)))
                assertEquals(Reason.TRUNCATED, truncated.reason)

                val totalOverflow = assertIs<ExecArgvResolution.Failed>(resolver.resolve(Tid(1), "EXECVE", listOf(0L, 0x40000L)))
                assertEquals(Reason.TRUNCATED, totalOverflow.reason)
            }
        }
    }

    @Test
    fun `ExecArgvResolver fails closed on unsigned 64-bit wraparound near ULong MAX_VALUE`() {
        val ptrBytes =
            ByteBuffer
                .allocate(Long.SIZE_BYTES)
                .order(ByteOrder.nativeOrder())
                .putLong(0x8000L)
                .array()
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = ptrBytes

                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "arg0"
            }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val res = ExecArgvResolver(reader).resolve(Tid(1), "EXECVE", listOf(0L, -4L))
                val failed = assertIs<ExecArgvResolution.Failed>(res)
                assertEquals(Reason.INVALID_POINTER, failed.reason)
            }
        }
    }

    @Test
    fun `TraceEventEncoder Version 3 ProcessContextWire and ProfilerPreparationProtocol preserve exec argv and opener exe`() {
        val execEvent =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "EXECVE",
                args = listOf(10L, 20L, 0L, 0L, 0L, 0L),
                pathResolution = PathResolution.Resolved(listOf("/usr/bin/app")),
                connectResolution = ConnectResolution.NotApplicable,
                execArgvResolution = ExecArgvResolution.Resolved(listOf("/usr/bin/app", "--flag")),
            )
        val openEvent =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "OPENAT",
                args = listOf(-100L, 10L, 0L, 0L, 0L, 0L),
                pathResolution = PathResolution.Resolved(listOf("/etc/hosts")),
                connectResolution = ConnectResolution.NotApplicable,
                openerExecutable = "/usr/bin/worker",
            )
        for (original in listOf(execEvent, openEvent)) {
            val encoded = TraceEventEncoder.encode(original)
            val input = DataInputStream(ByteArrayInputStream(encoded))
            assertEquals(7, input.readInt())
            val decoded = assertIs<TraceEventDecodeResult.Event>(TraceEventDecoder.decodeBody(input, 7)).event
            assertEquals(original.execArgvResolution, decoded.execArgvResolution)
            assertEquals(original.openerExecutable, decoded.openerExecutableInternal)

            val prepRequest = ProfilerPreparationProtocol.Request(SeccompNotification(99L, 7, 0xC000003E.toInt(), 59, original.args.toLongArray()), original.syscallName)
            val prepOut = ByteArrayOutputStream()
            ProfilerPreparationProtocol.writeResponse(DataOutputStream(prepOut), prepRequest, original)
            val prepRead = ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(prepOut.toByteArray())), prepRequest)
            assertEquals(original.execArgvResolution, prepRead.execArgvResolution)
            assertEquals(original.openerExecutable, prepRead.openerExecutable)
        }

        val badFrame = TraceEventEncoder.encode(openEvent)
        val badInput = DataInputStream(ByteArrayInputStream(badFrame.copyOfRange(0, badFrame.size - 2)))
        badInput.readInt()
        assertIs<TraceEventDecodeResult.ProtocolViolation>(TraceEventDecoder.decodeBody(badInput, 7))
    }

    @Test
    fun `ProfilerTraceListener deduplication separates distinct exec argvs and distinct opener executables`() {
        val execOne =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "EXECVE",
                args = emptyList(),
                pathResolution = PathResolution.Resolved(listOf("/bin/echo")),
                connectResolution = ConnectResolution.NotApplicable,
                execArgvResolution = ExecArgvResolution.Resolved(listOf("/bin/echo", "one")),
            )
        val execTwo =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "EXECVE",
                args = emptyList(),
                pathResolution = PathResolution.Resolved(listOf("/bin/echo")),
                connectResolution = ConnectResolution.NotApplicable,
                execArgvResolution = ExecArgvResolution.Resolved(listOf("/bin/echo", "two")),
            )
        val openProcA =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "OPENAT",
                args = listOf(-100L, 10L, 0L),
                pathResolution = PathResolution.Resolved(listOf("/etc/shared")),
                connectResolution = ConnectResolution.NotApplicable,
                openerExecutable = "/bin/a",
            )
        val openProcB =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                tid = Tid(7),
                syscallName = "OPENAT",
                args = listOf(-100L, 10L, 0L),
                pathResolution = PathResolution.Resolved(listOf("/etc/shared")),
                connectResolution = ConnectResolution.NotApplicable,
                openerExecutable = "/bin/b",
            )

        val frames = listOf(execOne, execTwo, openProcA, openProcB).map { TraceEventEncoder.encode(it) }
        val bytes = byteArrayOf(0xAC.toByte()) + frames.flatMap { it.toList() }.toByteArray()
        val input = ByteArrayInputStream(bytes)
        val eof = CountDownLatch(1)
        val acks = AtomicInteger(0)
        val native =
            MockNativeEngine(
                memory =
                    object : MockNativeMemory() {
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

        val evidence = BoundedSessionEvidence(captureStackTraces = false)
        ProfilerTraceListener(
            socketFd = TestFileDescriptors.replace<FileDescriptorRole.UnixSocket>(325),
            accumulatedLogs = mutableListOf(),
            stackTracesMap = null,
            pathCache = ConcurrentHashMap(),
            threadFor = { null },
            native = native,
            evidence = evidence,
            maxDedupEntries = 32,
        ).retireAfter { listener ->
            listener.start {}
            assertTrue(eof.await(5, TimeUnit.SECONDS))
        }

        assertEquals(4, acks.get())
        val logs = evidence.snapshotLogs()
        assertEquals(4, logs.size)
        val execLogs = logs.filterIsInstance<TraceEvent.Exec>()
        assertEquals(setOf(listOf("/bin/echo", "one"), listOf("/bin/echo", "two")), execLogs.map { it.argv }.toSet())
        val openLogs = logs.filterIsInstance<TraceEvent.Open>()
        assertEquals(setOf("/bin/a", "/bin/b"), openLogs.map { it.openerExecutable }.toSet())
    }
}
