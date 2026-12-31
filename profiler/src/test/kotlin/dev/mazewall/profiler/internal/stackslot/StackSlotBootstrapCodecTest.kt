package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.LinuxNative.SyscallHandledState
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.profiler.internal.engine.ProfilerMemoryReader
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class StackSlotBootstrapCodecTest {
    private val noOpMemoryReader =
        object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readBytes(
                tid: Tid,
                remoteAddr: Long,
                len: Int,
            ): ByteArray? = null
        }

    private fun validBootstrapBytes(pid: Int): ByteArray {
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.BOOTSTRAP_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, JvmtiStackSlotReader.BOOTSTRAP_MAGIC)
        buf.putInt(4, JvmtiStackSlotReader.BOOTSTRAP_VERSION)
        buf.putInt(8, pid)
        buf.putInt(12, 4)
        buf.putLong(16, 0x1000_0000L)
        buf.putLong(24, 0x2000_0000L)
        buf.putInt(32, JvmtiStackSlotReader.SLOT_BYTES)
        buf.putInt(36, JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        buf.putLong(40, 1L)
        buf.putLong(48, 0x3000_0000L)
        buf.putLong(56, 0L)
        return buf.array()
    }

    private fun writeBootstrapFile(
        dir: Path,
        pid: Int = ProcessHandle.current().pid().toInt(),
    ): Path {
        val path = dir.resolve("bootstrap.mwss")
        Files.write(path, validBootstrapBytes(pid))
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        return path
    }

    private fun engineWithEofInjections(
        actual: NativeEngine,
        eofResults: ArrayDeque<LinuxNative.SyscallResult<Long, SyscallHandledState.Unhandled>>,
    ): Pair<NativeEngine, () -> Int> {
        var eofAttempts = 0
        val wrapped =
            object : NativeEngine by actual {
                override val memory: NativeMemory =
                    object : NativeMemory by actual.memory {
                        override fun read(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            buf: ManagedSegment,
                            count: Long,
                        ): LinuxNative.SyscallResult<Long, SyscallHandledState.Unhandled> {
                            if (count == 1L && eofResults.isNotEmpty()) {
                                eofAttempts++
                                return eofResults.removeFirst()
                            }
                            return actual.memory.read(fd, buf, count)
                        }
                    }
            }
        return wrapped to { eofAttempts }
    }

    @Test
    fun `retries EINTR during EOF check and succeeds when next read returns 0`(
        @TempDir tempDir: Path,
    ) {
        val actual = LinuxNative.snapshot()
        val file = writeBootstrapFile(tempDir)
        val eofQueue =
            ArrayDeque<LinuxNative.SyscallResult<Long, SyscallHandledState.Unhandled>>(
                listOf(
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L),
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L),
                ),
            )
        val (engine, eofAttempts) = engineWithEofInjections(actual, eofQueue)

        val outcome = StackSlotBootstrapCodec.readBootstrapViaNativeEngine(engine, Arch.current(), file)
        assertIs<JvmtiStackSlotReader.BootstrapReadOutcome.Bytes>(outcome)
        assertEquals(JvmtiStackSlotReader.BOOTSTRAP_BYTES, outcome.data.size)
        assertEquals(2, eofAttempts())
    }

    @Test
    fun `retries EINTR on EOF check then rejects trailing bytes or non-EINTR error`(
        @TempDir tempDir: Path,
    ) {
        val actual = LinuxNative.snapshot()
        val file = writeBootstrapFile(tempDir)

        val trailingQueue =
            ArrayDeque<LinuxNative.SyscallResult<Long, SyscallHandledState.Unhandled>>(
                listOf(
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L),
                    LinuxNative.SyscallResult.Success(1L),
                ),
            )
        val (trailingEngine, trailingAttempts) = engineWithEofInjections(actual, trailingQueue)
        val trailing = StackSlotBootstrapCodec.readBootstrapViaNativeEngine(trailingEngine, Arch.current(), file)
        val trailingRejected = assertIs<JvmtiStackSlotReader.BootstrapReadOutcome.Rejected>(trailing)
        assertEquals("bootstrap_trailing_bytes", trailingRejected.reason)
        assertEquals(2, trailingAttempts())

        val errorQueue =
            ArrayDeque<LinuxNative.SyscallResult<Long, SyscallHandledState.Unhandled>>(
                listOf(
                    LinuxNative.SyscallResult.Error(NativeConstants.EINTR, -1L),
                    LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L),
                ),
            )
        val (errorEngine, errorAttempts) = engineWithEofInjections(actual, errorQueue)
        val err = StackSlotBootstrapCodec.readBootstrapViaNativeEngine(errorEngine, Arch.current(), file)
        val errRejected = assertIs<JvmtiStackSlotReader.BootstrapReadOutcome.Rejected>(err)
        assertEquals("bootstrap_eof_check_failed:errno=${NativeConstants.EIO}", errRejected.reason)
        assertEquals(2, errorAttempts())
    }

    @Test
    fun `maps pre-VMInit ENOENT to Pending and Unknown without inflating torn_or_unavailable`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val missing = tempDir.resolve("not-yet-created.mwss")

        val codecOutcome =
            StackSlotBootstrapCodec.readBootstrapViaNativeEngine(engine, Arch.current(), missing)
        assertEquals(JvmtiStackSlotReader.BootstrapReadOutcome.Pending, codecOutcome)

        val reader = JvmtiStackSlotReader(missing, noOpMemoryReader, engine)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(1)) } }
        assertIs<StackSlotReadResult.Unknown>(result)
        assertEquals(false, reader.wasBootstrapLoaded())
        assertEquals(1, reader.bootstrapPendingCount())
    }

    @Test
    fun `keeps non-ENOENT open failure as Rejected and TornOrUnavailable`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val target = writeBootstrapFile(tempDir)
        val symlink = tempDir.resolve("symlink.mwss")
        Files.createSymbolicLink(symlink, target)

        val reader = JvmtiStackSlotReader(symlink, noOpMemoryReader, engine)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(1)) } }
        val torn = assertIs<StackSlotReadResult.TornOrUnavailable>(result)
        assertTrue(torn.reason.contains("bootstrap_open_failed"), "unexpected reason: ${torn.reason}")
    }
}
