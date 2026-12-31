package dev.mazewall.profiler.internal.stackslot

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

private typealias GenericOwnedFd =
    FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>

internal data class BootstrapHeader(
    val pid: Int,
    val maxSlots: Int,
    val slotsAddr: Long,
    val dictAddr: Long,
    val tidsDirAddr: Long,
    val slotStride: Int,
    val dictBytes: Int,
    val generation: Long,
)

internal object StackSlotBootstrapCodec {
    private const val MAX_ALLOWED_SLOTS = 4096
    private const val UINT32_MASK = 0xFFFF_FFFFL
    private const val SLOTS_ALIGN_MASK = 63L
    private const val DICT_ALIGN_MASK = 7L
    private const val TID_DIR_ALIGN_MASK = 63L
    private const val GROUP_OTHER_PERM_MASK = 0b000_111_111
    private const val PERM_BITS_MASK = 0b111_111_111
    private const val OCTAL_RADIX = 8
    private const val ASCII_PRINTABLE_MIN = 0x20
    private const val ASCII_DEL = 0x7F
    private const val PROC_STAT_STARTTIME_INDEX = 19

    private const val BS_MAGIC_OFFSET = 0
    private const val BS_VERSION_OFFSET = 4
    private const val BS_PID_OFFSET = 8
    private const val BS_MAX_SLOTS_OFFSET = 12
    private const val BS_SLOTS_ADDR_OFFSET = 16
    private const val BS_DICT_ADDR_OFFSET = 24
    private const val BS_SLOT_STRIDE_OFFSET = 32
    private const val BS_DICT_BYTES_OFFSET = 36
    private const val BS_GENERATION_OFFSET = 40
    private const val BS_TIDS_DIR_ADDR_OFFSET = 48
    private const val BS_RESERVED_OFFSET = 56

    fun readBootstrapViaNativeEngine(
        engine: NativeEngine,
        arch: Arch,
        bootstrapPath: Path,
    ): JvmtiStackSlotReader.BootstrapReadOutcome {
        val flags =
            NativeConstants.O_RDONLY or NativeConstants.O_NOFOLLOW or NativeConstants.O_NONBLOCK.toInt() or NativeConstants.O_CLOEXEC
        return NativeArena.ofConfined().use { arena ->
            val fd =
                try {
                    engine.fileSystem
                        .open(arena.allocateFrom(bootstrapPath.toString()), OpenFlags(flags), 0)
                        .getFdOrThrow("open(bootstrap.mwss)", FileDescriptorRole.Generic)
                } catch (ex: NativeSyscallException) {
                    return@use if (ex.errno == NativeConstants.ENOENT) {
                        JvmtiStackSlotReader.BootstrapReadOutcome.Pending
                    } else {
                        JvmtiStackSlotReader.BootstrapReadOutcome.Rejected("bootstrap_open_failed:errno=${ex.errno}")
                    }
                }
            try {
                readAndValidateFd(engine, arch, fd, arena)
            } finally {
                if (fd.isLiveForIo()) fd.close(engine.fileSystem)
            }
        }
    }

    private fun readAndValidateFd(
        engine: NativeEngine,
        arch: Arch,
        fd: GenericOwnedFd,
        arena: NativeArena,
    ): JvmtiStackSlotReader.BootstrapReadOutcome {
        val statBuf = arena.allocate(Layouts.STAT_SIZE, Long.SIZE_BYTES.toLong())
        val fstatRes = engine.fileSystem.fstat(fd, statBuf)
        if (fstatRes !is LinuxNative.SyscallResult.Success) {
            return JvmtiStackSlotReader.BootstrapReadOutcome.Rejected(
                "bootstrap_fstat_failed:errno=${(fstatRes as LinuxNative.SyscallResult.Error).errno}",
            )
        }
        val statError = validateStat(engine, arch, statBuf)
        return if (statError != null) JvmtiStackSlotReader.BootstrapReadOutcome.Rejected(statError) else readExactBytes(engine, fd, arena)
    }

    private fun validateStat(
        engine: NativeEngine,
        arch: Arch,
        statBuf: ManagedSegment,
    ): String? {
        val stMode = statBuf.readInt(Layouts.STAT_MODE_OFFSET)
        val stUid = statBuf.readInt(Layouts.STAT_UID_OFFSET).toLong() and UINT32_MASK
        val stSize = statBuf.readLong(Layouts.STAT_SIZE_OFFSET)
        val euidRes = engine.raw.syscall(arch[Syscall.GETEUID].toLong())
        if (euidRes !is LinuxNative.SyscallResult.Success) return "bootstrap_geteuid_failed"
        return when {
            (stMode and NativeConstants.S_IFMT) != NativeConstants.S_IFREG -> "bootstrap_not_regular_file"
            stUid != euidRes.value -> "bootstrap_owner_mismatch:uid=$stUid,euid=${euidRes.value}"
            (stMode and GROUP_OTHER_PERM_MASK) != 0 -> "bootstrap_insecure_mode:0${(stMode and PERM_BITS_MASK).toString(OCTAL_RADIX)}"
            stSize != JvmtiStackSlotReader.BOOTSTRAP_BYTES.toLong() -> "bootstrap_invalid_size:$stSize"
            else -> null
        }
    }

    internal fun readExactBytes(
        engine: NativeEngine,
        fd: GenericOwnedFd,
        arena: NativeArena,
    ): JvmtiStackSlotReader.BootstrapReadOutcome {
        val size = JvmtiStackSlotReader.BOOTSTRAP_BYTES
        val buf = ByteArray(size)
        val scratch = arena.allocate(size.toLong() + 1L, Long.SIZE_BYTES.toLong())
        val fillError = fillBuffer(engine, fd, scratch, buf, size)
        return fillError ?: verifyEofWithEintrRetry(engine, fd, scratch, buf)
    }

    private fun fillBuffer(
        engine: NativeEngine,
        fd: GenericOwnedFd,
        scratch: ManagedSegment,
        buf: ByteArray,
        size: Int,
    ): JvmtiStackSlotReader.BootstrapReadOutcome.Rejected? {
        var offset = 0
        while (offset < size) {
            when (val res = engine.memory.read(fd, scratch, (size - offset).toLong())) {
                is LinuxNative.SyscallResult.Error ->
                    if (res.errno != NativeConstants.EINTR) {
                        return JvmtiStackSlotReader.BootstrapReadOutcome.Rejected("bootstrap_read_failed:errno=${res.errno}")
                    }
                is LinuxNative.SyscallResult.Success -> {
                    val count = res.value.toInt()
                    if (count <= 0) return JvmtiStackSlotReader.BootstrapReadOutcome.Rejected("bootstrap_short_read:$offset")
                    ManagedSegment.copy(scratch, 0L, buf, offset, count)
                    offset += count
                }
            }
        }
        return null
    }

    private fun verifyEofWithEintrRetry(
        engine: NativeEngine,
        fd: GenericOwnedFd,
        scratch: ManagedSegment,
        buf: ByteArray,
    ): JvmtiStackSlotReader.BootstrapReadOutcome {
        while (true) {
            when (val extra = engine.memory.read(fd, scratch, 1L)) {
                is LinuxNative.SyscallResult.Success ->
                    return if (extra.value == 0L) {
                        JvmtiStackSlotReader.BootstrapReadOutcome.Bytes(buf)
                    } else {
                        JvmtiStackSlotReader.BootstrapReadOutcome.Rejected("bootstrap_trailing_bytes")
                    }
                is LinuxNative.SyscallResult.Error ->
                    if (extra.errno != NativeConstants.EINTR) {
                        return JvmtiStackSlotReader.BootstrapReadOutcome.Rejected("bootstrap_eof_check_failed:errno=${extra.errno}")
                    }
            }
        }
    }

    fun parseBootstrap(bytes: ByteArray): BootstrapHeader? {
        if (bytes.size != JvmtiStackSlotReader.BOOTSTRAP_BYTES) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val pid = buf.getInt(BS_PID_OFFSET)
        val maxSlots = buf.getInt(BS_MAX_SLOTS_OFFSET)
        val slotsAddr = buf.getLong(BS_SLOTS_ADDR_OFFSET)
        val dictAddr = buf.getLong(BS_DICT_ADDR_OFFSET)
        val tidsDirAddr = buf.getLong(BS_TIDS_DIR_ADDR_OFFSET)
        val reserved = buf.getLong(BS_RESERVED_OFFSET)
        val slotStride = buf.getInt(BS_SLOT_STRIDE_OFFSET)
        val dictBytes = buf.getInt(BS_DICT_BYTES_OFFSET)
        val valid =
            buf.getInt(BS_MAGIC_OFFSET) == JvmtiStackSlotReader.BOOTSTRAP_MAGIC &&
                buf.getInt(BS_VERSION_OFFSET) == JvmtiStackSlotReader.BOOTSTRAP_VERSION &&
                reserved == 0L &&
                pid > 0 &&
                maxSlots in 1..MAX_ALLOWED_SLOTS &&
                slotStride == JvmtiStackSlotReader.SLOT_BYTES &&
                dictBytes == JvmtiStackSlotReader.DICT_TOTAL_BYTES &&
                validateAddressRegions(slotsAddr, maxSlots, slotStride, dictAddr, dictBytes, tidsDirAddr)
        return if (valid) {
            BootstrapHeader(pid, maxSlots, slotsAddr, dictAddr, tidsDirAddr, slotStride, dictBytes, buf.getLong(BS_GENERATION_OFFSET))
        } else {
            null
        }
    }

    private fun validateAddressRegions(
        slotsAddr: Long,
        maxSlots: Int,
        slotStride: Int,
        dictAddr: Long,
        dictBytes: Int,
        tidsDirAddr: Long,
    ): Boolean {
        val maxAddr = JvmtiStackSlotReader.MAX_CANONICAL_USER_ADDR
        val basic =
            (slotsAddr and SLOTS_ALIGN_MASK) == 0L &&
                (dictAddr and DICT_ALIGN_MASK) == 0L &&
                (tidsDirAddr and TID_DIR_ALIGN_MASK) == 0L &&
                slotsAddr in 1L..maxAddr &&
                dictAddr in 1L..maxAddr &&
                tidsDirAddr in 1L..maxAddr
        if (!basic) return false
        return try {
            val slotsEnd = Math.addExact(slotsAddr, Math.multiplyExact(maxSlots.toLong(), slotStride.toLong()))
            val dictEnd = Math.addExact(dictAddr, dictBytes.toLong())
            val tidsDirPayloadBytes =
                Math.addExact(
                    JvmtiStackSlotReader.TID_DIR_HEADER_BYTES.toLong(),
                    Math.multiplyExact(maxSlots.toLong(), Int.SIZE_BYTES.toLong()),
                )
            val tidsDirBytes = Math.addExact(tidsDirPayloadBytes, TID_DIR_ALIGN_MASK) and TID_DIR_ALIGN_MASK.inv()
            val tidsDirEnd = Math.addExact(tidsDirAddr, tidsDirBytes)
            slotsEnd <= maxAddr &&
                dictEnd <= maxAddr &&
                tidsDirEnd <= maxAddr &&
                rangesDisjoint(slotsAddr, slotsEnd, dictAddr, dictEnd) &&
                rangesDisjoint(slotsAddr, slotsEnd, tidsDirAddr, tidsDirEnd) &&
                rangesDisjoint(dictAddr, dictEnd, tidsDirAddr, tidsDirEnd)
        } catch (_: ArithmeticException) {
            false
        }
    }

    private fun rangesDisjoint(
        startA: Long,
        endA: Long,
        startB: Long,
        endB: Long,
    ): Boolean = endA <= startB || endB <= startA

    fun isValidDictString(value: String): Boolean = value.isNotEmpty() && value.none { it.code < ASCII_PRINTABLE_MIN || it.code == ASCII_DEL }

    fun decodeStrictUtf8(bytes: ByteArray): String? =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }

    fun normalizeOwnerClassName(raw: String): String {
        val unwrapped = if (raw.startsWith('L') && raw.endsWith(';') && raw.length > 2) raw.substring(1, raw.length - 1) else raw
        return unwrapped.replace('/', '.')
    }

    fun readIntLe(
        bytes: ByteArray,
        offset: Int,
    ): Int = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(offset)

    fun readProcStarttimeTicks(pid: Int): Long? {
        if (pid <= 0) return null
        return try {
            val raw = Files.readString(Path.of("/proc/$pid/stat"))
            val closeParen = raw.lastIndexOf(')')
            if (closeParen < 0 || closeParen + 2 >= raw.length) return null
            raw
                .substring(closeParen + 2)
                .trim()
                .split(' ')
                .getOrNull(PROC_STAT_STARTTIME_INDEX)
                ?.toLongOrNull()
        } catch (_: IOException) {
            null
        }
    }

    fun procTaskExists(
        targetPid: Int,
        tid: Int,
    ): Boolean = targetPid > 0 && tid > 0 && Files.exists(Path.of("/proc/$targetPid/task/$tid"), LinkOption.NOFOLLOW_LINKS)
}
