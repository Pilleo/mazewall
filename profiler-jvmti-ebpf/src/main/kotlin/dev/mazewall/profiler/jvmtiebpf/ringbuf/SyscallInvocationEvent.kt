package dev.mazewall.profiler.jvmtiebpf.ringbuf

import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Inbound kernel-captured syscall operand evidence (ADR-006 sealed parse-once ADT). */
internal sealed interface CapturedOperand {
    data object None : CapturedOperand

    data class Path(
        val path: String?,
        val truncated: Boolean,
        val readFailed: Boolean,
    ) : CapturedOperand

    data class TwoPaths(
        val first: Path,
        val second: Path,
    ) : CapturedOperand

    data class OpenAt2(
        val path: String?,
        val pathTruncated: Boolean,
        val pathReadFailed: Boolean,
        val openHowFlags: Long?,
        val openHowMode: Long?,
        val openHowResolve: Long?,
        val openHowSize: Long,
        val openHowReadFailed: Boolean,
    ) : CapturedOperand

    class SockAddr(
        bytes: ByteArray,
        val originalLength: Int,
        val truncated: Boolean,
        val readFailed: Boolean,
    ) : CapturedOperand {
        private val storedBytes: ByteArray = bytes.copyOf()

        val bytes: ByteArray
            get() = storedBytes.copyOf()

        override fun equals(other: Any?): Boolean =
            other is SockAddr &&
                storedBytes.contentEquals(other.storedBytes) &&
                originalLength == other.originalLength &&
                truncated == other.truncated &&
                readFailed == other.readFailed

        override fun hashCode(): Int {
            var result = storedBytes.contentHashCode()
            result = 31 * result + originalLength
            result = 31 * result + truncated.hashCode()
            result = 31 * result + readFailed.hashCode()
            return result
        }

        override fun toString(): String = "SockAddr(bytes=${storedBytes.size}B, originalLength=$originalLength, truncated=$truncated, readFailed=$readFailed)"
    }

    data class Unknown(
        val rawKind: Int,
        val rawFlags: Int,
    ) : CapturedOperand
}

/**
 * Ringbuf record from the invocation-aware Tier E program. Not Bill-of-Behavior evidence.
 * Join to a Java stack by [invocationId] only; timestamp correlation is invalid.
 */
internal class SyscallInvocationEvent private constructor(
    public val ktimeNs: ULong,
    public val tgid: UInt,
    public val tid: UInt,
    public val syscallNr: Int,
    public val flags: Int,
    public val invocationId: ULong,
    public val sequence: ULong,
    private val ownedArgs: LongArray,
    private val eagerArgumentView: Boolean,
    public val operand: CapturedOperand = CapturedOperand.None,
) {
    public constructor(
        ktimeNs: ULong,
        tgid: UInt,
        tid: UInt,
        syscallNr: Int,
        flags: Int,
        invocationId: ULong,
        sequence: ULong,
        args: List<ULong>,
        operand: CapturedOperand = CapturedOperand.None,
    ) : this(ktimeNs, tgid, tid, syscallNr, flags, invocationId, sequence, copyArguments(args), false, operand)

    /**
     * Compatibility view over event-owned primitive arguments.
     *
     * The collector transfers [ownedArgs] directly into its immutable attribution record, so
     * eagerly boxing a list here would be an unused allocation on every production event.
     */
    private var argsView: List<ULong>? = null
    public val args: List<ULong>
        get() = argsView ?: OwnedULongArguments(ownedArgs).also { argsView = it }
    private var argumentsTransferred: Boolean = false

    init {
        require(ownedArgs.size == ARGUMENT_COUNT) { "syscall event needs exactly $ARGUMENT_COUNT arguments" }
        if (eagerArgumentView) argsView = OwnedULongArguments(ownedArgs)
    }

    /**
     * Transfers the owned primitive storage to the one attribution built from this event.
     * The read-only [args] compatibility view remains valid because attribution state never
     * mutates the transferred array.
     */
    internal fun takeOwnedArguments(): LongArray {
        check(!argumentsTransferred) { "syscall event arguments were already transferred" }
        argumentsTransferred = true
        return ownedArgs
    }

    override fun equals(other: Any?): Boolean =
        other is SyscallInvocationEvent &&
            ktimeNs == other.ktimeNs &&
            tgid == other.tgid &&
            tid == other.tid &&
            syscallNr == other.syscallNr &&
            flags == other.flags &&
            invocationId == other.invocationId &&
            sequence == other.sequence &&
            args == other.args &&
            operand == other.operand

    override fun hashCode(): Int = listOf(ktimeNs, tgid, tid, syscallNr, flags, invocationId, sequence, args, operand).hashCode()

    public companion object {
        public const val ARGUMENT_COUNT: Int = 6
        public const val FLAG_VTHREAD_EXPERIMENTAL: Int = 1
        public const val FLAG_ARGUMENT_READ_FAILED: Int = 1 shl 1

        /** Benchmark-only diagnostic: a target syscall had no task-storage attribution state. */
        public const val FLAG_TASK_STORAGE_UNAVAILABLE: Int = 1 shl 2

        /** Benchmark-only diagnostic: marker attachment was removed before sys_enter. */
        public const val FLAG_MARKER_DETACHED: Int = 1 shl 3

        /** Benchmark-only diagnostic: task storage belongs to a stale marker attachment generation. */
        public const val FLAG_STALE_MARKER_GENERATION: Int = 1 shl 4

        /** Benchmark-only diagnostic: task storage existed but held no active invocation. */
        public const val FLAG_INACTIVE_INVOCATION: Int = 1 shl 5

        /** Benchmark-only diagnostic: BPF could not obtain the current task marker state. */
        public const val FLAG_MARKER_STATE_UNAVAILABLE: Int = 1 shl 6
        public const val SIZE_BYTES: Int = 88
        public const val EXTENDED_SIZE_BYTES: Int = 352
        public const val OFF_OPERAND_META: Int = 88
        public const val OFF_OPERAND_AUX: Int = 92
        public const val OFF_OPERAND_PAYLOAD: Int = 96
        public const val OPERAND_PAYLOAD_BYTES: Int = 256
        public const val TWO_PATH_SLOT_BYTES: Int = 128
        public const val OPEN_HOW_BYTES: Int = 24
        public const val OPENAT2_PATH_OFFSET: Int = 120
        public const val OPENAT2_PATH_BYTES: Int = 232
        public const val SOCKADDR_MAX_BYTES: Int = 128

        public const val OPERAND_KIND_NONE: Int = 0
        public const val OPERAND_KIND_PATH: Int = 1
        public const val OPERAND_KIND_OPENAT2: Int = 2
        public const val OPERAND_KIND_SOCKADDR: Int = 3
        public const val OPERAND_KIND_TWO_PATHS: Int = 4

        public const val OPERAND_FLAG_READ_FAILED: Int = 1 shl 0
        public const val OPERAND_FLAG_TRUNCATED: Int = 1 shl 1
        public const val OPERAND_FLAG_AUX_READ_FAILED: Int = 1 shl 2
        public const val OPERAND_FLAG_AUX_TRUNCATED: Int = 1 shl 3

        private const val KIND_MASK: Int = 0xFF
        private const val FLAGS_SHIFT: Int = 8
        private const val FLAGS_MASK: Int = 0xFF
        private const val LEN_SHIFT: Int = 16
        private const val LEN_MASK: Int = 0xFFFF
        private const val OFF_OPEN_HOW_FLAGS: Int = 96
        private const val OFF_OPEN_HOW_MODE: Int = 104
        private const val OFF_OPEN_HOW_RESOLVE: Int = 112
        private const val OFF_SECOND_PATH: Int = 224

        private const val OFF_KTIME: Int = 0
        private const val OFF_TGID: Int = 8
        private const val OFF_TID: Int = 12
        private const val OFF_SYSCALL_NR: Int = 16
        private const val OFF_FLAGS: Int = 20
        private const val OFF_INVOCATION_ID: Int = 24
        private const val OFF_SEQUENCE: Int = 32
        private const val OFF_ARGS: Int = 40
        private val INT_LE = ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN)
        private val LONG_LE = ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.LITTLE_ENDIAN)

        public fun fromBytes(
            bytes: ByteArray,
            eagerArgumentView: Boolean = false,
        ): SyscallInvocationEvent {
            require(bytes.size == SIZE_BYTES || bytes.size == EXTENDED_SIZE_BYTES) {
                "syscall invocation event needs $SIZE_BYTES or $EXTENDED_SIZE_BYTES bytes, got ${bytes.size}"
            }
            val ownedArgs = LongArray(ARGUMENT_COUNT) { index -> u64(bytes, OFF_ARGS + index * Long.SIZE_BYTES).toLong() }
            val operand =
                if (bytes.size == EXTENDED_SIZE_BYTES) {
                    decodeOperand(
                        meta = u32(bytes, OFF_OPERAND_META).toInt(),
                        aux = u32(bytes, OFF_OPERAND_AUX).toInt(),
                        openHowSize = ownedArgs[3],
                        readU64 = { offset -> u64(bytes, offset).toLong() },
                        copyRange = { offset, length -> bytes.copyOfRange(offset, offset + length) },
                    )
                } else {
                    CapturedOperand.None
                }
            return fromOwnedArguments(
                ktimeNs = u64(bytes, OFF_KTIME),
                tgid = u32(bytes, OFF_TGID),
                tid = u32(bytes, OFF_TID),
                syscallNr = u32(bytes, OFF_SYSCALL_NR).toInt(),
                flags = u32(bytes, OFF_FLAGS).toInt(),
                invocationId = u64(bytes, OFF_INVOCATION_ID),
                sequence = u64(bytes, OFF_SEQUENCE),
                ownedArgs = ownedArgs,
                eagerArgumentView = eagerArgumentView,
                operand = operand,
            )
        }

        /** Copies an event from a callback-scoped ring-buffer slice into immutable JVM state. */
        internal fun fromSegment(
            segment: MemorySegment,
            legacyArgumentListConstruction: Boolean = false,
            eagerArgumentView: Boolean = false,
        ): SyscallInvocationEvent {
            val byteSize = segment.byteSize()
            require(byteSize == SIZE_BYTES.toLong() || byteSize == EXTENDED_SIZE_BYTES.toLong()) {
                "syscall invocation event needs $SIZE_BYTES or $EXTENDED_SIZE_BYTES bytes, got $byteSize"
            }
            val ktimeNs = u64(segment, OFF_KTIME)
            val tgid = u32(segment, OFF_TGID)
            val tid = u32(segment, OFF_TID)
            val syscallNr = u32(segment, OFF_SYSCALL_NR).toInt()
            val flags = u32(segment, OFF_FLAGS).toInt()
            val invocationId = u64(segment, OFF_INVOCATION_ID)
            val sequence = u64(segment, OFF_SEQUENCE)
            val ownedArgs = LongArray(ARGUMENT_COUNT) { index -> u64(segment, OFF_ARGS + index * Long.SIZE_BYTES).toLong() }
            val operand =
                if (byteSize == EXTENDED_SIZE_BYTES.toLong()) {
                    decodeOperand(
                        meta = u32(segment, OFF_OPERAND_META).toInt(),
                        aux = u32(segment, OFF_OPERAND_AUX).toInt(),
                        openHowSize = ownedArgs[3],
                        readU64 = { offset -> u64(segment, offset).toLong() },
                        copyRange = { offset, length ->
                            segment.asSlice(offset.toLong(), length.toLong()).toArray(ValueLayout.JAVA_BYTE)
                        },
                    )
                } else {
                    CapturedOperand.None
                }
            if (legacyArgumentListConstruction) {
                return SyscallInvocationEvent(
                    ktimeNs = ktimeNs,
                    tgid = tgid,
                    tid = tid,
                    syscallNr = syscallNr,
                    flags = flags,
                    invocationId = invocationId,
                    sequence = sequence,
                    args = List(ARGUMENT_COUNT) { index -> ownedArgs[index].toULong() },
                    operand = operand,
                )
            }
            return fromOwnedArguments(
                ktimeNs = ktimeNs,
                tgid = tgid,
                tid = tid,
                syscallNr = syscallNr,
                flags = flags,
                invocationId = invocationId,
                sequence = sequence,
                ownedArgs = ownedArgs,
                eagerArgumentView = eagerArgumentView,
                operand = operand,
            )
        }

        internal fun fromOwnedArguments(
            ktimeNs: ULong,
            tgid: UInt,
            tid: UInt,
            syscallNr: Int,
            flags: Int,
            invocationId: ULong,
            sequence: ULong,
            ownedArgs: LongArray,
            eagerArgumentView: Boolean = false,
            operand: CapturedOperand = CapturedOperand.None,
        ): SyscallInvocationEvent = SyscallInvocationEvent(ktimeNs, tgid, tid, syscallNr, flags, invocationId, sequence, ownedArgs, eagerArgumentView, operand)

        private fun decodeOperand(
            meta: Int,
            aux: Int,
            openHowSize: Long,
            readU64: (Int) -> Long,
            copyRange: (Int, Int) -> ByteArray,
        ): CapturedOperand {
            val kind = meta and KIND_MASK
            val opFlags = (meta ushr FLAGS_SHIFT) and FLAGS_MASK
            val primaryLen = (meta ushr LEN_SHIFT) and LEN_MASK
            val readFailed = opFlags and OPERAND_FLAG_READ_FAILED != 0
            val truncated = opFlags and OPERAND_FLAG_TRUNCATED != 0
            val auxReadFailed = opFlags and OPERAND_FLAG_AUX_READ_FAILED != 0
            val auxTruncated = opFlags and OPERAND_FLAG_AUX_TRUNCATED != 0
            return when (kind) {
                OPERAND_KIND_NONE -> CapturedOperand.None
                OPERAND_KIND_PATH ->
                    decodePath(
                        offset = OFF_OPERAND_PAYLOAD,
                        maxBytes = OPERAND_PAYLOAD_BYTES,
                        rawLen = primaryLen,
                        truncated = truncated,
                        readFailed = readFailed,
                        copyRange = copyRange,
                    )
                OPERAND_KIND_TWO_PATHS ->
                    CapturedOperand.TwoPaths(
                        first =
                            decodePath(
                                offset = OFF_OPERAND_PAYLOAD,
                                maxBytes = TWO_PATH_SLOT_BYTES,
                                rawLen = primaryLen,
                                truncated = truncated,
                                readFailed = readFailed,
                                copyRange = copyRange,
                            ),
                        second =
                            decodePath(
                                offset = OFF_SECOND_PATH,
                                maxBytes = TWO_PATH_SLOT_BYTES,
                                rawLen = aux and LEN_MASK,
                                truncated = auxTruncated,
                                readFailed = auxReadFailed,
                                copyRange = copyRange,
                            ),
                    )
                OPERAND_KIND_OPENAT2 -> {
                    val decodedPath =
                        decodePath(
                            offset = OPENAT2_PATH_OFFSET,
                            maxBytes = OPENAT2_PATH_BYTES,
                            rawLen = primaryLen,
                            truncated = truncated,
                            readFailed = readFailed,
                            copyRange = copyRange,
                        )
                    CapturedOperand.OpenAt2(
                        path = decodedPath.path,
                        pathTruncated = decodedPath.truncated,
                        pathReadFailed = decodedPath.readFailed,
                        openHowFlags = if (auxReadFailed) null else readU64(OFF_OPEN_HOW_FLAGS),
                        openHowMode = if (auxReadFailed) null else readU64(OFF_OPEN_HOW_MODE),
                        openHowResolve = if (auxReadFailed) null else readU64(OFF_OPEN_HOW_RESOLVE),
                        openHowSize = openHowSize,
                        openHowReadFailed = auxReadFailed,
                    )
                }
                OPERAND_KIND_SOCKADDR -> {
                    if (readFailed || primaryLen > SOCKADDR_MAX_BYTES) {
                        CapturedOperand.SockAddr(ByteArray(0), aux, truncated = truncated, readFailed = true)
                    } else {
                        val bytes = if (primaryLen == 0) ByteArray(0) else copyRange(OFF_OPERAND_PAYLOAD, primaryLen)
                        CapturedOperand.SockAddr(bytes, aux, truncated = truncated, readFailed = false)
                    }
                }
                else -> CapturedOperand.Unknown(kind, opFlags)
            }
        }

        private fun decodePath(
            offset: Int,
            maxBytes: Int,
            rawLen: Int,
            truncated: Boolean,
            readFailed: Boolean,
            copyRange: (Int, Int) -> ByteArray,
        ): CapturedOperand.Path {
            if (readFailed || rawLen !in 1..maxBytes) {
                return CapturedOperand.Path(path = null, truncated = truncated, readFailed = true)
            }
            val raw = copyRange(offset, rawLen)
            val end = if (raw[raw.lastIndex] == 0.toByte()) raw.lastIndex else raw.size
            return try {
                val decoder =
                    Charsets.UTF_8
                        .newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                val decoded = decoder.decode(ByteBuffer.wrap(raw, 0, end)).toString()
                CapturedOperand.Path(path = decoded, truncated = truncated, readFailed = false)
            } catch (_: CharacterCodingException) {
                CapturedOperand.Path(path = null, truncated = truncated, readFailed = true)
            }
        }

        private fun copyArguments(args: List<ULong>): LongArray {
            require(args.size == ARGUMENT_COUNT) { "syscall event needs exactly $ARGUMENT_COUNT arguments" }
            return LongArray(ARGUMENT_COUNT) { index -> args[index].toLong() }
        }

        private fun u32(
            bytes: ByteArray,
            offset: Int,
        ): UInt {
            var value = 0u
            repeat(Int.SIZE_BYTES) { index -> value = value or ((bytes[offset + index].toUInt() and 0xFFu) shl (index * 8)) }
            return value
        }

        private fun u64(
            bytes: ByteArray,
            offset: Int,
        ): ULong {
            var value = 0uL
            repeat(Long.SIZE_BYTES) { index -> value = value or ((bytes[offset + index].toULong() and 0xFFuL) shl (index * 8)) }
            return value
        }

        private fun u32(
            segment: MemorySegment,
            offset: Int,
        ): UInt = segment.get(INT_LE, offset.toLong()).toUInt()

        private fun u64(
            segment: MemorySegment,
            offset: Int,
        ): ULong = segment.get(LONG_LE, offset.toLong()).toULong()
    }
}

/** Read-only boxed view over the primitive arguments owned by one ring event. */
private class OwnedULongArguments(
    private val values: LongArray,
) : java.util.AbstractList<ULong>() {
    override val size: Int
        get() = values.size

    override fun get(index: Int): ULong = values[index].toULong()
}
