package dev.mazewall.profiler.jvmtiebpf.attribution

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/**
 * Strict, bounded reader for the native agent's `MZOB` open-boundary sidecar.
 *
 * The sidecar is written once at `Agent_OnUnload` by `OpenBoundaryRecorder` when the agent runs with the
 * operator `open-boundary=<abs-path>` option (or the diagnostic `test-open-boundary=` option). It records every
 * `UnixNativeDispatcher.open0` and `openat0` call that crossed the JNI proxy, keyed by the same invocation id that
 * the `MZSE` stack definitions use. All integers are little-endian.
 *
 * Header (128 bytes): `0 "MZOB"`, `4 u16 version=1`, `6 u16 header_size=128`, `8 u32 record_size=384`,
 * `12 u32 capacity`, `16 u64 session`, `24 attempted`, `32 reserved`, `40 entered`, `48 returned`, `56 overflow`,
 * `64 clock_failures`, `72 input_failures`, `80 identity_failures`, `88 u64 producer_closed (0|1)`, `96 u64 pid`,
 * `104..127` must be zero. The file holds `min(reserved, capacity)` records and nothing else.
 *
 * Record (384 bytes): `0 u32 commit` (0 reserved-never-published, 1 entry only, 3 returned), `4 u32 failures`
 * (1 clock, 2 input, 4 identity, 8 original-absent), `8 u64 invocation_id`, `16 u64 ordinal`, `24 u32 pid`,
 * `28 u32 tid`, `32/40/48/56 u64` bridge start, bridge end, entry and return monotonic nanos, `64 u64 path_pointer`
 * (native address, diagnostic only), `72 u32 flags`, `76 u32 mode`, `80 s32 result` (meaningful only when
 * returned), `84 u32 path_length` (including the NUL), `88 u32 original_present`, `92..95` zero padding,
 * `96..351` NUL-terminated path (256 bytes), `352 u64 execution_id`, **`360 u32 binding`**
 * (0 legacy = open0, 1 open0, 2 openat0, 3 fis_open0, 4 fos_open0, 5 raf_open0), **`364 s32 dirfd`**
 * (`-1`/`-100` for open0/java.io; the directory descriptor for openat0), `368..383` zero.
 * Offsets `0..359` are the original v1 layout; `360..367` were zero padding before `binding`/`dirfd` were added.
 */
internal object OpenBoundaryFile {
    internal const val MAGIC_TEXT: String = "MZOB"
    internal const val VERSION: Int = 1
    internal const val HEADER_SIZE: Int = 128
    internal const val RECORD_SIZE: Int = 384
    internal const val MAX_CAPACITY: Int = 16_384
    internal const val MAX_PATH_BYTES: Int = 256

    private const val MAX_FILE_BYTES: Long = HEADER_SIZE.toLong() + MAX_CAPACITY.toLong() * RECORD_SIZE
    private const val FAILURE_MASK: Int = 0xf
    private const val COMMIT_UNPUBLISHED: Int = 0
    private const val COMMIT_ENTRY: Int = 1
    private const val COMMIT_RETURNED: Int = 3
    private const val BINDING_LEGACY: Int = 0
    private const val BINDING_OPEN0: Int = 1
    private const val BINDING_OPENAT0: Int = 2
    private const val BINDING_FIS_OPEN0: Int = 3
    private const val BINDING_FOS_OPEN0: Int = 4
    private const val BINDING_RAF_OPEN0: Int = 5
    private const val NO_DIRFD: Int = -1
    private const val AT_FDCWD: Int = -100
    private const val PRODUCER_CLOSED: Long = 1L

    private const val H_VERSION = 4
    private const val H_HEADER_SIZE = 6
    private const val H_RECORD_SIZE = 8
    private const val H_CAPACITY = 12
    private const val H_SESSION = 16
    private const val H_ATTEMPTED = 24
    private const val H_RESERVED = 32
    private const val H_ENTERED = 40
    private const val H_RETURNED = 48
    private const val H_OVERFLOW = 56
    private const val H_CLOCK_FAILURES = 64
    private const val H_INPUT_FAILURES = 72
    private const val H_IDENTITY_FAILURES = 80
    private const val H_PRODUCER_CLOSED = 88
    private const val H_PID = 96
    private const val H_RESERVED_ZERO = 104

    private const val R_FAILURES = 4
    private const val R_INVOCATION = 8
    private const val R_ORDINAL = 16
    private const val R_PID = 24
    private const val R_TID = 28
    private const val R_ENTRY_NANOS = 48
    private const val R_RETURN_NANOS = 56
    private const val R_FLAGS = 72
    private const val R_MODE = 76
    private const val R_RESULT = 80
    private const val R_PATH_LENGTH = 84
    private const val R_ORIGINAL_PRESENT = 88
    private const val R_PRE_PATH_PADDING = 92
    private const val R_PATH = 96
    private const val R_EXECUTION = 352
    private const val R_BINDING = 360
    private const val R_DIRFD = 364
    private const val R_TAIL_ZERO = 368

    /** Native JDK entry that produced a record. */
    internal enum class Binding { OPEN0, OPENAT0, FIS_OPEN0, FOS_OPEN0, RAF_OPEN0 }

    /** Publication state of a record at the time the sidecar was written. */
    internal enum class Commit { ENTRY_ONLY, RETURNED }

    /** Failure bits the recorder attached to one record; any set bit means the record's evidence is degraded. */
    @JvmInline
    internal value class Failures(
        val bits: Int,
    ) {
        init {
            require(bits and FAILURE_MASK.inv() == 0) { "unknown open-boundary failure bits 0x${bits.toString(HEX)}" }
        }

        val none: Boolean get() = bits == 0
        val clock: Boolean get() = bits and CLOCK != 0
        val input: Boolean get() = bits and INPUT != 0
        val identity: Boolean get() = bits and IDENTITY != 0
        val originalAbsent: Boolean get() = bits and ORIGINAL_ABSENT != 0

        private companion object {
            const val HEX = 16
            const val CLOCK = 1
            const val INPUT = 2
            const val IDENTITY = 4
            const val ORIGINAL_ABSENT = 8
        }
    }

    internal class Header(
        val session: Long,
        val capacity: Int,
        val attempted: Long,
        val reserved: Long,
        val entered: Long,
        val returned: Long,
        val overflow: Long,
        val clockFailures: Long,
        val inputFailures: Long,
        val identityFailures: Long,
        val producerClosed: Boolean,
        val pid: Long,
    )

    /**
     * One published open call. [path] is null when the agent could not read a path or it is not valid UTF-8;
     * [invocationId] and [executionId] are null when the recorder flagged an identity failure for the call.
     */
    internal class Record(
        val commit: Commit,
        val failures: Failures,
        val invocationId: InvocationId?,
        val ordinal: Long,
        val pid: Int,
        val tid: Int,
        val entryNanos: Long,
        val returnNanos: Long?,
        val flags: Int,
        val mode: Int,
        val result: Int?,
        val path: String?,
        val originalPresent: Boolean,
        val executionId: ExecutionId?,
        val binding: Binding,
        val dirfd: Int?,
    )

    internal class Contents(
        val header: Header,
        records: List<Record>,
        /** Slots reserved by a thread that never published them (lost evidence). */
        val unpublishedSlots: Int,
    ) {
        val records: List<Record> = java.util.List.copyOf(records)
    }

    internal fun read(path: Path): Contents =
        FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val size = channel.size()
            require(size in HEADER_SIZE..MAX_FILE_BYTES) { "open-boundary file size $size is outside $HEADER_SIZE..$MAX_FILE_BYTES" }
            val buffer = ByteBuffer.allocate(size.toInt())
            while (buffer.hasRemaining()) {
                require(channel.read(buffer) >= 0) { "open-boundary file ended before its advertised size" }
            }
            decode(buffer.array())
        }

    internal fun decode(bytes: ByteArray): Contents {
        require(bytes.size >= HEADER_SIZE) { "open-boundary file is shorter than its header" }
        val input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(String(bytes, 0, MAGIC_TEXT.length, StandardCharsets.US_ASCII) == MAGIC_TEXT) { "invalid open-boundary magic" }
        require(input.getShort(H_VERSION).toInt() == VERSION) { "unsupported open-boundary version ${input.getShort(H_VERSION)}" }
        require(input.getShort(H_HEADER_SIZE).toInt() == HEADER_SIZE) { "unexpected open-boundary header size" }
        require(input.getInt(H_RECORD_SIZE) == RECORD_SIZE) { "unexpected open-boundary record size" }
        val capacity = input.getInt(H_CAPACITY)
        require(capacity in 1..MAX_CAPACITY) { "open-boundary capacity $capacity is outside 1..$MAX_CAPACITY" }
        val producerClosed = input.getLong(H_PRODUCER_CLOSED)
        require(producerClosed == 0L || producerClosed == PRODUCER_CLOSED) { "invalid open-boundary producer_closed $producerClosed" }
        requireZero(bytes, H_RESERVED_ZERO, HEADER_SIZE, "open-boundary header reserved bytes")
        val header =
            Header(
                session = input.getLong(H_SESSION),
                capacity = capacity,
                attempted = unsignedCounter(input, H_ATTEMPTED, "attempted"),
                reserved = unsignedCounter(input, H_RESERVED, "reserved"),
                entered = unsignedCounter(input, H_ENTERED, "entered"),
                returned = unsignedCounter(input, H_RETURNED, "returned"),
                overflow = unsignedCounter(input, H_OVERFLOW, "overflow"),
                clockFailures = unsignedCounter(input, H_CLOCK_FAILURES, "clock_failures"),
                inputFailures = unsignedCounter(input, H_INPUT_FAILURES, "input_failures"),
                identityFailures = unsignedCounter(input, H_IDENTITY_FAILURES, "identity_failures"),
                producerClosed = producerClosed == PRODUCER_CLOSED,
                pid = unsignedCounter(input, H_PID, "pid"),
            )
        val recordCount = minOf(header.reserved, capacity.toLong())
        require(bytes.size.toLong() == HEADER_SIZE + recordCount * RECORD_SIZE) {
            "open-boundary file size ${bytes.size} does not match $recordCount advertised records"
        }
        val records = ArrayList<Record>(recordCount.toInt())
        var unpublished = 0
        for (index in 0 until recordCount.toInt()) {
            val base = HEADER_SIZE + index * RECORD_SIZE
            val record = decodeRecord(input, bytes, base, index)
            if (record == null) unpublished++ else records += record
        }
        return Contents(header, records, unpublished)
    }

    private fun decodeRecord(
        input: ByteBuffer,
        bytes: ByteArray,
        base: Int,
        index: Int,
    ): Record? {
        val commitValue = input.getInt(base)
        if (commitValue == COMMIT_UNPUBLISHED) {
            requireZero(bytes, base, base + RECORD_SIZE, "unpublished open-boundary record $index")
            return null
        }
        val commit =
            when (commitValue) {
                COMMIT_ENTRY -> Commit.ENTRY_ONLY
                COMMIT_RETURNED -> Commit.RETURNED
                else -> throw IllegalArgumentException("invalid open-boundary commit $commitValue in record $index")
            }
        requireZero(bytes, base + R_PRE_PATH_PADDING, base + R_PATH, "record $index pre-path padding")
        requireZero(bytes, base + R_TAIL_ZERO, base + RECORD_SIZE, "record $index tail padding")
        val failures = Failures(input.getInt(base + R_FAILURES))
        val binding = decodeBinding(input.getInt(base + R_BINDING), input.getInt(base + R_DIRFD), index)
        val dirfd = if (binding == Binding.OPENAT0) input.getInt(base + R_DIRFD) else null
        val originalPresent = input.getInt(base + R_ORIGINAL_PRESENT)
        require(originalPresent == 0 || originalPresent == 1) { "invalid original_present in record $index" }
        val pathLength = input.getInt(base + R_PATH_LENGTH)
        require(pathLength in 0..MAX_PATH_BYTES) { "open-boundary path length $pathLength is outside 0..$MAX_PATH_BYTES in record $index" }
        val invocation = input.getLong(base + R_INVOCATION).takeIf { it > 0 }?.let(::InvocationId)
        val execution = input.getLong(base + R_EXECUTION).takeIf { it > 0 }?.let(::ExecutionId)
        require(failures.identity || (invocation != null && execution != null)) {
            "record $index lacks an invocation or execution id without an identity failure"
        }
        return Record(
            commit = commit,
            failures = failures,
            invocationId = invocation,
            ordinal = input.getLong(base + R_ORDINAL),
            pid = input.getInt(base + R_PID),
            tid = input.getInt(base + R_TID),
            entryNanos = input.getLong(base + R_ENTRY_NANOS),
            returnNanos = input.getLong(base + R_RETURN_NANOS).takeIf { commit == Commit.RETURNED },
            flags = input.getInt(base + R_FLAGS),
            mode = input.getInt(base + R_MODE),
            result = input.getInt(base + R_RESULT).takeIf { commit == Commit.RETURNED },
            path = decodePath(bytes, base + R_PATH, pathLength, index),
            originalPresent = originalPresent == 1,
            executionId = execution,
            binding = binding,
            dirfd = dirfd,
        )
    }

    private fun decodeBinding(
        raw: Int,
        dirfd: Int,
        index: Int,
    ): Binding =
        when (raw) {
            BINDING_LEGACY, BINDING_OPEN0 -> {
                // Legacy v1 files have zero padding here; open0 writes -1. Anything else is not an open0 record.
                require(dirfd == NO_DIRFD || (raw == BINDING_LEGACY && dirfd == 0)) { "open0 record $index carries dirfd $dirfd" }
                Binding.OPEN0
            }
            BINDING_OPENAT0 -> Binding.OPENAT0
            BINDING_FIS_OPEN0 -> {
                require(dirfd == NO_DIRFD || dirfd == AT_FDCWD) { "fis-open0 record $index carries dirfd $dirfd" }
                Binding.FIS_OPEN0
            }
            BINDING_FOS_OPEN0 -> {
                require(dirfd == NO_DIRFD || dirfd == AT_FDCWD) { "fos-open0 record $index carries dirfd $dirfd" }
                Binding.FOS_OPEN0
            }
            BINDING_RAF_OPEN0 -> {
                require(dirfd == NO_DIRFD || dirfd == AT_FDCWD) { "raf-open0 record $index carries dirfd $dirfd" }
                Binding.RAF_OPEN0
            }
            else -> throw IllegalArgumentException("unknown open-boundary binding $raw in record $index")
        }

    /** Returns null for an absent path (`path_length == 0`) or bytes that are not strict UTF-8; both are path failures. */
    private fun decodePath(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        index: Int,
    ): String? {
        if (length == 0) {
            requireZero(bytes, offset, offset + MAX_PATH_BYTES, "record $index absent path")
            return null
        }
        require(bytes[offset + length - 1] == 0.toByte()) { "open-boundary path in record $index is not NUL-terminated" }
        val body = length - 1
        for (position in 0 until body) require(bytes[offset + position] != 0.toByte()) { "open-boundary path in record $index contains NUL" }
        requireZero(bytes, offset + length, offset + MAX_PATH_BYTES, "record $index path remainder")
        return try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, offset, body))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun unsignedCounter(
        input: ByteBuffer,
        offset: Int,
        name: String,
    ): Long = input.getLong(offset).also { require(it >= 0) { "open-boundary counter $name exceeds the signed range" } }

    private fun requireZero(
        bytes: ByteArray,
        from: Int,
        until: Int,
        label: String,
    ) {
        for (position in from until until) require(bytes[position] == 0.toByte()) { "$label are non-zero at byte $position" }
    }
}
