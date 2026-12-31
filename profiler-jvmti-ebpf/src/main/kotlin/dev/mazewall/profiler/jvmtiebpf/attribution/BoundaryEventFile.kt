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
 * Strict, bounded reader for the native agent's `MZBE` extended boundary-event sidecar.
 *
 * The sidecar is written once at `Agent_OnUnload` by `BoundaryEventRecorder` when the agent runs with the
 * operator `boundary-events=<abs-path>` option. All integers are little-endian.
 *
 * Header (128 bytes): `0 "MZBE"`, `4 u16 version=1`, `6 u16 header_size=128`, `8 u32 record_size=640`,
 * `12 u32 capacity`, `16 u64 session`, `24 attempted`, `32 reserved`, `40 entered`, `48 returned`, `56 overflow`,
 * `64 clock_failures`, `72 input_failures`, `80 identity_failures`, `88 u64 producer_closed (0|1)`, `96 u64 pid`,
 * `104..127` zero. The file holds `min(reserved, capacity)` records and nothing else.
 *
 * Record (640 bytes): `0 u32 commit` (0 unpublished, 1 entry only, 3 returned), `4 u32 failures`
 * (1 clock, 2 input, 4 identity, 8 original-absent), `8 u64 invocation_id`, `16 u64 ordinal`, `24 u32 pid`,
 * `28 u32 tid`, `32 u64 entry_nanos`, `40 u64 return_nanos`, `48 u64 execution_id`, `56 u32 kind` (1..12),
 * `60 s32 result`, `64 s32 dirfd1`, `68 s32 dirfd2` (sock_type for connect/bind, truncated flag for exec),
 * `72 u32 arg1`, `76 u32 addr_family` (0|1|2|10), `80 u32 addr_len` (0|4|16 or AF_UNIX path length),
 * `84 u32 original_present` (0|1), `88 u32 path1_length`, `92 u32 path2_length`,
 * `96..111 addr_bytes`, `112..367 path1`, `368..623 path2` (NUL-delimited exec `arg_block` for `forkAndExec`),
 * `624..639` zero.
 */
internal object BoundaryEventFile {
    internal const val MAGIC_TEXT: String = "MZBE"
    internal const val VERSION: Int = 1
    internal const val HEADER_SIZE: Int = 128
    internal const val RECORD_SIZE: Int = 640
    internal const val MAX_CAPACITY: Int = 16_384
    internal const val MAX_PATH_BYTES: Int = 256
    internal const val ADDR_BYTES_SIZE: Int = 16
    internal const val FAMILY_NONE: Int = 0
    internal const val FAMILY_UNIX: Int = 1
    internal const val FAMILY_IPV4: Int = 2
    internal const val FAMILY_IPV6: Int = 10

    private const val MAX_FILE_BYTES: Long = HEADER_SIZE.toLong() + MAX_CAPACITY.toLong() * RECORD_SIZE
    private const val FAILURE_MASK: Int = 0xf
    private const val COMMIT_UNPUBLISHED: Int = 0
    private const val COMMIT_ENTRY: Int = 1
    private const val COMMIT_RETURNED: Int = 3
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
    private const val R_ENTRY_NANOS = 32
    private const val R_RETURN_NANOS = 40
    private const val R_EXECUTION = 48
    private const val R_KIND = 56
    private const val R_RESULT = 60
    private const val R_DIRFD1 = 64
    private const val R_DIRFD2 = 68
    private const val R_ARG1 = 72
    private const val R_ADDR_FAMILY = 76
    private const val R_ADDR_LEN = 80
    private const val R_ORIGINAL_PRESENT = 84
    private const val R_PATH1_LENGTH = 88
    private const val R_PATH2_LENGTH = 92
    private const val R_ADDR_BYTES = 96
    private const val R_PATH1 = 112
    private const val R_PATH2 = 368
    private const val R_TAIL_ZERO = 624

    /** Native JDK boundary entry that produced a record. */
    internal enum class Kind(
        val wireCode: Int,
    ) {
        UNLINK0(1),
        UNLINKAT0(2),
        MKDIR0(3),
        RMDIR0(4),
        RENAME0(5),
        RENAMEAT0(6),
        CHMOD0(7),
        NET_CONNECT0(8),
        NET_BIND0(9),
        PROCESS_FORK_AND_EXEC(10),
        UNIX_DOMAIN_CONNECT0(11),
        UNIX_DOMAIN_BIND0(12),
        ;

        companion object {
            fun fromWireCode(code: Int): Kind? = entries.singleOrNull { it.wireCode == code }
        }
    }

    internal enum class Commit { ENTRY_ONLY, RETURNED }

    @JvmInline
    internal value class Failures(
        val bits: Int,
    ) {
        init {
            require(bits and FAILURE_MASK.inv() == 0) { "unknown boundary-event failure bits 0x${bits.toString(HEX)}" }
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

    internal class Record(
        val commit: Commit,
        val failures: Failures,
        val invocationId: InvocationId?,
        val ordinal: Long,
        val pid: Int,
        val tid: Int,
        val entryNanos: Long,
        val returnNanos: Long?,
        val executionId: ExecutionId?,
        val kind: Kind,
        val result: Int?,
        val dirfd1: Int,
        val dirfd2: Int,
        val arg1: Int,
        val addrFamily: Int,
        addrBytes: ByteArray,
        val originalPresent: Boolean,
        val path1: String?,
        val path2: String?,
        execArgs: List<String> = emptyList(),
        val execArgsTruncated: Boolean = false,
    ) {
        private val storedAddrBytes: ByteArray = addrBytes.copyOf()
        val addrBytes: ByteArray get() = storedAddrBytes.copyOf()
        val execArgs: List<String> = java.util.List.copyOf(execArgs)
        val sockType: Int get() = if (kind == Kind.NET_CONNECT0 || kind == Kind.NET_BIND0) dirfd2 else 0
    }

    internal class Contents(
        val header: Header,
        records: List<Record>,
        val unpublishedSlots: Int,
    ) {
        val records: List<Record> = java.util.List.copyOf(records)
    }

    internal fun read(path: Path): Contents =
        FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val size = channel.size()
            require(size in HEADER_SIZE..MAX_FILE_BYTES) { "boundary-event file size $size is outside $HEADER_SIZE..$MAX_FILE_BYTES" }
            val buffer = ByteBuffer.allocate(size.toInt())
            while (buffer.hasRemaining()) {
                require(channel.read(buffer) >= 0) { "boundary-event file ended before its advertised size" }
            }
            decode(buffer.array())
        }

    internal fun decode(bytes: ByteArray): Contents {
        require(bytes.size >= HEADER_SIZE) { "boundary-event file is shorter than its header" }
        val input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(String(bytes, 0, MAGIC_TEXT.length, StandardCharsets.US_ASCII) == MAGIC_TEXT) { "invalid boundary-event magic" }
        require(input.getShort(H_VERSION).toInt() == VERSION) { "unsupported boundary-event version ${input.getShort(H_VERSION)}" }
        require(input.getShort(H_HEADER_SIZE).toInt() == HEADER_SIZE) { "unexpected boundary-event header size" }
        require(input.getInt(H_RECORD_SIZE) == RECORD_SIZE) { "unexpected boundary-event record size" }
        val capacity = input.getInt(H_CAPACITY)
        require(capacity in 1..MAX_CAPACITY) { "boundary-event capacity $capacity is outside 1..$MAX_CAPACITY" }
        val producerClosed = input.getLong(H_PRODUCER_CLOSED)
        require(producerClosed == 0L || producerClosed == PRODUCER_CLOSED) { "invalid boundary-event producer_closed $producerClosed" }
        requireZero(bytes, H_RESERVED_ZERO, HEADER_SIZE, "boundary-event header reserved bytes")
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
            "boundary-event file size ${bytes.size} does not match $recordCount advertised records"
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
            requireZero(bytes, base, base + RECORD_SIZE, "unpublished boundary-event record $index")
            return null
        }
        val commit =
            when (commitValue) {
                COMMIT_ENTRY -> Commit.ENTRY_ONLY
                COMMIT_RETURNED -> Commit.RETURNED
                else -> throw IllegalArgumentException("invalid boundary-event commit $commitValue in record $index")
            }
        requireZero(bytes, base + R_TAIL_ZERO, base + RECORD_SIZE, "record $index tail padding")
        val failures = Failures(input.getInt(base + R_FAILURES))
        val rawKind = input.getInt(base + R_KIND)
        val kind =
            requireNotNull(Kind.fromWireCode(rawKind)) {
                "unknown boundary-event kind $rawKind in record $index"
            }
        val originalPresent = input.getInt(base + R_ORIGINAL_PRESENT)
        require(originalPresent == 0 || originalPresent == 1) { "invalid original_present in record $index" }
        val addrFamily = input.getInt(base + R_ADDR_FAMILY)
        val addrLen = input.getInt(base + R_ADDR_LEN)
        val addrBytes = decodeAddr(bytes, base + R_ADDR_BYTES, addrFamily, addrLen, index)
        val path1Length = input.getInt(base + R_PATH1_LENGTH)
        val path2Length = input.getInt(base + R_PATH2_LENGTH)
        require(path1Length in 0..MAX_PATH_BYTES) { "boundary-event path1 length $path1Length is outside 0..$MAX_PATH_BYTES in record $index" }
        require(path2Length in 0..MAX_PATH_BYTES) { "boundary-event path2 length $path2Length is outside 0..$MAX_PATH_BYTES in record $index" }
        val invocation = input.getLong(base + R_INVOCATION).takeIf { it > 0 }?.let(::InvocationId)
        val execution = input.getLong(base + R_EXECUTION).takeIf { it > 0 }?.let(::ExecutionId)
        require(failures.identity || (invocation != null && execution != null)) {
            "record $index lacks an invocation or execution id without an identity failure"
        }
        val dirfd2 = input.getInt(base + R_DIRFD2)
        val arg1 = input.getInt(base + R_ARG1)
        val isExec = kind == Kind.PROCESS_FORK_AND_EXEC
        val path1 = decodePath(bytes, base + R_PATH1, path1Length, index, "path1")
        val path2 = if (isExec) null else decodePath(bytes, base + R_PATH2, path2Length, index, "path2")
        val decodedExecArgs =
            if (isExec) {
                decodeExecArgs(bytes, base + R_PATH2, path2Length, arg1, truncated = dirfd2 != 0, index = index)
            } else {
                DecodedExecArgs(emptyList(), truncated = false)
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
            executionId = execution,
            kind = kind,
            result = input.getInt(base + R_RESULT).takeIf { commit == Commit.RETURNED },
            dirfd1 = input.getInt(base + R_DIRFD1),
            dirfd2 = dirfd2,
            arg1 = arg1,
            addrFamily = addrFamily,
            addrBytes = addrBytes,
            originalPresent = originalPresent == 1,
            path1 = path1,
            path2 = path2,
            execArgs = decodedExecArgs.args,
            execArgsTruncated = decodedExecArgs.truncated,
        )
    }

    private fun decodeAddr(
        bytes: ByteArray,
        offset: Int,
        family: Int,
        length: Int,
        index: Int,
    ): ByteArray =
        when (family) {
            FAMILY_NONE -> {
                require(length == 0) { "boundary-event record $index has non-zero addr_len $length for family 0" }
                requireZero(bytes, offset, offset + ADDR_BYTES_SIZE, "record $index absent address")
                ByteArray(0)
            }
            FAMILY_UNIX -> {
                require(length in 0 until MAX_PATH_BYTES) { "boundary-event record $index has invalid AF_UNIX addr_len $length" }
                requireZero(bytes, offset, offset + ADDR_BYTES_SIZE, "record $index AF_UNIX addr_bytes")
                ByteArray(0)
            }
            FAMILY_IPV4 -> {
                require(length == 4) { "boundary-event record $index has invalid IPv4 addr_len $length" }
                requireZero(bytes, offset + 4, offset + ADDR_BYTES_SIZE, "record $index IPv4 tail")
                bytes.copyOfRange(offset, offset + 4)
            }
            FAMILY_IPV6 -> {
                require(length == 16) { "boundary-event record $index has invalid IPv6 addr_len $length" }
                bytes.copyOfRange(offset, offset + 16)
            }
            else -> throw IllegalArgumentException("unknown boundary-event addr_family $family in record $index")
        }

    private fun decodePath(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        index: Int,
        label: String,
    ): String? {
        if (length == 0) {
            requireZero(bytes, offset, offset + MAX_PATH_BYTES, "record $index absent $label")
            return null
        }
        require(bytes[offset + length - 1] == 0.toByte()) { "boundary-event $label in record $index is not NUL-terminated" }
        val body = length - 1
        for (position in 0 until body) {
            require(bytes[offset + position] != 0.toByte()) { "boundary-event $label in record $index contains NUL" }
        }
        requireZero(bytes, offset + length, offset + MAX_PATH_BYTES, "record $index $label remainder")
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

    private class DecodedExecArgs(
        val args: List<String>,
        val truncated: Boolean,
    )

    private fun decodeExecArgs(
        bytes: ByteArray,
        offset: Int,
        length: Int,
        argc: Int,
        truncated: Boolean,
        index: Int,
    ): DecodedExecArgs {
        if (length == 0) {
            requireZero(bytes, offset, offset + MAX_PATH_BYTES, "record $index absent exec args")
            return DecodedExecArgs(emptyList(), truncated = truncated || argc > 0)
        }
        requireZero(bytes, offset + length, offset + MAX_PATH_BYTES, "record $index exec args remainder")
        val maxTokens = if (argc > 0) argc else Int.MAX_VALUE
        val decoder =
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
        val args = ArrayList<String>()
        val end = offset + length
        var start = offset
        var isTruncated = truncated
        while (start < end && args.size < maxTokens) {
            val nul = findNul(bytes, start, end)
            if (nul == end) {
                require(truncated) { "boundary-event exec args in record $index are not NUL-terminated" }
                isTruncated = true
                break
            }
            val token = decodeUtf8OrNull(decoder, bytes, start, nul - start)
            if (token == null) {
                isTruncated = true
                break
            }
            args += token
            start = nul + 1
        }
        return DecodedExecArgs(args, truncated = isTruncated)
    }

    private fun findNul(
        bytes: ByteArray,
        start: Int,
        end: Int,
    ): Int {
        var index = start
        while (index < end && bytes[index] != 0.toByte()) index++
        return index
    }

    private fun decodeUtf8OrNull(
        decoder: java.nio.charset.CharsetDecoder,
        bytes: ByteArray,
        offset: Int,
        length: Int,
    ): String? =
        try {
            decoder.reset().decode(ByteBuffer.wrap(bytes, offset, length)).toString()
        } catch (_: CharacterCodingException) {
            null
        }

    private fun unsignedCounter(
        input: ByteBuffer,
        offset: Int,
        name: String,
    ): Long = input.getLong(offset).also { require(it >= 0) { "boundary-event counter $name exceeds the signed range" } }

    private fun requireZero(
        bytes: ByteArray,
        from: Int,
        until: Int,
        label: String,
    ) {
        for (position in from until until) require(bytes[position] == 0.toByte()) { "$label are non-zero at byte $position" }
    }
}
