package dev.mazewall.kernelhound.internal.testing

import java.nio.ByteBuffer
import java.nio.ByteOrder

// @ref: docs/architecture/proposal-testing-profiler.md

internal class TestSupervisorHello(
    val inspectorTid: Int,
    val samplerTid: Int,
    val jimageFd: Int = -1,
)

internal enum class CommitDecision(
    val wireByte: Byte,
) {
    CONTINUE(TestSupervisorProtocol.DECISION_CONTINUE),
    HOLD_BARRIER(TestSupervisorProtocol.DECISION_HOLD_BARRIER),
    CONTINUE_NO_ACK(TestSupervisorProtocol.DECISION_CONTINUE_NO_ACK),
    FAIL_ERRNO(TestSupervisorProtocol.DECISION_FAIL_ERRNO),
    ;

    companion object {
        fun fromWire(byte: Byte): CommitDecision =
            when (byte) {
                CONTINUE.wireByte -> CONTINUE
                HOLD_BARRIER.wireByte -> HOLD_BARRIER
                CONTINUE_NO_ACK.wireByte -> CONTINUE_NO_ACK
                FAIL_ERRNO.wireByte -> FAIL_ERRNO
                else -> throw IllegalArgumentException("Unknown TestSupervisor commit decision byte: $byte")
            }
    }
}

internal sealed interface SupervisorCommand {
    class SetMode(
        val ruleMask: Int,
        val forwardFutex: Boolean,
        val resetFutexCounts: Boolean,
    ) : SupervisorCommand

    class RegisterBypassTid(
        val tid: Int,
        val enabled: Boolean,
    ) : SupervisorCommand

    /** Carries positive Linux `errno` in [timeoutMs] when [decision] is [CommitDecision.FAIL_ERRNO]. */
    class ValidateAndCommit(
        val notifId: Long,
        val decision: CommitDecision,
        val timeoutMs: Int,
    ) : SupervisorCommand

    class ReleaseNotifs(
        val notifIds: LongArray,
    ) : SupervisorCommand

    class QueryFutex(
        val requestId: Long,
        val tids: List<Int>,
    ) : SupervisorCommand

    data object EnterPassThrough : SupervisorCommand

    data object RevokeJimageFd : SupervisorCommand
}

internal sealed interface SupervisorEvent {
    class Notification(
        val notifId: Long,
        val pid: Int,
        val nr: Int,
        val args: LongArray,
    ) : SupervisorEvent

    class CommitOk(
        val notifId: Long,
    ) : SupervisorEvent

    class CommitStale(
        val notifId: Long,
    ) : SupervisorEvent

    class FutexCounts(
        val requestId: Long,
        val counts: Map<Int, Long>,
    ) : SupervisorEvent

    class InspectionExpired(
        val notifId: Long,
        val pid: Int = 0,
        val nr: Int = -1,
    ) : SupervisorEvent
}

/**
 * Big-endian binary wire protocol between `TestSupervisorDaemonMain --fd3` and `TestInspectorThread`.
 */
internal object TestSupervisorProtocol {
    const val HELLO_MAGIC: Int = 0x4D5A5450
    const val PROTOCOL_VERSION: Short = 1
    const val HELLO_SIZE_BYTES: Int = 18
    const val READY_ACK_BYTE: Byte = 0x52
    const val HEADER_SIZE_BYTES: Int = 5

    const val EVENT_NOTIF: Byte = 1
    const val RESP_COMMIT_OK: Byte = 2
    const val RESP_COMMIT_STALE: Byte = 3
    const val RESP_FUTEX_COUNTS: Byte = 4
    const val RESP_INSPECTION_EXPIRED: Byte = 5

    const val CMD_SET_MODE: Byte = 10
    const val CMD_REGISTER_BYPASS_TID: Byte = 11
    const val CMD_VALIDATE_AND_COMMIT: Byte = 12
    const val CMD_RELEASE_NOTIFS: Byte = 13
    const val CMD_QUERY_FUTEX: Byte = 14
    const val CMD_ENTER_PASS_THROUGH: Byte = 15
    const val CMD_REVOKE_JIMAGE_FD: Byte = 16

    const val DECISION_CONTINUE: Byte = 0
    const val DECISION_HOLD_BARRIER: Byte = 1
    const val DECISION_CONTINUE_NO_ACK: Byte = 2
    const val DECISION_FAIL_ERRNO: Byte = 4

    const val MIN_FAULT_ERRNO: Int = 1
    const val MAX_FAULT_ERRNO: Int = 4095

    const val MAX_FRAME_PAYLOAD_BYTES: Int = 1 shl 20
    const val SYSCALL_ARGS_COUNT: Int = 6

    private const val NOTIF_PAYLOAD_BYTES: Int = 64
    private const val COMMIT_RESP_BYTES: Int = 8
    private const val INSPECTION_EXPIRED_BYTES: Int = 16
    private const val SET_MODE_BYTES: Int = 6
    private const val BYPASS_TID_BYTES: Int = 5
    private const val VALIDATE_COMMIT_BYTES: Int = 13
    private const val FUTEX_QUERY_HEADER_BYTES: Int = 12
    private const val FUTEX_ENTRY_BYTES: Int = 12
    private const val TRUE_BYTE: Byte = 1
    private const val FALSE_BYTE: Byte = 0

    fun encodeHello(hello: TestSupervisorHello): ByteArray =
        ByteBuffer
            .allocate(HELLO_SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(HELLO_MAGIC)
            .putShort(PROTOCOL_VERSION)
            .putInt(hello.inspectorTid)
            .putInt(hello.samplerTid)
            .putInt(hello.jimageFd)
            .array()

    fun decodeHello(bytes: ByteArray): TestSupervisorHello {
        require(bytes.size == HELLO_SIZE_BYTES) { "Invalid HELLO size: ${bytes.size}" }
        val bb = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val magic = bb.int
        val version = bb.short
        require(magic == HELLO_MAGIC) { "Invalid HELLO magic: 0x${Integer.toHexString(magic)}" }
        require(version == PROTOCOL_VERSION) { "Unsupported TestSupervisor protocol version: $version" }
        return TestSupervisorHello(inspectorTid = bb.int, samplerTid = bb.int, jimageFd = bb.int)
    }

    fun encodeCommand(command: SupervisorCommand): ByteArray =
        when (command) {
            is SupervisorCommand.SetMode -> encodeSetMode(command)
            is SupervisorCommand.RegisterBypassTid -> encodeBypassTid(command)
            is SupervisorCommand.ValidateAndCommit ->
                frame(CMD_VALIDATE_AND_COMMIT, VALIDATE_COMMIT_BYTES) {
                    putLong(command.notifId)
                    put(command.decision.wireByte)
                    putInt(command.timeoutMs)
                }
            is SupervisorCommand.ReleaseNotifs -> encodeReleaseNotifs(command)
            is SupervisorCommand.QueryFutex -> encodeQueryFutex(command)
            SupervisorCommand.EnterPassThrough -> frame(CMD_ENTER_PASS_THROUGH, 0) {}
            SupervisorCommand.RevokeJimageFd -> frame(CMD_REVOKE_JIMAGE_FD, 0) {}
        }

    private fun encodeSetMode(command: SupervisorCommand.SetMode): ByteArray =
        frame(CMD_SET_MODE, SET_MODE_BYTES) {
            putInt(command.ruleMask)
            put(if (command.forwardFutex) TRUE_BYTE else FALSE_BYTE)
            put(if (command.resetFutexCounts) TRUE_BYTE else FALSE_BYTE)
        }

    private fun encodeBypassTid(command: SupervisorCommand.RegisterBypassTid): ByteArray =
        frame(CMD_REGISTER_BYPASS_TID, BYPASS_TID_BYTES) {
            putInt(command.tid)
            put(if (command.enabled) TRUE_BYTE else FALSE_BYTE)
        }

    private fun encodeReleaseNotifs(command: SupervisorCommand.ReleaseNotifs): ByteArray =
        frame(CMD_RELEASE_NOTIFS, Int.SIZE_BYTES + command.notifIds.size * Long.SIZE_BYTES) {
            putInt(command.notifIds.size)
            for (id in command.notifIds) putLong(id)
        }

    private fun encodeQueryFutex(command: SupervisorCommand.QueryFutex): ByteArray =
        frame(CMD_QUERY_FUTEX, FUTEX_QUERY_HEADER_BYTES + command.tids.size * Int.SIZE_BYTES) {
            putLong(command.requestId)
            putInt(command.tids.size)
            for (tid in command.tids) putInt(tid)
        }

    fun decodeCommand(
        type: Byte,
        payload: ByteArray,
    ): SupervisorCommand {
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN)
        return when (type) {
            CMD_SET_MODE -> {
                require(payload.size == SET_MODE_BYTES) { "Invalid CMD_SET_MODE length ${payload.size}" }
                SupervisorCommand.SetMode(bb.int, bb.get() != FALSE_BYTE, bb.get() != FALSE_BYTE)
            }
            CMD_REGISTER_BYPASS_TID -> {
                require(payload.size == BYPASS_TID_BYTES) { "Invalid CMD_REGISTER_BYPASS_TID length ${payload.size}" }
                SupervisorCommand.RegisterBypassTid(bb.int, bb.get() != FALSE_BYTE)
            }
            CMD_VALIDATE_AND_COMMIT -> {
                require(payload.size == VALIDATE_COMMIT_BYTES) { "Invalid CMD_VALIDATE_AND_COMMIT length ${payload.size}" }
                SupervisorCommand.ValidateAndCommit(bb.long, CommitDecision.fromWire(bb.get()), bb.int)
            }
            CMD_RELEASE_NOTIFS -> decodeReleaseNotifs(bb, payload.size)
            CMD_QUERY_FUTEX -> decodeQueryFutex(bb, payload.size)
            CMD_ENTER_PASS_THROUGH -> {
                require(payload.isEmpty()) { "Invalid CMD_ENTER_PASS_THROUGH length ${payload.size}" }
                SupervisorCommand.EnterPassThrough
            }
            CMD_REVOKE_JIMAGE_FD -> {
                require(payload.isEmpty()) { "Invalid CMD_REVOKE_JIMAGE_FD length ${payload.size}" }
                SupervisorCommand.RevokeJimageFd
            }
            else -> throw IllegalArgumentException("Unknown TestSupervisor command type: $type")
        }
    }

    fun encodeEvent(event: SupervisorEvent): ByteArray =
        when (event) {
            is SupervisorEvent.Notification ->
                frame(EVENT_NOTIF, NOTIF_PAYLOAD_BYTES) {
                    putLong(event.notifId)
                    putInt(event.pid)
                    putInt(event.nr)
                    for (i in 0 until SYSCALL_ARGS_COUNT) {
                        putLong(event.args.getOrElse(i) { 0L })
                    }
                }
            is SupervisorEvent.CommitOk -> frame(RESP_COMMIT_OK, COMMIT_RESP_BYTES) { putLong(event.notifId) }
            is SupervisorEvent.CommitStale -> frame(RESP_COMMIT_STALE, COMMIT_RESP_BYTES) { putLong(event.notifId) }
            is SupervisorEvent.InspectionExpired ->
                frame(RESP_INSPECTION_EXPIRED, INSPECTION_EXPIRED_BYTES) {
                    putLong(event.notifId)
                    putInt(event.pid)
                    putInt(event.nr)
                }
            is SupervisorEvent.FutexCounts ->
                frame(RESP_FUTEX_COUNTS, FUTEX_QUERY_HEADER_BYTES + event.counts.size * FUTEX_ENTRY_BYTES) {
                    putLong(event.requestId)
                    putInt(event.counts.size)
                    for ((tid, count) in event.counts) {
                        putInt(tid)
                        putLong(count)
                    }
                }
        }

    fun decodeEvent(
        type: Byte,
        payload: ByteArray,
    ): SupervisorEvent {
        val bb = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN)
        return when (type) {
            EVENT_NOTIF -> {
                require(payload.size == NOTIF_PAYLOAD_BYTES) { "Invalid EVENT_NOTIF length ${payload.size}" }
                val id = bb.long
                val pid = bb.int
                val nr = bb.int
                val args = LongArray(SYSCALL_ARGS_COUNT) { bb.long }
                SupervisorEvent.Notification(id, pid, nr, args)
            }
            RESP_COMMIT_OK -> {
                require(payload.size == COMMIT_RESP_BYTES) { "Invalid RESP_COMMIT_OK length ${payload.size}" }
                SupervisorEvent.CommitOk(bb.long)
            }
            RESP_COMMIT_STALE -> {
                require(payload.size == COMMIT_RESP_BYTES) { "Invalid RESP_COMMIT_STALE length ${payload.size}" }
                SupervisorEvent.CommitStale(bb.long)
            }
            RESP_INSPECTION_EXPIRED -> {
                require(payload.size == INSPECTION_EXPIRED_BYTES) { "Invalid RESP_INSPECTION_EXPIRED length ${payload.size}" }
                SupervisorEvent.InspectionExpired(bb.long, bb.int, bb.int)
            }
            RESP_FUTEX_COUNTS -> decodeFutexCounts(bb, payload.size)
            else -> throw IllegalArgumentException("Unknown TestSupervisor event type: $type")
        }
    }

    fun decodeEventsStream(bytes: ByteArray): List<SupervisorEvent> {
        val decoder = FrameStreamDecoder()
        decoder.append(bytes, bytes.size)
        val out = ArrayList<SupervisorEvent>()
        while (true) {
            val frame = decoder.nextFrame() ?: break
            out += decodeEvent(frame.type, frame.payload)
        }
        return out
    }

    private fun decodeReleaseNotifs(
        bb: ByteBuffer,
        size: Int,
    ): SupervisorCommand.ReleaseNotifs {
        require(size >= Int.SIZE_BYTES) { "Truncated CMD_RELEASE_NOTIFS" }
        val count = bb.int
        require(count >= 0 && size == Int.SIZE_BYTES + count * Long.SIZE_BYTES) { "Invalid CMD_RELEASE_NOTIFS count $count" }
        return SupervisorCommand.ReleaseNotifs(LongArray(count) { bb.long })
    }

    private fun decodeQueryFutex(
        bb: ByteBuffer,
        size: Int,
    ): SupervisorCommand.QueryFutex {
        require(size >= FUTEX_QUERY_HEADER_BYTES) { "Truncated CMD_QUERY_FUTEX" }
        val requestId = bb.long
        val count = bb.int
        require(count >= 0 && size == FUTEX_QUERY_HEADER_BYTES + count * Int.SIZE_BYTES) { "Invalid CMD_QUERY_FUTEX count $count" }
        val tids = ArrayList<Int>(count)
        repeat(count) { tids += bb.int }
        return SupervisorCommand.QueryFutex(requestId, tids)
    }

    private fun decodeFutexCounts(
        bb: ByteBuffer,
        size: Int,
    ): SupervisorEvent.FutexCounts {
        require(size >= FUTEX_QUERY_HEADER_BYTES) { "Truncated RESP_FUTEX_COUNTS" }
        val requestId = bb.long
        val count = bb.int
        require(count >= 0 && size == FUTEX_QUERY_HEADER_BYTES + count * FUTEX_ENTRY_BYTES) { "Invalid RESP_FUTEX_COUNTS count $count" }
        val map = LinkedHashMap<Int, Long>(count)
        repeat(count) {
            val tid = bb.int
            val waits = bb.long
            map[tid] = waits
        }
        return SupervisorEvent.FutexCounts(requestId, map)
    }

    private inline fun frame(
        type: Byte,
        payloadBytes: Int,
        write: ByteBuffer.() -> Unit,
    ): ByteArray {
        val bb = ByteBuffer.allocate(HEADER_SIZE_BYTES + payloadBytes).order(ByteOrder.BIG_ENDIAN)
        bb.put(type)
        bb.putInt(payloadBytes)
        bb.write()
        return bb.array()
    }

    internal class RawFrame(
        val type: Byte,
        val payload: ByteArray,
    )

    /** Incremental length-prefixed frame accumulator for non-blocking stream sockets. */
    internal class FrameStreamDecoder {
        private var buf = ByteArray(INITIAL_CAPACITY)
        private var readPos = 0
        private var writePos = 0

        fun append(
            src: ByteArray,
            length: Int,
        ) {
            if (length <= 0) return
            ensureCapacity(length)
            System.arraycopy(src, 0, buf, writePos, length)
            writePos += length
        }

        fun nextFrame(): RawFrame? {
            val available = writePos - readPos
            if (available < HEADER_SIZE_BYTES) return null
            val header = ByteBuffer.wrap(buf, readPos, HEADER_SIZE_BYTES).order(ByteOrder.BIG_ENDIAN)
            val type = header.get()
            val payloadLen = header.int
            require(payloadLen in 0..MAX_FRAME_PAYLOAD_BYTES) { "Invalid frame payload length: $payloadLen" }
            val total = HEADER_SIZE_BYTES + payloadLen
            if (available < total) return null
            val payload = buf.copyOfRange(readPos + HEADER_SIZE_BYTES, readPos + total)
            readPos += total
            if (readPos == writePos) {
                readPos = 0
                writePos = 0
            }
            return RawFrame(type, payload)
        }

        private fun ensureCapacity(extra: Int) {
            val available = writePos - readPos
            if (buf.size - writePos >= extra) return
            if (available + extra <= buf.size) {
                System.arraycopy(buf, readPos, buf, 0, available)
            } else {
                val nextSize = maxOf(buf.size * 2, available + extra)
                val grown = ByteArray(nextSize)
                System.arraycopy(buf, readPos, grown, 0, available)
                buf = grown
            }
            readPos = 0
            writePos = available
        }

        private companion object {
            private const val INITIAL_CAPACITY = 4096
        }
    }
}
