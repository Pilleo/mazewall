package dev.mazewall.ffi.enforcer

import dev.mazewall.ffi.memory.ConfinedSegment
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.unwrap
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

private val JAVA_INT_NATIVE = ValueLayout.JAVA_INT.withOrder(ByteOrder.nativeOrder())
private val JAVA_LONG_NATIVE = ValueLayout.JAVA_LONG.withOrder(ByteOrder.nativeOrder())

/** Wire layout constants for the enforcer-private supervisor response packet. */
@MazewallInternal
public object SupervisorResponseLayout {
    public const val ID_OFFSET: Long = 0L
    public const val DECISION_OFFSET: Long = 8L
    public const val ERROR_OFFSET: Long = 12L
    public const val PATH_LEN_OFFSET: Long = 16L
    public const val PATH_OFFSET: Long = 20L
    public const val PATH_CAP: Long = 4096L
    public const val SIZE: Long = PATH_OFFSET + PATH_CAP
}

/**
 * Type-safe wrapper for supervisor response packet (header + optional exec path).
 *
 * Fails closed on oversized UTF-8 paths rather than truncating multi-byte sequences
 * or aliasing overlong paths onto shorter prefixes.
 */
@JvmInline
@MazewallInternal
public value class SupervisorResponseSegment private constructor(
    private val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getId(): Long = segment.get(JAVA_LONG_NATIVE, SupervisorResponseLayout.ID_OFFSET)

    public fun setId(value: Long) {
        segment.set(JAVA_LONG_NATIVE, SupervisorResponseLayout.ID_OFFSET, value)
    }

    public fun getDecision(): Byte = segment.get(ValueLayout.JAVA_BYTE, SupervisorResponseLayout.DECISION_OFFSET)

    public fun setDecision(value: Byte) {
        segment.set(ValueLayout.JAVA_BYTE, SupervisorResponseLayout.DECISION_OFFSET, value)
    }

    public fun getErrorNr(): Int = segment.get(JAVA_INT_NATIVE, SupervisorResponseLayout.ERROR_OFFSET)

    public fun setErrorNr(value: Int) {
        segment.set(JAVA_INT_NATIVE, SupervisorResponseLayout.ERROR_OFFSET, value)
    }

    public fun getPath(): String? {
        val len = segment.get(JAVA_INT_NATIVE, SupervisorResponseLayout.PATH_LEN_OFFSET)
        if (len <= 0) {
            return null
        }
        require(len.toLong() <= SupervisorResponseLayout.PATH_CAP) {
            "Supervisor response exec path length exceeds cap: $len > ${SupervisorResponseLayout.PATH_CAP}"
        }
        val bytes = ByteArray(len)
        MemorySegment.copy(segment, SupervisorResponseLayout.PATH_OFFSET, MemorySegment.ofArray(bytes), 0L, len.toLong())
        return String(bytes, StandardCharsets.UTF_8)
    }

    public fun setPath(value: String?) {
        if (value.isNullOrEmpty()) {
            segment.set(JAVA_INT_NATIVE, SupervisorResponseLayout.PATH_LEN_OFFSET, 0)
            return
        }
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size.toLong() <= SupervisorResponseLayout.PATH_CAP) {
            "Supervisor response exec path exceeds cap: ${bytes.size} > ${SupervisorResponseLayout.PATH_CAP}"
        }
        segment.set(JAVA_INT_NATIVE, SupervisorResponseLayout.PATH_LEN_OFFSET, bytes.size)
        MemorySegment.copy(MemorySegment.ofArray(bytes), 0L, segment, SupervisorResponseLayout.PATH_OFFSET, bytes.size.toLong())
    }

    public companion object {
        public fun of(managed: ManagedSegment): SupervisorResponseSegment = SupervisorResponseSegment(managed.unwrap)

        context(arena: NativeArena)
        public fun allocate(): SupervisorResponseSegment = SupervisorResponseSegment(arena.allocate(SupervisorResponseLayout.SIZE).unwrap)
    }
}
