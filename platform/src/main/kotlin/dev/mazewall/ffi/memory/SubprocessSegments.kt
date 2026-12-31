package dev.mazewall.ffi.memory

import dev.mazewall.ffi.Layouts
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.foreign.MemorySegment

/**
 * Type-safe wrapper for `struct landlock_net_port_attr`.
 */
@JvmInline
@MazewallInternal
public value class LandlockNetPortAttrSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getAllowedAccess(): Long = managed.readLong(Layouts.LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET)

    public fun setAllowedAccess(value: Long) {
        managed.writeLong(Layouts.LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET, value)
    }

    public fun getPort(): Long = managed.readLong(Layouts.LANDLOCK_NET_PORT_ATTR_PORT_OFFSET)

    public fun setPort(value: Long) {
        managed.writeLong(Layouts.LANDLOCK_NET_PORT_ATTR_PORT_OFFSET, value)
    }

    public companion object {
        context(arena: NativeArena)
        public fun allocate(): LandlockNetPortAttrSegment = LandlockNetPortAttrSegment(arena.arena.allocate(Layouts.LANDLOCK_NET_PORT_ATTR))
    }
}

/**
 * Type-safe wrapper for `siginfo_t`.
 */
@JvmInline
@MazewallInternal
public value class SigInfoSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getSiSigno(): Int = managed.readInt(Layouts.SIGINFO_T_SI_SIGNO_OFFSET)

    public fun getSiErrno(): Int = managed.readInt(Layouts.SIGINFO_T_SI_ERRNO_OFFSET)

    public fun getSiCode(): Int = managed.readInt(Layouts.SIGINFO_T_SI_CODE_OFFSET)

    public fun getSiPid(): Int = managed.readInt(Layouts.SIGINFO_T_SI_PID_OFFSET)

    public fun getSiUid(): Int = managed.readInt(Layouts.SIGINFO_T_SI_UID_OFFSET)

    public fun getSiStatus(): Int = managed.readInt(Layouts.SIGINFO_T_SI_STATUS_OFFSET)

    public companion object {
        public fun allocate(arena: NativeArena): SigInfoSegment = SigInfoSegment(arena.arena.allocate(Layouts.SIGINFO_T))
    }
}

/**
 * Type-safe wrapper for architecture-dependent `struct epoll_event`.
 * Uses unaligned accessors because `x86_64` packs `data` at offset 4.
 */
@JvmInline
@MazewallInternal
public value class EpollEventSegment(
    public val managed: ManagedSegment,
) {
    public fun getEvents(index: Int = 0): Int {
        val base = index.toLong() * Layouts.EPOLL_EVENT_SIZE
        return managed.readIntUnaligned(base + Layouts.EPOLL_EVENT_EVENTS_OFFSET)
    }

    public fun setEvents(
        value: Int,
        index: Int = 0,
    ) {
        val base = index.toLong() * Layouts.EPOLL_EVENT_SIZE
        managed.writeIntUnaligned(base + Layouts.EPOLL_EVENT_EVENTS_OFFSET, value)
    }

    public fun getData(index: Int = 0): Long {
        val base = index.toLong() * Layouts.EPOLL_EVENT_SIZE
        return managed.readLongUnaligned(base + Layouts.EPOLL_EVENT_DATA_OFFSET)
    }

    public fun setData(
        value: Long,
        index: Int = 0,
    ) {
        val base = index.toLong() * Layouts.EPOLL_EVENT_SIZE
        managed.writeLongUnaligned(base + Layouts.EPOLL_EVENT_DATA_OFFSET, value)
    }

    public companion object {
        public fun allocate(arena: NativeArena): EpollEventSegment = EpollEventSegment(arena.allocate(Layouts.EPOLL_EVENT))

        public fun allocateArray(
            arena: NativeArena,
            count: Int,
        ): EpollEventSegment {
            require(count > 0) { "epoll_event array count must be positive: $count" }
            return EpollEventSegment(arena.allocate(Layouts.EPOLL_EVENT, count.toLong()))
        }
    }
}
