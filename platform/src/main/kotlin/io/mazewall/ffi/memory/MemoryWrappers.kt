package io.mazewall.ffi.memory

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.threadLocal
import io.mazewall.platform.seccomp.BpfInstruction
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.nio.charset.StandardCharsets

private val JAVA_SHORT_NATIVE = ValueLayout.JAVA_SHORT.withOrder(java.nio.ByteOrder.nativeOrder())
private val JAVA_INT_NATIVE = ValueLayout.JAVA_INT.withOrder(java.nio.ByteOrder.nativeOrder())
private val JAVA_LONG_NATIVE = ValueLayout.JAVA_LONG.withOrder(java.nio.ByteOrder.nativeOrder())

/**
 * Type-safe wrapper for `struct sock_filter`.
 */
@JvmInline
@MazewallInternal
public value class SockFilterSegment private constructor(
    private val segment: MemorySegment,
) {
    public fun getCode(): Short = segment.get(JAVA_SHORT_NATIVE, Layouts.SOCK_FILTER_CODE_OFFSET)

    public fun setCode(value: Short) {
        segment.set(JAVA_SHORT_NATIVE, Layouts.SOCK_FILTER_CODE_OFFSET, value)
    }

    public fun getJt(): Byte = segment.get(ValueLayout.JAVA_BYTE, Layouts.SOCK_FILTER_JT_OFFSET)

    public fun setJt(value: Byte) {
        segment.set(ValueLayout.JAVA_BYTE, Layouts.SOCK_FILTER_JT_OFFSET, value)
    }

    public fun getJf(): Byte = segment.get(ValueLayout.JAVA_BYTE, Layouts.SOCK_FILTER_JF_OFFSET)

    public fun setJf(value: Byte) {
        segment.set(ValueLayout.JAVA_BYTE, Layouts.SOCK_FILTER_JF_OFFSET, value)
    }

    public fun getK(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SOCK_FILTER_K_OFFSET)

    public fun setK(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SOCK_FILTER_K_OFFSET, value)
    }

    public companion object {
        context(arena: Arena)
        public fun allocate(): SockFilterSegment = SockFilterSegment(arena.allocate(Layouts.SOCK_FILTER))

        context(arena: Arena)
        public fun packProgram(filters: List<BpfInstruction>): ManagedSegment {
            require(filters.size <= NativeConstants.BPF_MAXINSNS) {
                "BPF program exceeds kernel maximum instruction limit of ${NativeConstants.BPF_MAXINSNS} instructions"
            }
            val array = arena.allocate(Layouts.SOCK_FILTER, filters.size.toLong())
            filters.forEachIndexed { index, instruction ->
                val filter = SockFilterSegment(array.asSlice(index * Layouts.SOCK_FILTER_SIZE, Layouts.SOCK_FILTER_SIZE))
                filter.setCode(instruction.code)
                filter.setJt(instruction.jt.toByte())
                filter.setJf(instruction.jf.toByte())
                filter.setK(instruction.k)
            }
            val program = arena.allocate(Layouts.SOCK_FPROG)
            program.set(JAVA_SHORT_NATIVE, Layouts.SOCK_FPROG_LEN_OFFSET, filters.size.toShort())
            program.set(ValueLayout.ADDRESS, Layouts.SOCK_FPROG_FILTER_OFFSET, array)
            return ConfinedSegment(program.asReadOnly())
        }
    }
}

/**
 * Type-safe wrapper for `struct landlock_ruleset_attr`.
 */
@JvmInline
@MazewallInternal
public value class LandlockRulesetAttrSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getHandledAccessFs(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_FS_OFFSET)

    public fun setHandledAccessFs(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_FS_OFFSET, value)
    }

    public fun getHandledAccessNet(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_NET_OFFSET)

    public fun setHandledAccessNet(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_NET_OFFSET, value)
    }

    public fun getScoped(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_SCOPED_OFFSET)

    public fun setScoped(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.LANDLOCK_RULESET_ATTR_SCOPED_OFFSET, value)
    }

    public companion object {
        context(arena: Arena)
        public fun allocate(): LandlockRulesetAttrSegment = LandlockRulesetAttrSegment(arena.allocate(Layouts.LANDLOCK_RULESET_ATTR))

        context(arena: NativeArena)
        public fun allocate(): LandlockRulesetAttrSegment = LandlockRulesetAttrSegment(arena.arena.allocate(Layouts.LANDLOCK_RULESET_ATTR))
    }
}

/**
 * Type-safe wrapper for `struct landlock_path_beneath_attr`.
 */
@JvmInline
@MazewallInternal
public value class LandlockPathBeneathAttrSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getAllowedAccess(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET)

    public fun setAllowedAccess(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET, value)
    }

    public fun getParentFd(): Int = segment.get(JAVA_INT_NATIVE, Layouts.LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET)

    public fun setParentFd(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET, value)
    }

    public companion object {
        context(arena: Arena)
        public fun allocate(): LandlockPathBeneathAttrSegment = LandlockPathBeneathAttrSegment(arena.allocate(Layouts.LANDLOCK_PATH_BENEATH_ATTR))

        context(arena: NativeArena)
        public fun allocate(): LandlockPathBeneathAttrSegment = LandlockPathBeneathAttrSegment(arena.arena.allocate(Layouts.LANDLOCK_PATH_BENEATH_ATTR))
    }
}

/**
 * Type-safe wrapper for `struct pollfd`.
 */
@JvmInline
@MazewallInternal
public value class PollFdSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getFd(): Int = segment.get(JAVA_INT_NATIVE, Layouts.POLLFD_FD_OFFSET)

    public fun setFd(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.POLLFD_FD_OFFSET, value)
    }

    public fun getEvents(): Short = segment.get(JAVA_SHORT_NATIVE, Layouts.POLLFD_EVENTS_OFFSET)

    public fun setEvents(value: Short) {
        segment.set(JAVA_SHORT_NATIVE, Layouts.POLLFD_EVENTS_OFFSET, value)
    }

    public fun getRevents(): Short = segment.get(JAVA_SHORT_NATIVE, Layouts.POLLFD_REVENTS_OFFSET)

    public fun setRevents(value: Short) {
        segment.set(JAVA_SHORT_NATIVE, Layouts.POLLFD_REVENTS_OFFSET, value)
    }

    public companion object {
        context(arena: Arena)
        public fun allocate(): PollFdSegment = PollFdSegment(arena.allocate(Layouts.POLLFD))

        public fun of(managed: ManagedSegment): PollFdSegment = PollFdSegment(managed.native)
    }
}

/**
 * Type-safe wrapper for errno capture state.
 */
@JvmInline
@MazewallInternal
public value class ErrnoSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getErrno(): Int = segment.get(JAVA_INT_NATIVE, Layouts.ERRNO_OFFSET)

    public companion object {
        @PublishedApi
        internal val carrierPool: ThreadLocal<MemorySegment?> = ThreadLocal.withInitial {
            if (Thread.currentThread().isVirtual) {
                null
            } else {
                Arena.global().allocate(Layouts.ERRNO)
            }
        }

        /**
         * Runs [block] with native errno capture state whose lifetime cannot escape the call.
         *
         * Carrier threads reuse a process-lifetime global segment. Virtual threads receive a
         * confined segment backed by a lexical arena because a confined segment cannot safely be
         * pooled or transferred between virtual-thread executions.
         */
        public inline fun <T> withCapturedState(block: (ErrnoSegment) -> T): T {
            if (!Thread.currentThread().isVirtual) {
                return block(ErrnoSegment(checkNotNull(carrierPool.get())))
            }
            return NativeArena.ofConfined().use { arena ->
                block(ErrnoSegment(arena.arena.allocate(Layouts.ERRNO)))
            }
        }

        context(arena: Arena)
        public fun allocate(): ErrnoSegment = ErrnoSegment(arena.allocate(Layouts.ERRNO))
    }
}

/**
 * Type-safe wrapper for `struct seccomp_notif_addfd`.
 */
@JvmInline
@MazewallInternal
public value class SeccompNotifAddFdSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getId(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_ID_OFFSET)

    public fun setId(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_ID_OFFSET, value)
    }

    public fun getFlags(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET)

    public fun setFlags(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET, value)
    }

    public fun getSrcfd(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET)

    public fun setSrcfd(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET, value)
    }

    public fun getNewfd(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET)

    public fun setNewfd(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET, value)
    }

    public fun getNewfdFlags(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET)

    public fun setNewfdFlags(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET, value)
    }

    public companion object {
        public fun of(managed: ManagedSegment): SeccompNotifAddFdSegment = SeccompNotifAddFdSegment(managed.unwrap)

        context(arena: Arena)
        public fun allocate(): SeccompNotifAddFdSegment = SeccompNotifAddFdSegment(arena.allocate(Layouts.SECCOMP_NOTIF_ADDFD))
    }
}

/**
 * Type-safe wrapper for `struct iovec`.
 */
@JvmInline
@MazewallInternal
public value class IovecSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getIovBase(): MemorySegment = segment.get(ValueLayout.ADDRESS, Layouts.IOVEC_BASE_OFFSET)

    public fun setIovBase(value: MemorySegment) {
        segment.set(ValueLayout.ADDRESS, Layouts.IOVEC_BASE_OFFSET, value)
    }

    public fun getIovLen(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.IOVEC_LEN_OFFSET)

    public fun setIovLen(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.IOVEC_LEN_OFFSET, value)
    }

    public companion object {
        public fun of(managed: ManagedSegment): IovecSegment = IovecSegment(managed.unwrap)

        context(arena: Arena)
        public fun allocate(): IovecSegment = IovecSegment(arena.allocate(Layouts.IOVEC))
    }
}

/**
 * Type-safe wrapper for `struct msghdr`.
 */
@JvmInline
@MazewallInternal
public value class MsghdrSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getMsgName(): MemorySegment = segment.get(ValueLayout.ADDRESS, Layouts.MSGHDR_NAME_OFFSET)

    public fun setMsgName(value: MemorySegment) {
        segment.set(ValueLayout.ADDRESS, Layouts.MSGHDR_NAME_OFFSET, value)
    }

    public fun getMsgNamelen(): Int = segment.get(JAVA_INT_NATIVE, Layouts.MSGHDR_NAMELEN_OFFSET)

    public fun setMsgNamelen(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.MSGHDR_NAMELEN_OFFSET, value)
    }

    public fun getMsgIov(): MemorySegment = segment.get(ValueLayout.ADDRESS, Layouts.MSGHDR_IOV_OFFSET)

    public fun setMsgIov(value: MemorySegment) {
        segment.set(ValueLayout.ADDRESS, Layouts.MSGHDR_IOV_OFFSET, value)
    }

    public fun getMsgIovlen(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.MSGHDR_IOVLEN_OFFSET)

    public fun setMsgIovlen(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.MSGHDR_IOVLEN_OFFSET, value)
    }

    public fun getMsgControl(): MemorySegment = segment.get(ValueLayout.ADDRESS, Layouts.MSGHDR_CONTROL_OFFSET)

    public fun setMsgControl(value: MemorySegment) {
        segment.set(ValueLayout.ADDRESS, Layouts.MSGHDR_CONTROL_OFFSET, value)
    }

    public fun getMsgControllen(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.MSGHDR_CONTROLLEN_OFFSET)

    public fun setMsgControllen(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.MSGHDR_CONTROLLEN_OFFSET, value)
    }

    public fun getMsgFlags(): Int = segment.get(JAVA_INT_NATIVE, Layouts.MSGHDR_FLAGS_OFFSET)

    public fun setMsgFlags(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.MSGHDR_FLAGS_OFFSET, value)
    }

    public companion object {
        context(arena: Arena)
        public fun allocate(): MsghdrSegment = MsghdrSegment(arena.allocate(Layouts.MSGHDR))
    }
}

/**
 * Type-safe wrapper for `struct cmsghdr`.
 */
@JvmInline
@MazewallInternal
public value class CmsghdrSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getCmsgLen(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.CMSGHDR_LEN_OFFSET)

    public fun setCmsgLen(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.CMSGHDR_LEN_OFFSET, value)
    }

    public fun getCmsgLevel(): Int = segment.get(JAVA_INT_NATIVE, Layouts.CMSGHDR_LEVEL_OFFSET)

    public fun setCmsgLevel(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.CMSGHDR_LEVEL_OFFSET, value)
    }

    public fun getCmsgType(): Int = segment.get(JAVA_INT_NATIVE, Layouts.CMSGHDR_TYPE_OFFSET)

    public fun setCmsgType(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.CMSGHDR_TYPE_OFFSET, value)
    }

    public fun getDataFd(): Int = segment.get(JAVA_INT_NATIVE, Layouts.CMSGHDR_DATA_OFFSET)

    public fun setDataFd(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.CMSGHDR_DATA_OFFSET, value)
    }

    public fun getDataFd(index: Int): Int = segment.get(JAVA_INT_NATIVE, Layouts.CMSGHDR_DATA_OFFSET + index.toLong() * Int.SIZE_BYTES)

    public fun setDataFd(
        index: Int,
        value: Int,
    ) {
        segment.set(JAVA_INT_NATIVE, Layouts.CMSGHDR_DATA_OFFSET + index.toLong() * Int.SIZE_BYTES, value)
    }

    public companion object {
        private const val CMSG_ALIGN_BYTES = 8L

        public fun align8(length: Long): Long = (length + CMSG_ALIGN_BYTES - 1L) and (CMSG_ALIGN_BYTES - 1L).inv()

        public fun cmsgLen(fdCount: Int): Long = Layouts.CMSGHDR_DATA_OFFSET + fdCount.toLong() * Int.SIZE_BYTES

        public fun cmsgSpace(fdCount: Int): Long = align8(cmsgLen(fdCount))

        context(arena: Arena)
        public fun allocate(): CmsghdrSegment = CmsghdrSegment(arena.allocate(Layouts.CMSGHDR))
    }
}

/**
 * Type-safe wrapper for `struct sockaddr_un`.
 */
@JvmInline
@MazewallInternal
public value class SockaddrUnSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getSunFamily(): Short = segment.get(JAVA_SHORT_NATIVE, Layouts.SOCKADDR_UN_FAMILY_OFFSET)

    public fun setSunFamily(value: Short) {
        segment.set(JAVA_SHORT_NATIVE, Layouts.SOCKADDR_UN_FAMILY_OFFSET, value)
    }

    public fun getSunPath(): MemorySegment = segment.asSlice(Layouts.SOCKADDR_UN_PATH_OFFSET, Layouts.SOCKADDR_UN_PATH_SIZE)

    public companion object {
        context(arena: Arena)
        public fun allocate(): SockaddrUnSegment = SockaddrUnSegment(arena.allocate(Layouts.SOCKADDR_UN))
    }
}

/**
 * Type-safe wrapper for supervisor response packet (header + optional exec path).
 */
@JvmInline
@MazewallInternal
public value class SupervisorResponseSegment(
    public val segment: MemorySegment,
) {
    public val managed: ManagedSegment get() = ConfinedSegment(segment)

    public fun getId(): Long = segment.get(JAVA_LONG_NATIVE, Layouts.SUPERVISOR_RESPONSE_ID_OFFSET)

    public fun setId(value: Long) {
        segment.set(JAVA_LONG_NATIVE, Layouts.SUPERVISOR_RESPONSE_ID_OFFSET, value)
    }

    public fun getDecision(): Byte = segment.get(ValueLayout.JAVA_BYTE, Layouts.SUPERVISOR_RESPONSE_DECISION_OFFSET)

    public fun setDecision(value: Byte) {
        segment.set(ValueLayout.JAVA_BYTE, Layouts.SUPERVISOR_RESPONSE_DECISION_OFFSET, value)
    }

    public fun getErrorNr(): Int = segment.get(JAVA_INT_NATIVE, Layouts.SUPERVISOR_RESPONSE_ERROR_OFFSET)

    public fun setErrorNr(value: Int) {
        segment.set(JAVA_INT_NATIVE, Layouts.SUPERVISOR_RESPONSE_ERROR_OFFSET, value)
    }

    public fun getPath(): String? {
        val len = segment.get(JAVA_INT_NATIVE, Layouts.SUPERVISOR_RESPONSE_PATH_LEN_OFFSET)
        if (len <= 0) {
            return null
        }
        val capped = minOf(len.toLong(), Layouts.SUPERVISOR_RESPONSE_PATH_CAP).toInt()
        val bytes = ByteArray(capped)
        MemorySegment.copy(segment, Layouts.SUPERVISOR_RESPONSE_PATH_OFFSET, MemorySegment.ofArray(bytes), 0L, capped.toLong())
        return String(bytes, StandardCharsets.UTF_8)
    }

    public fun setPath(value: String?) {
        if (value.isNullOrEmpty()) {
            segment.set(JAVA_INT_NATIVE, Layouts.SUPERVISOR_RESPONSE_PATH_LEN_OFFSET, 0)
            return
        }
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        val capped = minOf(bytes.size.toLong(), Layouts.SUPERVISOR_RESPONSE_PATH_CAP).toInt()
        segment.set(JAVA_INT_NATIVE, Layouts.SUPERVISOR_RESPONSE_PATH_LEN_OFFSET, capped)
        MemorySegment.copy(MemorySegment.ofArray(bytes), 0L, segment, Layouts.SUPERVISOR_RESPONSE_PATH_OFFSET, capped.toLong())
    }

    public companion object {
        public fun of(managed: ManagedSegment): SupervisorResponseSegment = SupervisorResponseSegment(managed.unwrap)

        context(arena: NativeArena)
        public fun allocate(): SupervisorResponseSegment = SupervisorResponseSegment(arena.allocate(Layouts.SUPERVISOR_RESPONSE_SIZE).unwrap)
    }
}

@MazewallInternal
public fun MemorySegment.readByte(offset: Long): Byte = this.get(ValueLayout.JAVA_BYTE, offset)

@MazewallInternal
public fun MemorySegment.writeByte(
    offset: Long,
    value: Byte,
) {
    this.set(ValueLayout.JAVA_BYTE, offset, value)
}

@MazewallInternal
public fun MemorySegment.readShort(offset: Long): Short = this.get(JAVA_SHORT_NATIVE, offset)

@MazewallInternal
public fun MemorySegment.writeShort(
    offset: Long,
    value: Short,
) {
    this.set(JAVA_SHORT_NATIVE, offset, value)
}

@MazewallInternal
public fun MemorySegment.readInt(offset: Long): Int = this.get(JAVA_INT_NATIVE, offset)

@MazewallInternal
public fun MemorySegment.writeInt(
    offset: Long,
    value: Int,
) {
    this.set(JAVA_INT_NATIVE, offset, value)
}

@MazewallInternal
public fun MemorySegment.readIntUnaligned(offset: Long): Int = this.get(ValueLayout.JAVA_INT_UNALIGNED, offset)

@MazewallInternal
public fun MemorySegment.writeIntUnaligned(
    offset: Long,
    value: Int,
) {
    this.set(ValueLayout.JAVA_INT_UNALIGNED, offset, value)
}

@MazewallInternal
public fun MemorySegment.readLong(offset: Long): Long = this.get(JAVA_LONG_NATIVE, offset)

@MazewallInternal
public fun MemorySegment.writeLong(
    offset: Long,
    value: Long,
) {
    this.set(JAVA_LONG_NATIVE, offset, value)
}

@MazewallInternal
public fun MemorySegment.readLongUnaligned(offset: Long): Long = this.get(ValueLayout.JAVA_LONG_UNALIGNED, offset)

@MazewallInternal
public fun MemorySegment.writeLongUnaligned(
    offset: Long,
    value: Long,
) {
    this.set(ValueLayout.JAVA_LONG_UNALIGNED, offset, value)
}

@MazewallInternal
public fun MemorySegment.readAddress(offset: Long): MemorySegment = this.get(ValueLayout.ADDRESS, offset)

@MazewallInternal
public fun MemorySegment.writeAddress(
    offset: Long,
    value: MemorySegment,
) {
    this.set(ValueLayout.ADDRESS, offset, value)
}

private val JAVA_INT_BE = ValueLayout.JAVA_INT.withOrder(java.nio.ByteOrder.BIG_ENDIAN)
private val JAVA_INT_BE_UNALIGNED = ValueLayout.JAVA_INT.withOrder(java.nio.ByteOrder.BIG_ENDIAN).withByteAlignment(1)
private val JAVA_LONG_BE = ValueLayout.JAVA_LONG.withOrder(java.nio.ByteOrder.BIG_ENDIAN)
private val JAVA_LONG_BE_UNALIGNED = ValueLayout.JAVA_LONG.withOrder(java.nio.ByteOrder.BIG_ENDIAN).withByteAlignment(1)

@MazewallInternal
public fun MemorySegment.writeIntBigEndian(
    offset: Long,
    value: Int,
) {
    this.set(JAVA_INT_BE, offset, value)
}

@MazewallInternal
public fun MemorySegment.writeIntBigEndianUnaligned(
    offset: Long,
    value: Int,
) {
    this.set(JAVA_INT_BE_UNALIGNED, offset, value)
}

@MazewallInternal
public fun MemorySegment.writeLongBigEndian(
    offset: Long,
    value: Long,
) {
    this.set(JAVA_LONG_BE, offset, value)
}

@MazewallInternal
public fun MemorySegment.writeLongBigEndianUnaligned(
    offset: Long,
    value: Long,
) {
    this.set(JAVA_LONG_BE_UNALIGNED, offset, value)
}

private const val STRERROR_MAX_BYTES = 1024L

@MazewallInternal
public fun getSystemStrerror(errno: Int): String? {
    val linker = java.lang.foreign.Linker
        .nativeLinker()
    val stdlib = linker.defaultLookup()
    val strerrorAddress = stdlib.find("strerror").orElse(null) ?: return null
    val strerror = linker.downcallHandle(
        strerrorAddress,
        java.lang.foreign.FunctionDescriptor.of(
            java.lang.foreign.ValueLayout.ADDRESS,
            JAVA_INT_NATIVE,
        ),
    )
    val segment = strerror.invoke(errno) as java.lang.foreign.MemorySegment
    return segment.reinterpret(STRERROR_MAX_BYTES).getString(0)
}
