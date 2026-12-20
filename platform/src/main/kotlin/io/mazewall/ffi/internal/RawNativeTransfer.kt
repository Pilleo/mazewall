package io.mazewall.ffi.internal

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.native
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import java.lang.foreign.ValueLayout
import java.util.Collections

private typealias TransferSchema = (RawNativeTransfer.Arguments) -> Unit

/** Explicit top-level pointer schemas; unknown managed arguments never reach syscall(2). */
@MazewallInternal
public object RawNativeTransfer {
    private const val ARG_0 = 0
    private const val ARG_1 = 1
    private const val ARG_2 = 2
    private const val ARG_3 = 3
    private const val ARG_4 = 4
    private const val ARG_5 = 5

    private const val AMD64_POLL_NR = 7L
    private const val AMD64_PPOLL_NR = 271L
    private const val AARCH64_PPOLL_NR = 73L
    private const val AMD64_RECVMSG_NR = 47L
    private const val AARCH64_RECVMSG_NR = 212L

    private const val TIMESPEC_SIZE = 16L
    private const val SOCKETPAIR_FDS_SIZE = 8L
    private const val SECCOMP_SET_MODE_STRICT_OP = 0L
    private const val SECCOMP_GET_ACTION_AVAIL_OP = 2L
    private const val SECCOMP_GET_ACTION_AVAIL_SIZE = 4L
    private const val SECCOMP_GET_NOTIF_SIZES_OP = 3L
    private const val SECCOMP_NOTIF_SIZES_BYTES = 6L
    private const val PERF_EVENT_ATTR_SIZE_OFFSET = 4L
    private const val PERF_EVENT_ATTR_MIN_SIZE = 8L
    private const val PERF_EVENT_ATTR_DEFAULT_SIZE = 64L

    private val amd64Schemas: Map<Long, TransferSchema> = buildSchemas(Arch.AMD64)
    private val aarch64Schemas: Map<Long, TransferSchema> = buildSchemas(Arch.AARCH64)

    public fun validate(
        nr: Long,
        args: Array<NativeArg>,
    ) {
        if (args.none { it is NativeArg.MemoryArg }) return // Explicit raw-address escape hatch.
        validate(nr, args, Arch.current())
    }

    public fun validate(
        nr: Long,
        args: Array<NativeArg>,
        arch: Arch,
    ) {
        if (args.none { it is NativeArg.MemoryArg }) return // Explicit raw-address escape hatch.
        val schemas = schemasFor(arch)
        val arguments = Arguments(args)
        schemas[nr]?.invoke(arguments)
        arguments.requireComplete()
    }

    private fun schemasFor(arch: Arch): Map<Long, TransferSchema> =
        when (arch) {
            Arch.AMD64 -> amd64Schemas
            Arch.AARCH64 -> aarch64Schemas
            else -> throw UnsupportedOperationException("Architecture not supported: ${arch.name}")
        }

    private fun buildSchemas(arch: Arch): Map<Long, TransferSchema> {
        val schemas = LinkedHashMap<Long, TransferSchema>()
        schemas.registerIoSchemas(arch)
        schemas.registerNetworkSchemas(arch)
        schemas.registerSecuritySchemas(arch)
        return Collections.unmodifiableMap(schemas)
    }

    private fun MutableMap<Long, TransferSchema>.registerIoSchemas(arch: Arch) {
        register(arch.read) { a -> a.bytes(ARG_1, a.number(ARG_2), writable = true) }
        register(arch.pread64) { a -> a.bytes(ARG_1, a.number(ARG_2), writable = true) }
        register(arch.write) { a -> a.bytes(ARG_1, a.number(ARG_2)) }
        register(arch.pwrite64) { a -> a.bytes(ARG_1, a.number(ARG_2)) }
        register(arch.getcwd) { a -> a.bytes(ARG_0, a.number(ARG_1), writable = true) }
        register(arch.getrandom) { a -> a.bytes(ARG_0, a.number(ARG_1), writable = true) }
        // struct timespec is two native longs on the supported LP64 ABIs.
        register(arch.clock_gettime) { a -> a.bytes(ARG_1, TIMESPEC_SIZE, writable = true) }
        register(arch.mprotect) { a -> a.bytes(ARG_0, a.number(ARG_1)) }
        register(arch.pkeyMprotect) { a -> a.bytes(ARG_0, a.number(ARG_1)) }
        register(arch.fstat) { a -> a.bytes(ARG_1, Layouts.statLayoutFor(arch).byteSize(), writable = true) }
        register(arch.readlink) { a ->
            a.path(ARG_0)
            a.bytes(ARG_1, a.number(ARG_2), writable = true)
        }
        register(arch.readlinkat) { a ->
            a.path(ARG_1)
            a.bytes(ARG_2, a.number(ARG_3), writable = true)
        }
        register(arch.open) { a -> a.path(ARG_0) }
        register(arch.memfdCreate) { a -> a.path(ARG_0) }
        register(arch.openat) { a -> a.path(ARG_1) }
        register(arch.openat2) { a ->
            a.path(ARG_1)
            a.bytes(ARG_2, a.number(ARG_3))
        }
        register(arch.ioctl) { a -> a.memory(ARG_2)?.let { segment -> NativeTransfer.ioctl(a.number(ARG_1), segment) } }
        if (arch == Arch.AMD64) {
            register(AMD64_POLL_NR) { a -> a.elements(ARG_0, a.number(ARG_1), Layouts.POLLFD_SIZE, writable = true) }
        }
        val ppollNr = when (arch) {
            Arch.AMD64 -> AMD64_PPOLL_NR
            Arch.AARCH64 -> AARCH64_PPOLL_NR
            else -> throw UnsupportedOperationException("Architecture not supported: ${arch.name}")
        }
        register(ppollNr) { a ->
            a.elements(ARG_0, a.number(ARG_1), Layouts.POLLFD_SIZE, writable = true)
            a.bytes(ARG_2, TIMESPEC_SIZE, writable = true)
            a.bytes(ARG_3, a.number(ARG_4))
        }
        register(arch.processVmReadv) { a ->
            a.elements(ARG_1, a.number(ARG_2), Layouts.IOVEC.byteSize())
            a.elements(ARG_3, a.number(ARG_4), Layouts.IOVEC.byteSize())
        }
        register(arch.processVmWritev) { a ->
            a.elements(ARG_1, a.number(ARG_2), Layouts.IOVEC.byteSize())
            a.elements(ARG_3, a.number(ARG_4), Layouts.IOVEC.byteSize())
        }
    }

    private fun MutableMap<Long, TransferSchema>.registerNetworkSchemas(arch: Arch) {
        register(arch.recvfrom) { a ->
            a.bytes(ARG_1, a.number(ARG_2), writable = true)
            a.socketAddress(ARG_4, ARG_5)
        }
        register(arch.sendto) { a ->
            a.bytes(ARG_1, a.number(ARG_2))
            a.bytes(ARG_4, a.number(ARG_5))
        }
        register(arch.bind) { a -> a.bytes(ARG_1, a.number(ARG_2)) }
        register(arch.connect) { a -> a.bytes(ARG_1, a.number(ARG_2)) }
        register(arch.accept) { a -> a.socketAddress(ARG_1, ARG_2) }
        register(arch.accept4) { a -> a.socketAddress(ARG_1, ARG_2) }
        register(arch.getsockname) { a -> a.socketAddress(ARG_1, ARG_2) }
        register(arch.getpeername) { a -> a.socketAddress(ARG_1, ARG_2) }
        register(arch.setsockopt) { a -> a.bytes(ARG_3, a.number(ARG_4)) }
        register(arch.getsockopt) { a -> a.socketAddress(ARG_3, ARG_4) }
        register(arch.sendmsg) { a -> a.bytes(ARG_1, Layouts.MSGHDR.byteSize()) }
        val recvmsgNr = when (arch) {
            Arch.AMD64 -> AMD64_RECVMSG_NR
            Arch.AARCH64 -> AARCH64_RECVMSG_NR
            else -> throw UnsupportedOperationException("Architecture not supported: ${arch.name}")
        }
        register(recvmsgNr) { a -> a.bytes(ARG_1, Layouts.MSGHDR.byteSize(), writable = true) }
        register(arch.socketpair) { a -> a.bytes(ARG_3, SOCKETPAIR_FDS_SIZE, writable = true) }
    }

    private fun MutableMap<Long, TransferSchema>.registerSecuritySchemas(arch: Arch) {
        register(arch.bpf) { a -> a.bytes(ARG_1, a.number(ARG_2), writable = true) }
        register(arch.pidfdSendSignal) { a -> a.bytes(ARG_2, Layouts.SIGINFO_T_SIZE) }
        register(NativeConstants.LANDLOCK_CREATE_RULESET_NR) { a -> a.bytes(ARG_0, a.number(ARG_1)) }
        register(NativeConstants.LANDLOCK_ADD_RULE_NR) { a ->
            when (val ruleType = a.number(ARG_1)) {
                NativeConstants.LANDLOCK_RULE_PATH_BENEATH.toLong() -> a.bytes(ARG_2, Layouts.LANDLOCK_PATH_BENEATH_ATTR.byteSize())
                NativeConstants.LANDLOCK_RULE_NET_PORT.toLong() -> a.bytes(ARG_2, Layouts.LANDLOCK_NET_PORT_ATTR_SIZE)
                else -> throw IllegalArgumentException("Unsupported landlock_add_rule rule type: $ruleType")
            }
        }
        register(arch.seccompSyscallNumber) { a ->
            when (val op = a.number(ARG_0)) {
                SECCOMP_SET_MODE_STRICT_OP -> Unit
                NativeConstants.SECCOMP_SET_MODE_FILTER.toLong() -> a.bytes(ARG_2, Layouts.SOCK_FPROG.byteSize())
                SECCOMP_GET_ACTION_AVAIL_OP -> a.bytes(ARG_2, SECCOMP_GET_ACTION_AVAIL_SIZE)
                SECCOMP_GET_NOTIF_SIZES_OP -> a.bytes(ARG_2, SECCOMP_NOTIF_SIZES_BYTES, writable = true)
                else -> throw IllegalArgumentException("Unsupported seccomp operation: $op")
            }
        }
        register(arch.perfEventOpen) { a ->
            a.memory(ARG_0)?.let { attr ->
                NativeTransfer.bytes(attr, PERF_EVENT_ATTR_MIN_SIZE, writable = true)
                val size = Integer.toUnsignedLong(attr.native.get(ValueLayout.JAVA_INT, PERF_EVENT_ATTR_SIZE_OFFSET))
                NativeTransfer.bytes(attr, if (size == 0L) PERF_EVENT_ATTR_DEFAULT_SIZE else size, writable = true)
            }
        }
    }

    private fun MutableMap<Long, TransferSchema>.register(
        nr: Int,
        schema: TransferSchema,
    ) {
        if (nr < 0) return
        register(nr.toLong(), schema)
    }

    private fun MutableMap<Long, TransferSchema>.register(
        nr: Long,
        schema: TransferSchema,
    ) {
        if (nr < 0L) return
        check(put(nr, schema) == null) { "Duplicate raw native transfer schema for syscall $nr" }
    }

    public class Arguments(
        private val args: Array<NativeArg>,
    ) {
        private val checked = BooleanArray(args.size)

        public fun number(index: Int): Long {
            val arg = args[index]
            require(arg !is NativeArg.MemoryArg || (arg.value.address() == 0L && arg.value.byteSize() == 0L)) { "Managed pointer supplied as syscall scalar argument ${index + 1}" }
            return arg.asLong
        }

        public fun memory(index: Int): ManagedSegment? {
            val arg = args[index]
            if (arg is NativeArg.MemoryArg) {
                checked[index] = true
                NativeTransfer.bytes(arg.value)
                return arg.value
            }
            require(arg.asLong == 0L) { "Raw pointer mixed with managed syscall arguments at ${index + 1}" }
            return null
        }

        public fun bytes(
            index: Int,
            count: Long,
            writable: Boolean = false,
        ) {
            memory(index)?.let { segment -> NativeTransfer.bytes(segment, count, writable) }
        }

        public fun elements(
            index: Int,
            count: Long,
            size: Long,
            writable: Boolean = false,
        ) {
            memory(index)?.let { segment -> NativeTransfer.elements(segment, count, size, writable) }
        }

        public fun path(index: Int) {
            memory(index)?.let(NativeTransfer::path)
        }

        public fun socketAddress(
            address: Int,
            length: Int,
        ) {
            val buffer = memory(address)
            val size = memory(length)
            if (buffer != null && buffer.address() != 0L) {
                requireNotNull(size) { "Managed socket output requires a managed length" }
                NativeTransfer.socketAddress(buffer, size)
            }
        }

        public fun requireComplete() {
            args.forEachIndexed { index, arg ->
                if (arg is NativeArg.MemoryArg && !checked[index]) {
                    // Historical callers also use MemoryArg(NULL) for scalar zero/unused slots.
                    require(arg.value.address() == 0L && arg.value.byteSize() == 0L) { "No managed pointer schema for syscall argument ${index + 1}" }
                    NativeTransfer.bytes(arg.value, 0)
                }
            }
        }
    }
}
