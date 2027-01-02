package dev.mazewall.platform.engine

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SharedSegment
import dev.mazewall.ffi.memory.asReadOnlyByteBuffer
import dev.mazewall.ffi.memory.native
import dev.mazewall.platform.engine.LinuxNative.SyscallResult
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** Owns one mmap/munmap pair. Failed munmap stays mapped for a later close. */
@MazewallInternal
public class NativeMapping(
    private val native: RawSyscallOperations,
    public val address: Long,
    public val length: Long,
) : AutoCloseable {
    private val trackingId: Long =
        if (leakAuditEnabled()) {
            nextId.incrementAndGet().also { id ->
                liveMappings[id] = LiveMapping(id, address, length, Throwable("NativeMapping allocation site"))
            }
        } else {
            0L
        }

    private sealed interface MappingState {
        data object Open : MappingState

        class Viewing(
            private val arena: NativeArena,
            val segment: ManagedSegment,
        ) : MappingState,
            AutoCloseable {
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Ownership transfers to Closing; closed before munmap(2) in NativeMapping.close().
            @Suppress("MissingUseCall")
            fun beginClosing(): Closing = Closing(arena)

            override fun close() {
                arena.close()
            }
        }

        class Closing(
            private val pendingArena: NativeArena,
        ) : MappingState,
            AutoCloseable {
            override fun close() {
                pendingArena.close()
            }
        }

        data object ClosingReady : MappingState

        data object Unmapped : MappingState
    }

    private var state: MappingState = MappingState.Open

    /**
     * Returns a fresh read-only [ByteBuffer] view bound to a closeable shared [NativeArena] owned
     * by this mapping. [close] closes that arena before calling `munmap(2)` so subsequent buffer
     * reads throw [IllegalStateException] instead of dereferencing unmapped memory.
     */
    @Synchronized
    public fun asReadOnlyByteBuffer(): ByteBuffer {
        require(length in 0L..Int.MAX_VALUE.toLong()) { "Mapping length $length exceeds ByteBuffer limit" }
        return getOrCreateViewingSegment().asReadOnlyByteBuffer()
    }

    /**
     * Returns a read-only [ManagedSegment] view bound to the closeable shared [NativeArena] owned
     * by this mapping. [close] closes that arena before calling `munmap(2)` so subsequent segment
     * reads throw [IllegalStateException] instead of dereferencing unmapped memory.
     */
    @Synchronized
    public fun asReadOnlySegment(): ManagedSegment = SharedSegment(getOrCreateViewingSegment().native.asReadOnly())

    private fun getOrCreateViewingSegment(): ManagedSegment =
        when (val current = state) {
            is MappingState.Viewing -> current.segment
            MappingState.Open -> {
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Owned by MappingState.Viewing and closed in NativeMapping.close() (or finally on init failure).
                @Suppress("MissingUseCall")
                val arena = NativeArena.ofShared()
                var committed = false
                try {
                    val created = ManagedSegment.ofAddress(address, length, arena)

                    // SUPPRESSION-RATIONALE: [cleanup-boundary] Stored in `state` and closed deterministically in NativeMapping.close().
                    @Suppress("MissingUseCall")
                    val viewing = MappingState.Viewing(arena, created)
                    state = viewing
                    committed = true
                    created
                } finally {
                    if (!committed) {
                        arena.close()
                    }
                }
            }
            is MappingState.Closing, MappingState.ClosingReady, MappingState.Unmapped -> error("NativeMapping is closed")
        }

    @Synchronized
    override fun close() {
        when (val current = state) {
            MappingState.Unmapped -> return
            is MappingState.Viewing -> {
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Stored in `state` before close() so retries still reject new views and close the arena before munmap(2).
                @Suppress("MissingUseCall")
                val closing = current.beginClosing()
                state = closing
                closing.close()
                state = MappingState.ClosingReady
            }
            is MappingState.Closing -> {
                current.close()
                state = MappingState.ClosingReady
            }
            MappingState.Open -> state = MappingState.ClosingReady
            MappingState.ClosingReady -> Unit
        }
        val nr = Syscall.MUNMAP.numberFor(Arch.current()).toLong()
        when (val result = native.syscall(nr, NativeArg.LongArg(address), NativeArg.LongArg(length))) {
            is SyscallResult.Success -> {
                state = MappingState.Unmapped
                if (trackingId != 0L) {
                    liveMappings.remove(trackingId)
                }
            }
            is SyscallResult.Error -> result.throwErrno("munmap")
        }
    }

    public data class LiveMapping(
        public val id: Long,
        public val address: Long,
        public val length: Long,
        public val allocationSite: Throwable?,
    )

    public companion object {
        private const val MAP_SHARED = 1
        private val nextId = AtomicLong(0L)
        private val liveMappings = ConcurrentHashMap<Long, LiveMapping>()

        private fun leakAuditEnabled(): Boolean = System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true

        /** Returns currently open tracked mappings when `-Dmazewall.leakAudit=true` is enabled. */
        public fun snapshotLive(): List<LiveMapping> = liveMappings.values.sortedBy { it.id }

        public fun map(
            native: RawSyscallOperations,
            fd: Int,
            length: Long,
            protection: Int,
            offset: Long,
            flags: Int = MAP_SHARED,
        ): NativeMapping {
            val nr = Syscall.MMAP.numberFor(Arch.current()).toLong()
            val result =
                native.syscall(
                    nr,
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(length),
                    NativeArg.LongArg(protection.toLong()),
                    NativeArg.LongArg(flags.toLong()),
                    NativeArg.LongArg(fd.toLong()),
                    NativeArg.LongArg(offset),
                )
            val address =
                when (result) {
                    is SyscallResult.Success -> result.value.also { check(it != 0L) { "mmap returned NULL" } }
                    is SyscallResult.Error -> result.throwErrno("mmap")
                }
            return NativeMapping(native, address, length)
        }

        /** Loans a [NativeMapping] strictly for the duration of [block] and deterministically unmaps it fatal-first. */
        public fun <T> withMappedMemory(
            native: RawSyscallOperations,
            fd: Int,
            length: Long,
            protection: Int,
            offset: Long,
            flags: Int = MAP_SHARED,
            block: (NativeMapping) -> T,
        ): T {
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Closed in ResourceRetirement.runWithCleanup on all exit paths.
            @Suppress("MissingUseCall")
            val mapping = map(native, fd, length, protection, offset, flags)
            return ResourceRetirement.runWithCleanup(
                action = { block(mapping) },
                cleanup = { attempt { mapping.close() } },
            )
        }
    }
}

@MazewallInternal
public fun NativeEngine.mapMemory(
    length: Long,
    prot: MmapProt,
    flags: MmapFlags,
    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    offset: Long = 0L,
    addr: Long = 0L,
): NativeMapping {
    val result = fileSystem.mmap(addr, length, prot, flags, fd, offset)
    val address =
        when (result) {
            is SyscallResult.Success -> result.value.also { check(it != 0L) { "mmap returned NULL" } }
            is SyscallResult.Error -> result.throwErrno("mmap")
        }
    return NativeMapping(raw, address, length)
}
