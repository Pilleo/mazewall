package io.mazewall.portal

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.CleanupFailure
import io.mazewall.portal.spi.CleanupOutcome
import io.mazewall.portal.spi.PortalAdmission
import io.mazewall.portal.spi.PortalGrantProvenance
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Broker-granted resources. These are not live host Java objects; they become
 * `SCM_RIGHTS` descriptors on the wire.
 */
public class Capability private constructor() {
    /**
     * Sole owner of a granted descriptor, shared by every in-process wrapper alias.
     * Borrow keeps the descriptor alive through an operation. Close waits for borrows, rejects
     * later borrows, and is idempotent after native retirement; failed pre-native close is retryable.
     * A descriptor borrowed by a callback must never escape that callback.
     */
    public class ReadFd internal constructor(
        private val fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>,
        internal val provenance: PortalGrantProvenance?,
        private val engine: NativeEngine = LinuxNative,
    ) : AutoCloseable {
        internal constructor(fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>) : this(fd, null)

        private val lock = ReentrantLock()
        private var closed = false
        private var retired = false
        internal val isRetired: Boolean get() = lock.withLock { retired }

        /** The descriptor must not escape this borrow. Close waits until the action returns. */
        @MazewallInternal
        public fun <T> borrow(action: (FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>) -> T): T =
            lock.withLock {
            check(!closed) { "capability is closed" }
            action(fd)
        }

        internal fun <T> borrowUntil(
            deadline: Deadline,
            cancelled: () -> Boolean,
            action: (FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>) -> T,
        ): T {
            PortalAdmission.acquire(lock, deadline, cancelled)
            try {
                check(!closed) { "capability is closed" }
                return action(fd)
            } finally {
                lock.unlock()
            }
        }

        internal fun duplicateUntil(
            deadline: Deadline,
            cancelled: () -> Boolean,
        ): ReadFd =
            borrowUntil(deadline, cancelled) { source ->
                val duplicate =
                    (if (isLinuxHost) reopenIndependentIfRegular(source) else null)
                        ?: engine.raw.fcntl(source, NativeConstants.F_DUPFD_CLOEXEC, 0).getFdOrThrow("duplicate portal grant", FileDescriptorRole.Granted)
                ReadFd(duplicate, provenance, engine)
            }

        private fun reopenIndependentIfRegular(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
        ): FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>? =
            NativeArena.ofConfined().use { arena ->
                val sourceStat = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                engine.fileSystem.fstat(source, sourceStat).getOrThrow("fstat portal grant")
                val fileType = sourceStat.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                if (fileType != NativeConstants.S_IFREG) {
                    return@use null
                }
                val expectedDev = sourceStat.readLong(Layouts.STAT_DEV_OFFSET)
                val expectedIno = sourceStat.readLong(Layouts.STAT_INO_OFFSET)
                val reopened =
                    engine.fileSystem
                        .open(
                            arena.allocateFrom("/proc/self/fd/${source.value}"),
                            OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                        ).getFdOrThrow("reopen portal grant", FileDescriptorRole.Granted)
                ResourceRetirement.runWithRollback(
                    action = {
                        val reopenedStat = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                        engine.fileSystem.fstat(reopened, reopenedStat).getOrThrow("fstat reopened portal grant")
                        check(
                            reopenedStat.readLong(Layouts.STAT_DEV_OFFSET) == expectedDev &&
                                reopenedStat.readLong(Layouts.STAT_INO_OFFSET) == expectedIno,
                        ) { "reopened portal grant identity changed" }
                        reopened
                    },
                    rollback = { reopened.close(engine.fileSystem) },
                )
            }

        /** Reads at the shared file offset. Returns zero at EOF. Use a buffer of at most 64 KiB. */
        public fun read(buffer: ByteArray): Int {
            require(buffer.size in 1..MAX_READ_BYTES) { "Portal read buffer must contain 1 to 65536 bytes" }
            return borrow { source ->
                NativeArena.ofConfined().use { arena ->
                    val scratch = arena.allocate(buffer.size.toLong())
                    val count = readWithRetry(source, scratch, buffer.size.toLong())
                    ManagedSegment.copy(scratch, 0, buffer, 0, count)
                    count
                }
            }
        }

        private fun readWithRetry(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
            scratch: ManagedSegment,
            length: Long,
        ): Int {
            while (true) {
                when (val result = engine.memory.read(source, scratch, length)) {
                    is LinuxNative.SyscallResult.Success -> return result.value.toInt()
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno == NativeConstants.EINTR) continue
                        result.getOrThrow("read portal grant")
                    }
                }
            }
        }

        public override fun close(): Unit =
            lock.withLock {
            check(lock.holdCount == 1) { "cannot close capability from its active borrow" }
            if (!retired) {
                closed = true
                val result = engine.fileSystem
                    .close(fd)
                retired = true // Native result is terminal, even errno: its integer may already be reused.
                result.getOrThrow("close portal capability")
            }
        }
    }

    @MazewallInternal
    public companion object {
        private const val MAX_READ_BYTES = 64 * 1024
        private val isLinuxHost: Boolean =
            System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")

        /**
         * Retire every supplied owner and return the owners whose close failed before native
         * dispatch. Callers must retain [CapabilityRetirementOutcome.retained] and retry them.
         */
        internal fun retireAll(capabilities: List<ReadFd>): CapabilityRetirementOutcome {
            val cleanup = CleanupCollector()
            capabilities.forEachIndexed { index, capability ->
                cleanup.attempt("portal capability[$index]") { capability.close() }
            }
            return CapabilityRetirementOutcome(
                failures = cleanup.outcome().failures,
                retained = capabilities.filterNot(ReadFd::isRetired),
            )
        }

        /** Release every in-process owner, preserving fatal failures and avoiding skipped descriptors. */
        @MazewallInternal
        public fun closeAll(capabilities: List<ReadFd>) {
            retireAll(capabilities).failureOrNull()?.let { throw it }
        }

        /** Adopt a granted FD received by the worker. Not a host `InputStream`. */
        @JvmStatic
        @MazewallInternal
        public fun readFd(fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>): ReadFd = ReadFd(fd)
    }
}

internal data class CapabilityRetirementOutcome(
    val failures: List<CleanupFailure>,
    val retained: List<Capability.ReadFd>,
) {
    val complete: Boolean get() = failures.isEmpty() && retained.isEmpty()

    fun failureOrNull(): Throwable? = CleanupOutcome(failures).failureOrNull()
}
