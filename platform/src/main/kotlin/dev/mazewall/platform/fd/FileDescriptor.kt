package dev.mazewall.platform.fd

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.ConcurrentHashMap

/**
 * Marker interfaces for File Descriptor lifecycle states.
 */
@MazewallInternal
public sealed interface FdState {
    /** The descriptor is open and valid for I/O operations. */

@MazewallInternal
    public interface Open : FdState

    /** The descriptor has been closed and is no longer valid. */

@MazewallInternal
    public interface Closed : FdState
}

/**
 * Marker interfaces for File Descriptor roles to provide compile-time safety.
 */
@MazewallInternal
public sealed interface FileDescriptorRole {
    /** A generic file descriptor with no specialized role. */

@MazewallInternal
    public data object Generic : FileDescriptorRole

    /** A Landlock ruleset file descriptor. */

@MazewallInternal
    public data object Ruleset : FileDescriptorRole

    /** A directory or file descriptor opened with O_PATH. */

@MazewallInternal
    public data object OPath : FileDescriptorRole

    /** A seccomp user notification listener file descriptor. */

@MazewallInternal
    public data object SeccompNotif : FileDescriptorRole

    /** A Unix domain socket file descriptor. */

@MazewallInternal
    public data object UnixSocket : FileDescriptorRole

    /** A pidfd from pidfd_open(2). */

@MazewallInternal
    public data object Pid : FileDescriptorRole

    /** A pipe end from pipe2(2). */

@MazewallInternal
    public data object Pipe : FileDescriptorRole

    /** An epoll instance from epoll_create1(2). */

@MazewallInternal
    public data object Epoll : FileDescriptorRole

    /**
     * A descriptor granted by a more-privileged process over `SCM_RIGHTS`
     * (broker → worker). Not a seccomp listener.
     */

@MazewallInternal
    public data object Granted : FileDescriptorRole

    /** A bpf(2) map, program, BTF, link, or related perf event. */

@MazewallInternal
    public data object Bpf : FileDescriptorRole

    /** An anonymous memory file descriptor from memfd_create(2). */

@MazewallInternal
    public data object Memfd : FileDescriptorRole
}

/**
 * Ownership status of a file descriptor.
 *
 * - **Owned**: The descriptor was created by consuming a native acquisition receipt.
 *   It represents a real file descriptor that this code owns and is responsible for closing.
 * - **Unowned**: The descriptor was created via [FileDescriptor.generic] or role-specific factories
 *   like [FileDescriptor.unixSocket], [FileDescriptor.seccompNotif], etc. It represents an invented integer or a descriptor
 *   owned by another component. Closing an Unowned descriptor will throw [IllegalStateException].
 */
@MazewallInternal
public sealed interface FdOwnership {
    /** This descriptor is owned by the current code and can be closed. */

@MazewallInternal
    public data object Owned : FdOwnership

    /** This descriptor is not owned by the current code and must not be closed. */

@MazewallInternal
    public data object Unowned : FdOwnership
}

/**
 * Process-wide generation stamps so a leftover [FdState.Open] token cannot
 * operate on a later kernel reuse of the same integer.
 */
@MazewallInternal
public object FdEpoch {
    private data class Slot(
        val generation: Long,
        val owned: Boolean,
        val allocationSite: Throwable? = null,
        val synthetic: Boolean = false,
        val testDisplayName: String? = null,
    )

    @MazewallInternal
    public data class LiveOwnedDescriptor(
        public val fd: Int,
        public val generation: Long,
        public val allocationSite: Throwable?,
        public val testDisplayName: String? = null,
    )

    private val sequence = java.util.concurrent.atomic
        .AtomicLong()
    private val table = ConcurrentHashMap<Int, Slot>()
    private val activeTestDisplayName = ThreadLocal<String?>()

    /** Optional test display name recorded on owned allocations when `mazewall.leakAudit=true`. */
    @MazewallInternal
    public var currentTestDisplayName: String?
        get() = activeTestDisplayName.get()
        set(value) {
            if (value == null) activeTestDisplayName.remove() else activeTestDisplayName.set(value)
        }

    private val leakAuditEnabled: Boolean
        get() = System.getProperty("mazewall.leakAudit")?.equals("true", ignoreCase = true) == true

    public fun borrowLiveGeneration(fd: Int): Long = if (fd < 0) 0L else table[fd]?.generation ?: 0L

    public fun adoptKernelReuse(fd: Int): Long = adoptKernelReuse(fd, synthetic = false)

    public fun adoptKernelReuse(
        fd: Int,
        synthetic: Boolean,
    ): Long {
        if (fd < 0) return 0L
        val identity = nextIdentity()
        val testName = if (leakAuditEnabled) currentTestDisplayName else null
        val allocationSite =
            if (leakAuditEnabled) {
                val suffix = testName?.let { ", test=$it" }.orEmpty()
                Throwable("FdEpoch owned allocation (fd=$fd$suffix)")
            } else {
                null
            }
        table[fd] = Slot(identity, true, allocationSite, synthetic, testName)
        return identity
    }

    /** Returns every currently live owned descriptor tracked in the epoch registry. */
    @MazewallInternal
    public fun snapshotOwned(): List<LiveOwnedDescriptor> =
        table.entries
            .filter { it.value.owned }
            .map { LiveOwnedDescriptor(it.key, it.value.generation, it.value.allocationSite, it.value.testDisplayName) }
            .sortedBy { it.generation }

    /** Returns every currently live real (non-synthetic) owned descriptor tracked in the epoch registry. */
    @MazewallInternal
    public fun snapshotRealOwned(): List<LiveOwnedDescriptor> =
        table.entries
            .filter { it.value.owned && !it.value.synthetic }
            .map { LiveOwnedDescriptor(it.key, it.value.generation, it.value.allocationSite, it.value.testDisplayName) }
            .sortedBy { it.generation }

    private fun nextIdentity(): Long =
        sequence.updateAndGet { previous ->
            check(previous < Long.MAX_VALUE) { "Descriptor identity space exhausted" }
            previous + 1
        }

    public fun retire(
        fd: Int,
        generation: Long,
    ): Boolean {
        val slot = table[fd] ?: return false
        return synchronized(slot) {
            slot.generation == generation && table.remove(fd, slot)
        }
    }

    /** Pins both tracked generations against retirement for one native operation. */
    @Suppress("NoBlockingOrNestedSynchronized") // SUPPRESSION-RATIONALE: [concurrency-invariant] Total-order generation lock (earlier <= later) pins two live FDs deadlock-free.
    public fun <T : Any> withLivePair(
        first: FileDescriptor<*, FdState.Open, FdOwnership>,
        second: FileDescriptor<*, FdState.Open, FdOwnership>,
        operation: () -> T,
    ): T? {
        val firstSlot = liveSlot(first) ?: return null
        val secondSlot = liveSlot(second) ?: return null
        // Reversed pairs must acquire the same locks in the same order.
        val earlier = if (firstSlot.generation <= secondSlot.generation) firstSlot else secondSlot
        val later = if (earlier === firstSlot) secondSlot else firstSlot
        return synchronized(earlier) {
            synchronized(later) {
                if (first.isLiveForIo() && second.isLiveForIo()) operation() else null
            }
        }
    }

    /** Pins all supplied tracked generations in ascending order for one native operation. */
    public fun <T : Any> withLiveDescriptors(
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
        operation: () -> T,
    ): T? {
        val ordered =
            descriptors
                .map { liveSlot(it) ?: return null }
                .distinctBy { it.generation }
                .sortedBy { it.generation }
        return acquireLiveSlots(ordered, 0, descriptors, operation)
    }

    @Suppress("NoBlockingOrNestedSynchronized") // SUPPRESSION-RATIONALE: [concurrency-invariant] Total-order ascending generation lock pins N live FDs deadlock-free.
    private fun <T : Any> acquireLiveSlots(
        ordered: List<Slot>,
        index: Int,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
        operation: () -> T,
    ): T? =
        if (index == ordered.size) {
            if (descriptors.all { it.isLiveForIo() }) operation() else null
        } else {
            synchronized(ordered[index]) {
                acquireLiveSlots(ordered, index + 1, descriptors, operation)
            }
        }

    private fun liveSlot(fd: FileDescriptor<*, FdState.Open, FdOwnership>): Slot? = table[fd.value]?.takeIf { it.generation == fd.generation }

    public fun isLive(
        fd: Int,
        generation: Long,
    ): Boolean = generation != 0L && table[fd]?.generation == generation

    // No tombstones: a retired identity is absent from the active registry.
    public fun isRetired(fd: Int): Boolean = fd >= 0 && !table.containsKey(fd)

    public fun isOwnedThroughEpoch(
        fd: Int,
        generation: Long,
    ): Boolean = table[fd]?.let { it.generation == generation && it.owned } ?: false

    public fun verifyKernelLiveness(
        fd: Int,
        engine: dev.mazewall.platform.engine.NativeEngine = LinuxNative.snapshot(),
    ): Boolean = engine.isDescriptorLive(fd)

    public fun auditClose(
        fd: Int,
        generation: Long,
    ): Boolean =
        isOwnedThroughEpoch(fd, generation) &&
            (System.getProperty("mazewall.fd.audit")?.lowercase(java.util.Locale.ROOT) != "true" || verifyKernelLiveness(fd))
}

/**
 * Shared close flag and generation for every typed view of the same kernel descriptor.
 *
 * Kotlin cannot consume the original [FdState.Open] token when [close] returns a
 * [FdState.Closed] view, so both views must observe the same lifecycle bit.
 */
@MazewallInternal
public class FdLifecycle(
    public val value: Int,
    public val arena: NativeArena?,
    public val generation: Long,
    public val role: FileDescriptorRole,
    public val ownership: FdOwnership,
    @Volatile public var closed: Boolean,
) {
    internal var closeRetirementLatch: java.util.concurrent.CountDownLatch? = null
}

/**
 * Legacy adapter marker for a pre-dispatch failure. Ownership is determined by the
 * original generation, not by this exception's type.
 */
@MazewallInternal
public class PreDispatchCloseFailure internal constructor(
    message: String,
    cause: Throwable,
) : RuntimeException(message, cause)

private fun awaitUninterruptibly(latch: java.util.concurrent.CountDownLatch) {
    var interrupted = false
    while (true) {
        try {
            latch.await()
            break
        } catch (_: InterruptedException) {
            interrupted = true
        }
    }
    if (interrupted) Thread.currentThread().interrupt()
}

private sealed interface CloseOutcome {
    data object Completed : CloseOutcome

    data class StillOwned(
        val failure: Throwable,
    ) : CloseOutcome

    data class Retired(
        val failure: Throwable,
    ) : CloseOutcome
}

/**
 * A type-safe wrapper for a Linux file descriptor.
 *
 * This class uses phantom types to distinguish between different roles of file descriptors
 * (e.g., a Landlock ruleset vs a directory opened with O_PATH), preventing transposition
 * bugs where an incorrect FD type is passed to a system call.
 *
 * ### Immutability & Lifecycle
 * The integer identity is immutable. [close] transitions the *type* from [FdState.Open]
 * to [FdState.Closed] by returning a new view, so I/O APIs that require [FdState.Open]
 * reject the closed token at compile time. The original Open-typed variable still exists
 * (Kotlin has no linear types) but shares this handle's closed flag and [FdEpoch]
 * generation, so leftover tokens cannot pass [isLiveForIo] after close or after Linux
 * reuses the integer.
 *
 * @param R The role of this file descriptor (e.g., [FileDescriptorRole.UnixSocket], [FileDescriptorRole.Ruleset]).
 * @param S The state of this file descriptor (e.g., [FdState.Open], [FdState.Closed]).
 * @param O The ownership contract for this descriptor ([FdOwnership.Owned] or [FdOwnership.Unowned]).
 * @param lifecycle Internal shared lifecycle holder backing [value], [arena], and close state.
 * @param viewRole Optional role override for typed views created by [withRole].
 */
@MazewallInternal
public class FileDescriptor<out R : FileDescriptorRole, out S : FdState, out O : FdOwnership> internal constructor(
    private val lifecycle: FdLifecycle,
    private val viewRole: FileDescriptorRole?,
) {
    internal constructor(lifecycle: FdLifecycle) : this(lifecycle, null)

    public val value: Int get() = lifecycle.value
    public val arena: NativeArena? get() = lifecycle.arena

@MazewallInternal
    public val generation: Long get() = lifecycle.generation

@MazewallInternal
    public val role: FileDescriptorRole get() = viewRole ?: lifecycle.role
    public val ownership: FdOwnership get() = lifecycle.ownership

    /** Returns true if the file descriptor is open and valid. */
    public val isValid: Boolean
        get() {
            val owner = lifecycle.arena
            return value >= 0 &&
                (owner == null || owner.isAlive) &&
                !lifecycle.closed &&
                (if (lifecycle.generation == 0L) lifecycle.ownership !is FdOwnership.Owned else FdEpoch.isLive(value, lifecycle.generation))
        }

    /** Returns true if the file descriptor is closed or invalid. */
    public val isInvalid: Boolean get() = !isValid

    /**
     * Runtime gate for NativeEngine I/O. False for leftover Open tokens after
     * [close] and for tokens whose generation does not match the live epoch.
     */
    public fun isLiveForIo(): Boolean = isValid

    /**
     * True when this descriptor still owns a live kernel fd that must receive close(2).
     * Decoupled from attached arena liveness so closing the arena first never skips close(2).
     */
    internal fun needsKernelClose(): Boolean =
        value >= 0 &&
            !lifecycle.closed &&
            (if (lifecycle.generation == 0L) lifecycle.ownership !is FdOwnership.Owned else FdEpoch.isLive(value, lifecycle.generation))

    /** [AT_FDCWD] or a live directory descriptor. */
    public fun isUsableAsDirfd(): Boolean = value == NativeConstants.AT_FDCWD || isLiveForIo()

    /** Negative fd (anonymous mmap) or a live backing file. */
    public fun isUsableAsMmapBacking(): Boolean = value < 0 || isLiveForIo()

@MazewallInternal
    public fun isClosedType(): Boolean {
        return lifecycle.closed || value < 0
    }

@MazewallInternal
    public fun markClosed() {
        lifecycle.closed = true
        val _ = FdEpoch.retire(value, lifecycle.generation)
    }

    /**
     * Retires this generation before [close](2) so leftover Open tokens cannot
     * race onto a reused integer. Idempotent when the epoch already moved on.
     */
    public fun retireForClose() {
        val _ = FdEpoch.retire(value, lifecycle.generation)
    }

    /**
     * Atomically retires exactly one native close attempt, including failed close(2).
     *
     * Linux `close(2)` that returns `EINTR` still closes the integer; retrying it can
     * close a reused descriptor. Native dispatch therefore retires the token even when
     * the syscall result is an error. Callers must not retry the same generation.
     */

@MazewallInternal
    public fun claimForClose(): Boolean {
        val claimed = FdEpoch.retire(value, generation)
        if (claimed) lifecycle.closed = true
        return claimed
    }

    /**
     * Dispatches close(2) and observes the native result.
     *
     * After an actual dispatch the token retires terminally: an
     * [Error][LinuxNative.SyscallResult.Error] result stays observable as
     * [NativeCloseFailure] ("EINTR"/"EIO" results are not retried, matching the design
     * doc). A throw retains the owner only while the original generation is still owned;
     * a throw after the claim is terminal. Independent resources
     * (the arena) close on terminal paths; their failure cannot replace the close failure.
     * See docs/architecture/enforcer-landlock-workers.md#fd-token-ownership.
     */

@MazewallInternal
    public fun closeOwnedResource(
        owner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        native: dev.mazewall.platform.engine.NativeFileSystem = LinuxNative.snapshot().fileSystem,
        onTerminalFailure: (Throwable) -> Unit = {},
    ) {
        check(owner === this) { "Owner token mismatch during close" }
        var isOwner = false
        var closeFailure: Throwable? = null
        val latch =
            synchronized(lifecycle) {
                if (!needsKernelClose()) {
                    lifecycle.closeRetirementLatch
                } else {
                    closeFailure = dispatchClose(owner, native)
                    isOwner = true
                    java.util.concurrent.CountDownLatch(1).also {
                        lifecycle.closeRetirementLatch = it
                        lifecycle.closed = true
                    }
                }
            } ?: return
        if (!isOwner) {
            awaitUninterruptibly(latch)
            return
        }
        finishTerminalClose(closeFailure, latch)?.let {
            onTerminalFailure(it)
            throw it
        }
    }

    private fun finishTerminalClose(
        closeFailure: Throwable?,
        latch: java.util.concurrent.CountDownLatch,
    ): Throwable? {
        var failure = closeFailure
        try {
            failure = FailureBoundary.foldFailure(failure) { val _ = FdEpoch.retire(value, lifecycle.generation) }
        } finally {
            try {
                synchronized(lifecycle) { failure = closeArena(failure) }
            } finally {
                synchronized(lifecycle) {
                    if (lifecycle.closeRetirementLatch === latch) lifecycle.closeRetirementLatch = null
                }
                latch.countDown()
            }
        }
        return failure
    }

    /**
     * Dispatches close(2) and classifies the outcome.
     *
     * A throw is retryable only while the original generation is still owned
     * ([CloseOutcome.StillOwned] rethrows after retaining ownership); once the claim
     * retired the generation or the adapter returned an [Error][LinuxNative.SyscallResult.Error]
     * result, the failure is terminal and returned for the caller to report.
     *
     * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve any failure while classifying the original generation.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun dispatchClose(
        owner: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
        native: dev.mazewall.platform.engine.NativeFileSystem,
    ): Throwable? {
        var closeOutcome: CloseOutcome = CloseOutcome.Completed
        val failure =
            FailureBoundary.captureThrowable {
                when (val result = native.close(owner)) {
                    is LinuxNative.SyscallResult.Success -> Unit
                    is LinuxNative.SyscallResult.Error -> closeOutcome = CloseOutcome.Retired(NativeCloseFailure("close(fd=$value) failed: $result"))
                }
            }
        val outcome =
            if (failure == null) {
                closeOutcome
            } else if (FdEpoch.isOwnedThroughEpoch(value, generation)) {
                CloseOutcome.StillOwned(failure)
            } else {
                CloseOutcome.Retired(failure)
            }
        return when (outcome) {
            CloseOutcome.Completed -> null
            is CloseOutcome.StillOwned -> throw outcome.failure
            is CloseOutcome.Retired -> outcome.failure
        }
    }

    private fun closeArena(closeFailure: Throwable?): Throwable? {
        val arena = lifecycle.arena
        if (arena == null || !arena.isAlive) return closeFailure
        val cleanup = ResourceRetirement()
        closeFailure?.let(cleanup::record)
        cleanup.attempt(arena::close)
        return cleanup.finishFailure()
    }

    override fun toString(): String = if (isValid) "fd($value)" else "fd($value, closed/invalid)"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FileDescriptor<*, *, *>) return false
        return value == other.value && generation == other.generation
    }

    override fun hashCode(): Int = 31 * value + generation.hashCode()

    @dev.mazewall.platform.lifecycle.MazewallInternal
    public companion object {
        /**
         * Represents an invalid or uninitialized file descriptor.
         * Uses Nothing role to be compatible with all specific FD roles.
         */

        public val INVALID: FileDescriptor<Nothing, FdState.Closed, FdOwnership.Unowned> =
            FileDescriptor(
                FdLifecycle(-1, null, generation = 0L, role = FileDescriptorRole.Generic, ownership = FdOwnership.Unowned, closed = true),
            )

        /**
         * Sentinel for openat(2) [NativeConstants.AT_FDCWD]. Not a live kernel fd.
         */
        public val AT_FDCWD: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Unowned> =
            FileDescriptor(
                FdLifecycle(NativeConstants.AT_FDCWD, null, generation = 0L, role = FileDescriptorRole.OPath, ownership = FdOwnership.Unowned, closed = false),
            )

        /**
         * Sentinel for anonymous mmap(2) (`fd = -1`). Not a live kernel fd.
         */
        public val ANON: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Unowned> =
            FileDescriptor(
                FdLifecycle(-1, null, generation = 0L, role = FileDescriptorRole.Generic, ownership = FdOwnership.Unowned, closed = true),
            )

        /**
         * Creates a Generic-role file descriptor token from a raw integer.
         * Does NOT claim ownership - the returned token is Unowned and cannot be closed.
         * For real FDs that this process owns, consume the native acquisition result with getFdOrThrow.
         *
         * WARNING: Only pass integers this process obtained from its own opens.
         * This creates an Unowned token; calling [close] on it will throw [IllegalStateException].
         * Test-only owned fixtures belong in shared test sources and must never be passed to the real engine.
         */
        public fun generic(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Generic, FdOwnership.Unowned)

        public fun unixSocket(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.UnixSocket, FdOwnership.Unowned)

        public fun ruleset(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Ruleset, FdOwnership.Unowned)

        public fun oPath(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.OPath, FdOwnership.Unowned)

        public fun seccompNotif(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.SeccompNotif, FdOwnership.Unowned)

        public fun pid(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Pid, FdOwnership.Unowned)

        public fun pipe(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Pipe, FdOwnership.Unowned)

        public fun epoll(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Epoll, FdOwnership.Unowned)

        public fun granted(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Granted, FdOwnership.Unowned)

        public fun memfd(
            value: Int,
            arena: NativeArena? = null,
        ): FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Unowned> = open(value, arena, FileDescriptorRole.Memfd, FdOwnership.Unowned)

        @JvmSynthetic
        @MazewallInternal
        public fun <R : FileDescriptorRole> acquired(
            value: Int,
            role: R,
            arena: NativeArena? = null,
        ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> = FileDescriptor(FdLifecycle(value, arena, FdEpoch.adoptKernelReuse(value), role, FdOwnership.Owned, value < 0))

        /** Test-only acquisition marker excluded from [FdEpoch.snapshotRealOwned]. */
        @JvmSynthetic
        @MazewallInternal
        public fun <R : FileDescriptorRole> acquiredSynthetic(
            value: Int,
            role: R,
            arena: NativeArena? = null,
        ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> = FileDescriptor(FdLifecycle(value, arena, FdEpoch.adoptKernelReuse(value, synthetic = true), role, FdOwnership.Owned, value < 0))

        /** Creates another typed view of an already owned capability, without adopting an integer. */
        public fun <R : FileDescriptorRole> withRole(
            source: FileDescriptor<*, FdState.Open, FdOwnership.Owned>,
            role: R,
        ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> = FileDescriptor(source.lifecycle, role)

        private fun <R : FileDescriptorRole, O : FdOwnership> open(
            value: Int,
            arena: NativeArena?,
            role: FileDescriptorRole,
            ownership: O,
        ): FileDescriptor<R, FdState.Open, O> {
            val closed = value < 0
            // Unowned descriptor: borrow active generation if already tracked, otherwise 0L (never leak entries into FdEpoch.table)
            val generation = if (closed) 0L else FdEpoch.borrowLiveGeneration(value)
            return FileDescriptor(
                FdLifecycle(value, arena, generation, role, ownership, closed = closed),
            )
        }

@MazewallInternal
        public fun <R : FileDescriptorRole, O : FdOwnership> closedView(source: FileDescriptor<R, *, O>): FileDescriptor<R, FdState.Closed, O> {
            source.markClosed()
            return FileDescriptor(source.lifecycle, source.viewRole)
        }
    }
}

/**
 * Fail-closed result for NativeEngine I/O when this token is not the live generation.
 */
@MazewallInternal
public fun FileDescriptor<*, *, FdOwnership>.ebadfUnlessLive(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? {
    if (isLiveForIo()) {
        return null
    }
    return LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
}

@MazewallInternal
public fun FileDescriptor<*, *, FdOwnership>.ebadfUnlessDirfd(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? {
    if (isUsableAsDirfd()) {
        return null
    }
    return LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
}

@MazewallInternal
public fun FileDescriptor<*, *, FdOwnership>.ebadfUnlessMmapBacking(): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>? {
    if (isUsableAsMmapBacking()) {
        return null
    }
    return LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
}

@MazewallInternal
public fun FileDescriptor<*, FdState.Open, FdOwnership.Owned>.closeResource(
    native: dev.mazewall.platform.engine.NativeFileSystem = LinuxNative.snapshot().fileSystem,
    onTerminalFailure: (Throwable) -> Unit = {},
) {
    closeOwnedResource(this, native, onTerminalFailure)
}

/**
 * Closes the descriptor via [LinuxNative.fileSystem].
 *
 * This method is restricted to [FdState.Open] file descriptors and returns a new
 * [FileDescriptor] of state [FdState.Closed] to provide compile-time safety against
 * use-after-close errors.
 *
 * **Ownership enforcement**: This method will throw [IllegalStateException] if called
 * on an Unowned descriptor (created via [FileDescriptor.generic] or role-specific factories).
 * Only descriptors obtained from native acquisition receipts can be closed.
 * Concurrent typed views share a lifecycle lock; native dispatch atomically retires
 * the active identity so even a failed native close cannot be retried. A native
 * [Error][LinuxNative.SyscallResult.Error] result is observable as
 * [NativeCloseFailure]; an exception before the claim retains the token owner for retry.
 *
 * @return A new [FileDescriptor] instance with the same value but [FdState.Closed] state.
 * @throws IllegalStateException if this descriptor is Unowned.
 * @throws NativeCloseFailure if the native close(2) result is an error.
 *
 * `@IgnorableReturnValue` is intentional: Kotlin lacks destructive moves, so use-after-close
 * safety comes from `FdLifecycle`/`FdEpoch`/`FileDescriptor.use` (see `.agents/CODE_QUALITY.md`).
 */
@IgnorableReturnValue
@MazewallInternal
public fun <R : FileDescriptorRole, S : FdState.Open> FileDescriptor<R, S, FdOwnership.Owned>.close(
    native: dev.mazewall.platform.engine.NativeFileSystem = LinuxNative.snapshot().fileSystem,
): FileDescriptor<R, FdState.Closed, FdOwnership.Owned> {
    closeResource(native)

    return FileDescriptor.closedView(this)
}

/**
 * Executes the given [block] with this file descriptor and then closes it correctly,
 * even if an exception is thrown. A close failure (native [NativeCloseFailure] or an
 * adapter throw) is merged via [CleanupFailures.merge] when a block failure already
 * exists (promoting fatal [Error]s and avoiding self-suppression); otherwise it propagates from [use].
 *
 * SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve primary failure and promote fatal close Error
 * via CleanupFailures.merge without allocating an AutoCloseable wrapper.
 */
@MazewallInternal
public fun <R : FileDescriptorRole, S : FdState.Open, T> FileDescriptor<R, S, FdOwnership.Owned>.use(
    native: dev.mazewall.platform.engine.NativeFileSystem = LinuxNative.snapshot().fileSystem,
    block: (FileDescriptor<R, S, FdOwnership.Owned>) -> T,
): T =
    ResourceRetirement.runWithCleanup(
        action = { block(this) },
        cleanup = { attempt { close(native) } },
    )

/** Java try-with-resources adapter for an owned open descriptor. */
@MazewallInternal
public fun FileDescriptor<*, FdState.Open, FdOwnership.Owned>.asAutoCloseable(): AutoCloseable = AutoCloseable { close() }
