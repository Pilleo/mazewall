package dev.mazewall.platform.engine


import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.fd.ResourceRetirement

import dev.mazewall.platform.fd.FdOwnership


import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.internal.RealNativeEngine
import kotlin.contracts.ExperimentalContracts
import kotlin.contracts.InvocationKind
import kotlin.contracts.contract

/**
 * Entry point for all native Linux interactions.
 *
 * DESIGN INVARIANT: This entry point is completely decoupled from implicit `nativeScope` or
 * raw FFM `Arena` allocations. All wrappers require pre-allocated `ManagedSegment`s,
 * shifting transient memory lifecycle management entirely to the caller.
 */

@MazewallInternal
public class NativeSyscallException(
    public val errno: Int,
    public val rawValue: Long = -1L,
    message: String,
) : MazewallException(message)

@MazewallInternal
public object LinuxNative : NativeEngine {    @Volatile
    private var engine: NativeEngine = RealNativeEngine

    /**
     * Identity of the currently active engine. Callers that cache engine-produced artifacts
     * (e.g. native memory segments) MUST include this in their cache key: segments produced by a
     * mock engine are not valid when the real engine (or another mock) becomes active.
     */
    public val engineIdentity: Any
        get() = engine

    /**
     * Captures every native capability from one engine identity for a logical operation.
     * A later test-engine replacement cannot mix implementations into this snapshot.
     */
    public fun snapshot(): RuntimeSnapshot = RuntimeSnapshot(engine)

    /**
     * True when the active engine is the production [RealNativeEngine]. Metadata probe used by
     * runtime self-verification gates (see dev.mazewall.seccomp.InstallSelfVerifier).
     */
    public fun isRealEngineActive(): Boolean = engine === RealNativeEngine

    /**
     * Swaps the active native engine. Used for testing and fault injection.
     */
    public fun setEngine(newEngine: NativeEngine) {
        engine = newEngine
    }

    /**
     * Restores the default RealNativeEngine.
     */
    public fun resetToDefault() {
        engine = RealNativeEngine
    }

    override val fileSystem: NativeFileSystem get() = engine.fileSystem
    override val networking: NativeNetworking get() = engine.networking
    override val process: NativeProcess get() = engine.process
    override val memory: NativeMemory get() = engine.memory
    override val subprocess: NativeSubprocess get() = engine.subprocess
    override val raw: RawSyscallOperations get() = engine.raw
    override val bpf: NativeBpf get() = engine.bpf

    /** Kernel-backed liveness probe kept behind the native facade. */
    override fun isDescriptorLive(fd: Int): Boolean =
        fd >= 0 &&
            raw.fcntl(
                FileDescriptor.generic(fd),
                NativeConstants.F_GETFD,
                0L,
            ) is SyscallResult.Success

    /**
     * Marker interface for system call handling states.
     */
    public sealed interface SyscallHandledState {
        public interface Handled : SyscallHandledState
        public interface Unhandled : SyscallHandledState
    }

    /**
     * Represents the result of a native Linux system call.
     *
     * @param T The type of the value returned on success.
     * @param Handled Whether the result has already been handled at the boundary.
     */
    public sealed interface SyscallResult<out T, out Handled : SyscallHandledState> {
        /** The call succeeded. Receipt state is excluded from [equals], [hashCode], and [toString]. */
        public class Success<out T, out Handled : SyscallHandledState>
        @JvmOverloads
        constructor(
            public val value: T,
            @get:JvmSynthetic
            @set:JvmSynthetic
            @Volatile
            public var descriptorReceipts: List<dev.mazewall.platform.fd.NativeDescriptorReceipt> = emptyList(),
            nextDescriptorReceipt: Int = 0,
        ) : SyscallResult<T, Handled> {
            private val nextReceipt = java.util.concurrent.atomic.AtomicInteger(nextDescriptorReceipt)

            public var nextDescriptorReceipt: Int
                @JvmSynthetic get() = nextReceipt.get()
                @JvmSynthetic set(value) {
                    nextReceipt.set(value)
                }

            public operator fun component1(): T = value

            public fun copy(
                value: @UnsafeVariance T = this.value,
                descriptorReceipts: List<dev.mazewall.platform.fd.NativeDescriptorReceipt> = this.descriptorReceipts,
                nextDescriptorReceipt: Int = this.nextDescriptorReceipt,
            ): Success<T, Handled> = Success(value, descriptorReceipts, nextDescriptorReceipt)

            @JvmSynthetic
            @Synchronized
            public fun takeDescriptorReceipt(): dev.mazewall.platform.fd.NativeDescriptorReceipt {
                val receipts = descriptorReceipts
                val index = nextReceipt.get()
                check(index < receipts.size) {
                    "Result has no unconsumed native descriptor acquisition receipt"
                }
                nextReceipt.set(index + 1)
                return receipts[index]
            }

            override fun equals(other: Any?): Boolean =
                this === other || (other is Success<*, *> && value == other.value)

            override fun hashCode(): Int = value?.hashCode() ?: 0

            override fun toString(): String = StringBuilder().append("Success(value=").append(value).append(')').toString()
        }

        /** The call failed with a specific Linux [errno]. */
        public data class Error<out Handled : SyscallHandledState>(val errno: Int, val rawValue: Long) : SyscallResult<Nothing, Handled> {
            /** Throws a [NativeSyscallException] with the given [context]. */
            public fun throwErrno(context: String): Nothing {
                val message = appendErrno(StringBuilder().append(context).append(" failed with errno="))
                    .append(" (raw return=").append(rawValue).append(')').toString()
                throw NativeSyscallException(errno, rawValue, message)
            }

            override fun toString(): String = appendErrno(StringBuilder().append("Error(errno="))
                .append(", rawValue=").append(rawValue).append(')').toString()

            // Cold concat bootstraps may commit executable JVM code on an already restricted thread.
            private fun appendErrno(message: StringBuilder): StringBuilder {
                val symbol = dev.mazewall.platform.syscall.ErrnoMapping.getSymbolicName(errno)
                message.append(errno)
                if (symbol != null) message.append(" (").append(symbol).append(')')
                return message
            }
        }

        /**
         * Returns the success value or throws an exception if the call failed.
         */
        @IgnorableReturnValue
        public fun getOrThrow(context: String): T =
            when (this) {
                is Success -> value
                is Error -> throwErrno(context)
            }

        /**
         * Returns the success value or null if the call failed.
         */
        public fun getOrNull(): T? =
            when (this) {
                is Success -> value
                is Error -> null
            }
    }
}

/** Immutable view of one [NativeEngine] selected by [LinuxNative.snapshot]. */
@MazewallInternal
public class RuntimeSnapshot public constructor(    private val engine: NativeEngine,
) : NativeEngine by engine, NativeStackContextProvider {
    override val stackContexts: NativeStackContexts get() = engine.stackContextsOrUnsupported()
    public val engineIdentity: Any get() = engine
    public val isRealEngine: Boolean get() = engine === RealNativeEngine
}

@OptIn(ExperimentalContracts::class)
@MazewallInternal
public fun <T, H : LinuxNative.SyscallHandledState> LinuxNative.SyscallResult<T, H>.isSuccess(): Boolean {    contract {
        returns(true) implies (this@isSuccess is LinuxNative.SyscallResult.Success<T, H>)
    }
    return this is LinuxNative.SyscallResult.Success
}

@OptIn(ExperimentalContracts::class)
@MazewallInternal
public fun <T, H : LinuxNative.SyscallHandledState> LinuxNative.SyscallResult<T, H>.isFailure(): Boolean {    contract {
        returns(true) implies (this@isFailure is LinuxNative.SyscallResult.Error<H>)
    }
    return this is LinuxNative.SyscallResult.Error
}

/**
 * Transforms the success value using [transform].
 */
@OptIn(ExperimentalContracts::class)
@MazewallInternal
public inline fun <T, R, H : LinuxNative.SyscallHandledState> LinuxNative.SyscallResult<T, H>.map(transform: (T) -> R): LinuxNative.SyscallResult<R, H> {    contract {
        callsInPlace(transform, InvocationKind.AT_MOST_ONCE)
    }
    return when (this) {
        is LinuxNative.SyscallResult.Success -> LinuxNative.SyscallResult.Success(
            transform(value),
            descriptorReceipts = descriptorReceipts,
            nextDescriptorReceipt = nextDescriptorReceipt,
        )
        is LinuxNative.SyscallResult.Error -> this
    }
}

/**
 * Transforms the success value using [transform] which returns another [LinuxNative.SyscallResult].
 */
@OptIn(ExperimentalContracts::class)
@MazewallInternal
public inline fun <T, R, H : LinuxNative.SyscallHandledState> LinuxNative.SyscallResult<T, H>.flatMap(    transform: (T) -> LinuxNative.SyscallResult<R, H>
): LinuxNative.SyscallResult<R, H> {
    contract {
        callsInPlace(transform, InvocationKind.AT_MOST_ONCE)
    }
    return when (this) {
        is LinuxNative.SyscallResult.Success -> transform(value)
        is LinuxNative.SyscallResult.Error -> this
    }
}

/**
 * Executes [action] if the call succeeded.
 */

@OptIn(ExperimentalContracts::class)
@MazewallInternal
public inline fun <T> LinuxNative.SyscallResult<T, *>.onSuccess(action: (T) -> Unit): LinuxNative.SyscallResult<T, LinuxNative.SyscallHandledState.Handled> {    contract {
        callsInPlace(action, InvocationKind.AT_MOST_ONCE)
    }
    return when (this) {
        is LinuxNative.SyscallResult.Success -> {
            action(value)
            LinuxNative.SyscallResult.Success(
                value = value,
                descriptorReceipts = descriptorReceipts,
                nextDescriptorReceipt = nextDescriptorReceipt,
            )
        }
        is LinuxNative.SyscallResult.Error -> LinuxNative.SyscallResult.Error(errno, rawValue)
    }
}

/**
 * Executes [action] if the call failed.
 */

@OptIn(ExperimentalContracts::class)
@MazewallInternal
public inline fun <T> LinuxNative.SyscallResult<T, *>.onFailure(    action: (errno: Int, rawValue: Long) -> Unit
): LinuxNative.SyscallResult<T, LinuxNative.SyscallHandledState.Handled> {
    contract {
        callsInPlace(action, InvocationKind.AT_MOST_ONCE)
    }
    return when (this) {
        is LinuxNative.SyscallResult.Success -> LinuxNative.SyscallResult.Success(
            value = value,
            descriptorReceipts = descriptorReceipts,
            nextDescriptorReceipt = nextDescriptorReceipt,
        )
        is LinuxNative.SyscallResult.Error -> {
            action(errno, rawValue)
            LinuxNative.SyscallResult.Error(errno, rawValue)
        }
    }
}

/**
 * Recovers from an error by applying [transform].
 */
@OptIn(ExperimentalContracts::class)
@MazewallInternal
public inline fun <T> LinuxNative.SyscallResult<T, *>.recover(    transform: (errno: Int, rawValue: Long) -> @UnsafeVariance T
): T {
    contract {
        callsInPlace(transform, InvocationKind.AT_MOST_ONCE)
    }
    return when (this) {
        is LinuxNative.SyscallResult.Success -> value
        is LinuxNative.SyscallResult.Error -> transform(errno, rawValue)
    }
}

/**
 * Extension properties for [LinuxNative.SyscallResult] of [Long] to provide
 * convenience conversions for common native result types.
 */
@MazewallInternal
public fun LinuxNative.SyscallResult.Success<Long, *>.asLong(): Long = value
/**
 * Returns the success value as a [FileDescriptor] of [FileDescriptorRole.Generic].
 */
@MazewallInternal
public fun LinuxNative.SyscallResult.Success<Long, *>.asFd(): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =    getFdOrThrow("asFd")

/**
 * Convenience extension for [LinuxNative.SyscallResult] of [Long].
 */
@MazewallInternal
public fun LinuxNative.SyscallResult<Long, *>.asInt(): Int =    when (this) {
        is LinuxNative.SyscallResult.Success -> value.toInt()
        is LinuxNative.SyscallResult.Error -> throwErrno("asInt")
    }

/**
 * Returns the success value as a [FileDescriptor] of [FileDescriptorRole.Generic] or throws.
 */
@MazewallInternal
public fun LinuxNative.SyscallResult<Long, *>.getFdOrThrow(context: String): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =    when (this) {
        is LinuxNative.SyscallResult.Success -> takeDescriptorReceipt().consume(FileDescriptorRole.Generic)
        is LinuxNative.SyscallResult.Error -> throwErrno(context)
    }

/** Consumes native acquisition evidence while preserving the requested descriptor role. */
@MazewallInternal
public fun <R : FileDescriptorRole> LinuxNative.SyscallResult<Long, *>.getFdOrThrow(context: String, role: R): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =    when (this) {
        is LinuxNative.SyscallResult.Success -> takeDescriptorReceipt().consume(role)
        is LinuxNative.SyscallResult.Error -> throwErrno(context)
    }

/** Consumes two native acquisition receipts (e.g., from pipe2 or socketpair) safely. */
@MazewallInternal
public fun <R : FileDescriptorRole> LinuxNative.SyscallResult<Long, *>.getFdPairOrThrow(    context: String,
    role: R,
    native: NativeFileSystem = LinuxNative.snapshot().fileSystem,
): Pair<FileDescriptor<R, FdState.Open, FdOwnership.Owned>, FileDescriptor<R, FdState.Open, FdOwnership.Owned>> =
    when (this) {
        is LinuxNative.SyscallResult.Success -> {
            val first = takeDescriptorReceipt().consume(role)
            val second = ResourceRetirement.runWithRollback(
                action = { takeDescriptorReceipt().consume(role) },
                rollback = { first.close(native) },
            )
            first to second
        }
        is LinuxNative.SyscallResult.Error -> throwErrno(context)
    }
