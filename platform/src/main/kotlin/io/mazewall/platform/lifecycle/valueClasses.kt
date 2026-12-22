package io.mazewall.platform.lifecycle

// Type-enforcement boundary: do not add value classes for output-only Ints (e.g. errno),
// single-caller flags, or multi-meaning OS ints like kill(2) negative PGIDs (see .agents/CODE_QUALITY.md).

/**
 * Type-safe wrapper for system call numbers.
 */
@JvmInline
@MazewallInternal
public value class SyscallNumber(
@MazewallInternal
    public val nr: Int,
) {
    override fun toString(): String = "nr($nr)"
}

/**
 * Type-safe wrapper for POSIX error numbers.
 */
@JvmInline
@MazewallInternal
public value class Errno(
@MazewallInternal
    public val value: Int,
) {
    override fun toString(): String = "errno($value)"
}

@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class Pid(
    public val value: Int,
)

@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class Tid(
    public val value: Int,
)

@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class Uid(
    public val value: Int,
)

/**
 * Type-safe wrapper for native memory addresses.
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class MemoryAddress(
    public val value: Long,
) {
    public fun toLong(): Long = value

    override fun toString(): String = "0x${value.toString(HEX_RADIX)}"
}

private const val HEX_RADIX = 16

/**
 * Type-safe wrapper for open system call flags (e.g., O_RDONLY, O_CLOEXEC).
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class OpenFlags(
    public val value: Int,
) {
    public companion object {
        public val RDONLY: OpenFlags = OpenFlags(0)
    }

    public fun has(mask: Int): Boolean = (value and mask) != 0

    override fun toString(): String = "openFlags($value)"
}

/**
 * `newfd_flags` for SECCOMP_ADDFD. Built from the **tracee syscall** flags, not a
 * hardcoded CLOEXEC. Exec inject is [forExec].
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class NewFdFlags(
    public val value: Int,
) {
    public companion object {
        public val NONE: NewFdFlags = NewFdFlags(0)
        public val CLOEXEC: NewFdFlags = NewFdFlags(io.mazewall.ffi.NativeConstants.O_CLOEXEC)

        @JvmStatic
        public fun forOpen(flags: OpenFlags): NewFdFlags = if (flags.has(io.mazewall.ffi.NativeConstants.O_CLOEXEC)) CLOEXEC else NONE

        @JvmStatic
        public fun forAccept(sockFlags: Int): NewFdFlags = if ((sockFlags and io.mazewall.ffi.NativeConstants.SOCK_CLOEXEC) != 0) CLOEXEC else NONE

        @JvmStatic
        public fun forExec(): NewFdFlags = CLOEXEC
    }

    override fun toString(): String = "newfdFlags($value)"
}

/**
 * Type-safe wrapper for mmap memory protection flags (e.g., PROT_READ, PROT_WRITE).
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class MmapProt(
    public val value: Int,
) {
    override fun toString(): String = "mmapProt($value)"
}

/**
 * Type-safe wrapper for mmap mapping flags (e.g., MAP_SHARED, MAP_PRIVATE).
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class MmapFlags(
    public val value: Int,
) {
    override fun toString(): String = "mmapFlags($value)"
}

/**
 * Type-safe wrapper for clone flags (e.g., CLONE_VM, CLONE_THREAD).
 */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class CloneFlags(
    public val value: Long,
) {
    override fun toString(): String = "cloneFlags($value)"
}

/** A monotonic deadline comparable by signed difference within [Long.MAX_VALUE] nanoseconds. */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class Deadline(
    public val nanoTime: Long,
) {
    @MazewallInternal
    public fun remainingNanos(): Long = remainingNanos(System.nanoTime())

@MazewallInternal
    public fun remainingNanos(nowNanoTime: Long): Long = (nanoTime - nowNanoTime).coerceAtLeast(0L)

@MazewallInternal
    public fun join(thread: Thread) {
        val remaining = remainingNanos()
        if (thread.isAlive && remaining > 0L) {
            val millis = java.util.concurrent.TimeUnit.NANOSECONDS
                .toMillis(remaining)
            thread.join(
                millis,
                (
                    remaining - java.util.concurrent.TimeUnit.MILLISECONDS
                .toNanos(millis)
                ).toInt(),
            )
        }
    }

    public fun remainingMillis(nowNanoTime: Long = System.nanoTime()): Int {
        val remaining = remainingNanos(nowNanoTime)
        if (remaining == 0L) return 0
        val millis = ((remaining - 1L) / 1_000_000L) + 1L
        return millis.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    public fun isExpired(nowNanoTime: Long = System.nanoTime()): Boolean = remainingNanos(nowNanoTime) == 0L

    public companion object {
        @MazewallInternal
        public fun afterDuration(
            timeout: java.time.Duration,
            nowNanoTime: Long = System.nanoTime(),
        ): Deadline {
            require(!timeout.isNegative) { "Timeout cannot be negative" }
            val maxSeconds = Long.MAX_VALUE / 1_000_000_000L
            val durationNanos =
                if (timeout.seconds > maxSeconds ||
                    (timeout.seconds == maxSeconds && timeout.nano > (Long.MAX_VALUE % 1_000_000_000L))
                ) {
                    Long.MAX_VALUE
                } else {
                    timeout.toNanos()
                }
            return Deadline(nowNanoTime + durationNanos)
        }

        public fun afterMillis(
            ms: Long,
            nowNanoTime: Long = System.nanoTime(),
        ): Deadline {
            require(ms >= 0L) { "deadline duration must be non-negative" }
            val durationNanos = if (ms > Long.MAX_VALUE / 1_000_000L) Long.MAX_VALUE else ms * 1_000_000L
            return Deadline(nowNanoTime + durationNanos)
        }
    }
}
