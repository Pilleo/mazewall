package dev.mazewall.platform.syscall

import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Thrown when the current or requested Linux CPU architecture is not supported by Mazewall.
 */
public class UnsupportedArchitectureException
    @JvmOverloads
    constructor(
        message: String,
        cause: Throwable? = null,
    ) : MazewallException(message, cause)

/**
 * Closed Linux architecture selector backed by the unified [Syscall] table.
 *
 * Replaces the historical 147-parameter `data class Arch` so adding syscalls never breaks ABI
 * and `when (arch)` expressions are compiler-checked exhaustive with zero `else` branches.
 */
public sealed class Arch private constructor(
    public val name: String,
    public val audit: Int,
    public val seccompSyscallNumber: Int,
) {
    /** Linux x86-64 (`AUDIT_ARCH_X86_64`). */
    public data object AMD64 : Arch("amd64", AUDIT_ARCH_X86_64, SECCOMP_NR_AMD64)

    /** Linux ARM64 (`AUDIT_ARCH_AARCH64`). */
    public data object AARCH64 : Arch("aarch64", AUDIT_ARCH_AARCH64, SECCOMP_NR_AARCH64)

    /** Returns the syscall number for [syscall] on this architecture, or `-1` if unavailable. */
    public operator fun get(syscall: Syscall): Int = syscall.numberFor(this)

    // JVMTI-eBPF Stack Profiler compat bridges (excluded from platform.api via @MazewallInternal).
    @MazewallInternal
    public val clockGettime: Int get() = Syscall.CLOCK_GETTIME.numberFor(this)

    @MazewallInternal
    public val close: Int get() = Syscall.CLOSE.numberFor(this)

    @MazewallInternal
    public val ioctl: Int get() = Syscall.IOCTL.numberFor(this)

    @MazewallInternal
    public val perfEventOpen: Int get() = Syscall.PERF_EVENT_OPEN.numberFor(this)

    @MazewallInternal
    public fun isSimpleDescriptorCreatingSyscall(nr: Long): Boolean {
        if (nr !in 0L..Int.MAX_VALUE) return false
        return nr.toInt() in simpleDescriptorCreatingSyscalls
    }

    private val simpleDescriptorCreatingSyscalls: Set<Int> by lazy(LazyThreadSafetyMode.PUBLICATION) {
        buildSet {
            add(get(Syscall.OPEN))
            add(get(Syscall.OPENAT))
            add(get(Syscall.OPENAT2))
            add(get(Syscall.CREAT))
            add(get(Syscall.SOCKET))
            add(get(Syscall.MEMFD_CREATE))
            add(get(Syscall.PIDFD_OPEN))
            add(get(Syscall.PIDFD_GETFD))
            add(get(Syscall.ACCEPT))
            add(get(Syscall.ACCEPT4))
            add(get(Syscall.USERFAULTFD))
            add(get(Syscall.IO_URING_SETUP))
            add(get(Syscall.PERF_EVENT_OPEN))
            add(get(Syscall.MEMFD_SECRET))
            add(get(Syscall.FSOPEN))
            add(get(Syscall.OPEN_TREE))
        }
    }

    public companion object {
        public const val AUDIT_ARCH_X86_64: Int = 0xC000003E.toInt()
        public const val AUDIT_ARCH_AARCH64: Int = 0xC00000B7.toInt()
        private const val SECCOMP_NR_AMD64: Int = 317
        private const val SECCOMP_NR_AARCH64: Int = 277

        /** All supported Linux architectures. */
        public val entries: List<Arch> by lazy(LazyThreadSafetyMode.PUBLICATION) { listOf(AMD64, AARCH64) }

        /** Java-friendly accessor for [AMD64]. */
        @JvmStatic
        public fun amd64(): Arch = AMD64

        /** Java-friendly accessor for [AARCH64]. */
        @JvmStatic
        public fun aarch64(): Arch = AARCH64

        @JvmStatic
        @JvmOverloads
        public fun current(osArch: String = System.getProperty("os.arch") ?: ""): Arch =
            when (osArch) {
                "amd64", "x86_64" -> AMD64
                "aarch64", "arm64" -> AARCH64
                else -> throw UnsupportedArchitectureException("Architecture not supported: $osArch")
            }

        @JvmStatic
        public fun fromAudit(audit: Int): Arch =
            when (audit) {
                AUDIT_ARCH_X86_64 -> AMD64
                AUDIT_ARCH_AARCH64 -> AARCH64
                else -> throw UnsupportedArchitectureException("Audit architecture not supported: $audit")
            }
    }
}
