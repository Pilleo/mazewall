package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.syscall.Syscall

// @ref: docs/architecture/proposal-testing-profiler.md

internal object BlindSpotRules {
    private const val MMAP_PROT_ARG_INDEX = 2
    private const val MMAP_FLAGS_ARG_INDEX = 3
    private const val MMAP_FD_ARG_INDEX = 4
    private const val IO_URING_ENTER_TO_SUBMIT_ARG_INDEX = 1
    private const val IO_URING_ENTER_FLAGS_ARG_INDEX = 3
    private const val IORING_ENTER_SQ_WAKEUP = 0x2
    private const val PROT_WRITE = 0x2
    private const val PROT_EXEC = 0x4
    private const val MAP_SHARED = 0x1
    private const val MAP_ANONYMOUS = 0x20

    private val JAVA_HOME_PREFIX: String? =
        System.getProperty("java.home")?.takeIf { it.isNotBlank() }?.let { if (it.endsWith('/')) it else "$it/" }

    fun fdArgFor(
        syscall: Syscall,
        args: LongArray,
    ): Int =
        if (syscall == Syscall.MMAP) {
            args.getOrElse(MMAP_FD_ARG_INDEX) { -1L }.toInt()
        } else {
            args.getOrElse(0) { -1L }.toInt()
        }

    fun isIoUringSubmission(
        syscall: Syscall,
        args: LongArray,
    ): Boolean =
        when (syscall) {
            Syscall.IO_URING_SETUP -> true
            Syscall.IO_URING_ENTER ->
                args.getOrElse(IO_URING_ENTER_TO_SUBMIT_ARG_INDEX) { 0L }.toInt() != 0 ||
                    (args.getOrElse(IO_URING_ENTER_FLAGS_ARG_INDEX) { 0L }.toInt() and IORING_ENTER_SQ_WAKEUP) != 0
            else -> false
        }

    fun mmapProt(args: LongArray): Int = args.getOrElse(MMAP_PROT_ARG_INDEX) { 0L }.toInt()

    fun mmapFlags(args: LongArray): Int = args.getOrElse(MMAP_FLAGS_ARG_INDEX) { 0L }.toInt()

    fun isSharedWriteMmap(
        flags: Int,
        prot: Int,
    ): Boolean = (flags and MAP_SHARED) != 0 && (prot and PROT_WRITE) != 0

    fun isExecutableFileBackedMmap(
        flags: Int,
        prot: Int,
    ): Boolean = (flags and MAP_ANONYMOUS) == 0 && (prot and PROT_EXEC) != 0

    fun executableMmapViolationReason(
        path: String?,
        javaHomeRoots: List<String>,
    ): String? =
        when {
            path == null -> "unreadable path operand"
            !path.startsWith('/') -> "relative path '$path'"
            path.endsWith(" (deleted)") -> "deleted/unlinked mapping '$path'"
            ".." in path.split('/') ->
                if (JavaHomePathGuard.isSafeJavaHomeTraversal(path, javaHomeRoots)) {
                    null
                } else {
                    "'..' traversal in '$path'"
                }
            !FdDescriptorTable.isUnderDirectoryRoot(path, javaHomeRoots) -> "outside java.home: $path"
            else -> null
        }

    fun isExemptMmap(
        path: String?,
        flags: Int,
        prot: Int,
        allowIoUring: Boolean = false,
    ): Boolean {
        if ((flags and MAP_ANONYMOUS) != 0) return true
        if (allowIoUring && path != null && ZeroCopySyscallInspector.isIoUringTarget(path)) return true
        val sharedWrite = isSharedWriteMmap(flags, prot)
        return when {
            sharedWrite -> path != null && path.startsWith("/tmp/hsperfdata_")
            (prot and PROT_EXEC) != 0 -> true
            path == null -> false
            path.startsWith("/tmp/hsperfdata_") -> true
            else -> isReadOnlyRuntimeMapping(path)
        }
    }

    private fun isReadOnlyRuntimeMapping(path: String): Boolean {
        val isJavaHome = JAVA_HOME_PREFIX != null && path.startsWith(JAVA_HOME_PREFIX)
        val isSharedObject = ".." !in path.split('/') && IoBoundaryEffectRules.isSharedLibraryPath(path)
        return isJavaHome ||
            isSharedObject ||
            path == "/etc/ld.so.cache" ||
            path.startsWith("/usr/lib/locale/") ||
            path.startsWith("/usr/share/zoneinfo/")
    }
}
