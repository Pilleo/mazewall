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

    private val SYSTEM_LIBRARY_PREFIXES: List<String> =
        listOf(
            "/lib/",
            "/lib64/",
            "/usr/lib/",
            "/usr/lib64/",
        )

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
            AllowedWritePathGuard.escapesAllowedPrefixes(path, javaHomeRoots, followLeaf = true) ->
                "symlink escapes java.home: $path"
            else -> null
        }

    fun classifyMmap(
        path: String?,
        flags: Int,
        prot: Int,
        allowIoUring: Boolean = false,
        javaHomeRoots: List<String> = JavaHomeRoots.roots(),
    ): MmapDisposition =
        when {
            (flags and MAP_ANONYMOUS) != 0 -> MmapDisposition.Exempt
            allowIoUring && path != null && ZeroCopySyscallInspector.isIoUringTarget(path) -> MmapDisposition.Exempt
            isSharedWriteMmap(flags, prot) ->
                if (path != null && path.startsWith("/tmp/hsperfdata_")) {
                    MmapDisposition.Exempt
                } else {
                    MmapDisposition.ForbiddenSharedWrite("shared writable file-backed mmap(2) on ${path ?: "<unreadable-path>"}")
                }
            (prot and PROT_EXEC) != 0 -> {
                val reason = executableMmapViolationReason(path, javaHomeRoots)
                if (reason == null) MmapDisposition.Exempt else MmapDisposition.ForbiddenExecutable(reason)
            }
            path == null -> MmapDisposition.RequireAllowedPath("unreadable path operand")
            path.startsWith("/tmp/hsperfdata_") -> MmapDisposition.Exempt
            isReadOnlyRuntimeMapping(path, javaHomeRoots) -> MmapDisposition.Exempt
            else -> MmapDisposition.RequireAllowedPath("file-backed mmap(2) on $path")
        }

    fun isExemptMmap(
        path: String?,
        flags: Int,
        prot: Int,
        allowIoUring: Boolean = false,
        javaHomeRoots: List<String> = JavaHomeRoots.roots(),
    ): Boolean =
        when (classifyMmap(path, flags, prot, allowIoUring, javaHomeRoots)) {
            MmapDisposition.Exempt -> true
            is MmapDisposition.RequireAllowedPath,
            is MmapDisposition.ForbiddenExecutable,
            is MmapDisposition.ForbiddenSharedWrite,
            -> false
        }

    private fun isReadOnlyRuntimeMapping(
        path: String,
        javaHomeRoots: List<String>,
    ): Boolean {
        if (!path.startsWith('/') || ".." in path.split('/')) return false
        val isJavaHome =
            FdDescriptorTable.isUnderDirectoryRoot(path, javaHomeRoots) &&
                !AllowedWritePathGuard.escapesAllowedPrefixes(path, javaHomeRoots, followLeaf = true)
        val isSystemSharedObject =
            SYSTEM_LIBRARY_PREFIXES.any { path.startsWith(it) } &&
                IoBoundaryEffectRules.isSharedLibraryPath(path)
        return isJavaHome ||
            isSystemSharedObject ||
            path == "/etc/ld.so.cache" ||
            path.startsWith("/usr/lib/locale/") ||
            path.startsWith("/usr/share/zoneinfo/")
    }
}
