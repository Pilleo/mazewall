package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Closed classification of an `mmap(2)` syscall separating exempt runtime/anonymous mappings,
 * file-backed I/O requiring an explicit allowlist, forbidden shared writes, and forbidden
 * executable file-backed mappings (ADR-006).
 */
internal sealed interface MmapDisposition {
    /** Mapping is unconditionally exempt (e.g. `MAP_ANONYMOUS`, opted-in `io_uring`, or verified runtime file). */
    data object Exempt : MmapDisposition

    /** File-backed read-only mapping that is only permitted when covered by an allowed path or granted FD. */
    data class RequireAllowedPath(
        val reason: String,
    ) : MmapDisposition

    /** Executable file-backed mapping (`PROT_EXEC` without `MAP_ANONYMOUS`) outside verified `java.home` roots. */
    data class ForbiddenExecutable(
        val reason: String,
    ) : MmapDisposition

    /** Writable shared file-backed mapping (`MAP_SHARED | PROT_WRITE`) outside exempt runtime paths. */
    data class ForbiddenSharedWrite(
        val reason: String,
    ) : MmapDisposition
}
