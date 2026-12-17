// @ref: docs/architecture/proposal-sbob-spec-interop.md

package io.mazewall.profiler.compiler

import io.mazewall.platform.syscall.Arch

internal data class DecodedOpenFlags(
    val symbols: List<String>,
    val hasUnknownBits: Boolean,
)

/**
 * Decodes raw Linux `open`/`openat`/`openat2` flag bitmasks into SBOB `O_*` symbol names.
 * Any unrecognized bit sets [DecodedOpenFlags.hasUnknownBits] and is omitted rather than invented.
 */
internal object OpenFlagsDecoder {
    private const val ACCMODE_MASK = 3L
    private const val ACCMODE_RDONLY = 0L
    private const val ACCMODE_WRONLY = 1L
    private const val ACCMODE_RDWR = 2L

    private const val O_CREAT = 0x40L
    private const val O_EXCL = 0x80L
    private const val O_NOCTTY = 0x100L
    private const val O_TRUNC = 0x200L
    private const val O_APPEND = 0x400L
    private const val O_NONBLOCK = 0x800L
    private const val O_DSYNC = 0x1000L
    private const val O_ASYNC = 0x2000L
    private const val O_NOATIME = 0x40000L
    private const val O_CLOEXEC = 0x80000L
    private const val O_SYNC_UPPER = 0x100000L
    private const val O_SYNC = O_SYNC_UPPER or O_DSYNC
    private const val O_PATH = 0x200000L
    private const val O_TMPFILE_UPPER = 0x400000L

    private const val X86_O_DIRECT = 0x4000L
    private const val X86_O_LARGEFILE = 0x8000L
    private const val X86_O_DIRECTORY = 0x10000L
    private const val X86_O_NOFOLLOW = 0x20000L

    private const val ARM64_O_DIRECTORY = 0x4000L
    private const val ARM64_O_NOFOLLOW = 0x8000L
    private const val ARM64_O_DIRECT = 0x10000L
    private const val ARM64_O_LARGEFILE = 0x20000L

    private data class FlagBit(
        val mask: Long,
        val symbol: String,
    )

    private fun flagTable(arch: Arch): List<FlagBit> {
        val bits = archBits(arch)
        return listOf(
            FlagBit(O_TMPFILE_UPPER or bits.directory, "O_TMPFILE"),
            FlagBit(O_SYNC, "O_SYNC"),
            FlagBit(O_CREAT, "O_CREAT"),
            FlagBit(O_EXCL, "O_EXCL"),
            FlagBit(O_NOCTTY, "O_NOCTTY"),
            FlagBit(O_TRUNC, "O_TRUNC"),
            FlagBit(O_APPEND, "O_APPEND"),
            FlagBit(O_NONBLOCK, "O_NONBLOCK"),
            FlagBit(O_DSYNC, "O_DSYNC"),
            FlagBit(O_ASYNC, "O_ASYNC"),
            FlagBit(bits.direct, "O_DIRECT"),
            FlagBit(bits.largefile, "O_LARGEFILE"),
            FlagBit(bits.directory, "O_DIRECTORY"),
            FlagBit(bits.nofollow, "O_NOFOLLOW"),
            FlagBit(O_NOATIME, "O_NOATIME"),
            FlagBit(O_CLOEXEC, "O_CLOEXEC"),
            FlagBit(O_PATH, "O_PATH"),
        )
    }

    private fun archBits(arch: Arch): ArchFlagBits =
        when (arch.audit) {
            Arch.AUDIT_ARCH_AARCH64 -> ArchFlagBits(ARM64_O_DIRECT, ARM64_O_LARGEFILE, ARM64_O_DIRECTORY, ARM64_O_NOFOLLOW)
            else -> ArchFlagBits(X86_O_DIRECT, X86_O_LARGEFILE, X86_O_DIRECTORY, X86_O_NOFOLLOW)
        }

    private data class ArchFlagBits(
        val direct: Long,
        val largefile: Long,
        val directory: Long,
        val nofollow: Long,
    )

    fun decode(
        flags: Long,
        arch: Arch = Arch.current(),
    ): DecodedOpenFlags {
        val symbols = ArrayList<String>()
        var hasUnknownBits = false
        when (flags and ACCMODE_MASK) {
            ACCMODE_RDONLY -> symbols.add("O_RDONLY")
            ACCMODE_WRONLY -> symbols.add("O_WRONLY")
            ACCMODE_RDWR -> symbols.add("O_RDWR")
            else -> hasUnknownBits = true
        }
        var remaining = flags and ACCMODE_MASK.inv()
        for (entry in flagTable(arch)) {
            if ((remaining and entry.mask) == entry.mask) {
                symbols.add(entry.symbol)
                remaining = remaining and entry.mask.inv()
            }
        }
        if (remaining != 0L) {
            hasUnknownBits = true
        }
        return DecodedOpenFlags(symbols, hasUnknownBits)
    }
}
