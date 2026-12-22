// @ref: docs/architecture/proposal-sbob-spec-interop.md

package io.mazewall.profiler.compiler

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch

internal data class DecodedOpenFlags(
    val symbols: List<String>,
    val hasUnknownBits: Boolean,
)

internal enum class OpenAccessMode { PATH_ONLY, WRITE, READ }

/** Arch-aware Linux `open`/`openat`/`openat2` flag bitmasks and access-mode classification. */
internal object LinuxOpenFlags {
    private const val ACCMODE_MASK = 3L
    private const val ACCMODE_RDONLY = NativeConstants.O_RDONLY.toLong()
    private const val ACCMODE_WRONLY = NativeConstants.O_WRONLY.toLong()
    private const val ACCMODE_RDWR = 2L

    private const val O_CREAT = NativeConstants.O_CREAT.toLong()
    private const val O_EXCL = 0x80L
    private const val O_NOCTTY = 0x100L
    private const val O_TRUNC = NativeConstants.O_TRUNC.toLong()
    private const val O_APPEND = NativeConstants.O_APPEND.toLong()
    private const val O_NONBLOCK = NativeConstants.O_NONBLOCK
    private const val O_DSYNC = 0x1000L
    private const val O_ASYNC = NativeConstants.O_ASYNC.toLong()
    private const val O_NOATIME = 0x40000L
    private const val O_CLOEXEC = NativeConstants.O_CLOEXEC.toLong()
    private const val O_SYNC_UPPER = 0x100000L
    private const val O_SYNC = O_SYNC_UPPER or O_DSYNC
    private const val O_PATH = NativeConstants.O_PATH.toLong()
    private const val O_TMPFILE_UPPER = 0x400000L

    private const val X86_O_DIRECT = 0x4000L
    private const val X86_O_LARGEFILE = 0x8000L
    private const val X86_O_DIRECTORY = 0x10000L
    private const val X86_O_NOFOLLOW = 0x20000L

    private const val ARM64_O_DIRECTORY = 0x4000L
    private const val ARM64_O_NOFOLLOW = 0x8000L
    private const val ARM64_O_DIRECT = 0x10000L
    private const val ARM64_O_LARGEFILE = 0x20000L

    const val CREAT_FLAG_MASK = ACCMODE_WRONLY or O_CREAT or O_TRUNC

    data class ArchFlagBits(
        val direct: Long,
        val largefile: Long,
        val directory: Long,
        val nofollow: Long,
    )

    data class FlagBit(
        val mask: Long,
        val symbol: String,
    )

    fun archBits(arch: Arch): ArchFlagBits =
        when (arch.audit) {
            Arch.AUDIT_ARCH_AARCH64 -> ArchFlagBits(ARM64_O_DIRECT, ARM64_O_LARGEFILE, ARM64_O_DIRECTORY, ARM64_O_NOFOLLOW)
            else -> ArchFlagBits(X86_O_DIRECT, X86_O_LARGEFILE, X86_O_DIRECTORY, X86_O_NOFOLLOW)
        }

    fun tmpfileMask(arch: Arch = Arch.current()): Long = O_TMPFILE_UPPER or archBits(arch).directory

    fun flagTable(arch: Arch): List<FlagBit> {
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

    fun isPathOnly(flags: Long): Boolean = (flags and O_PATH) != 0L

    fun isWrite(
        flags: Long,
        arch: Arch = Arch.current(),
    ): Boolean {
        val accessMode = flags and ACCMODE_MASK
        val tmpfile = tmpfileMask(arch)
        return accessMode == ACCMODE_WRONLY ||
            accessMode == ACCMODE_RDWR ||
            (flags and O_CREAT) != 0L ||
            (flags and O_TRUNC) != 0L ||
            (flags and O_APPEND) != 0L ||
            (flags and tmpfile) == tmpfile
    }

    fun classifyMode(
        flags: Long,
        arch: Arch = Arch.current(),
    ): OpenAccessMode =
        when {
            isPathOnly(flags) -> OpenAccessMode.PATH_ONLY
            isWrite(flags, arch) -> OpenAccessMode.WRITE
            else -> OpenAccessMode.READ
        }

    private val ARCH_INDEPENDENT_FLAGS: Map<String, Long> = mapOf(
        "O_RDONLY" to ACCMODE_RDONLY,
        "O_WRONLY" to ACCMODE_WRONLY,
        "O_RDWR" to ACCMODE_RDWR,
        "O_ACCMODE" to ACCMODE_MASK,
        "O_CREAT" to O_CREAT,
        "O_EXCL" to O_EXCL,
        "O_NOCTTY" to O_NOCTTY,
        "O_TRUNC" to O_TRUNC,
        "O_APPEND" to O_APPEND,
        "O_NONBLOCK" to O_NONBLOCK,
        "O_DSYNC" to O_DSYNC,
        "O_ASYNC" to O_ASYNC,
        "O_NOATIME" to O_NOATIME,
        "O_CLOEXEC" to O_CLOEXEC,
        "O_SYNC" to O_SYNC,
        "O_PATH" to O_PATH,
    )

    fun flagValue(
        symbol: String,
        arch: Arch = Arch.current(),
    ): Long? {
        ARCH_INDEPENDENT_FLAGS[symbol]?.let { return it }
        val bits = archBits(arch)
        return when (symbol) {
            "O_DIRECT" -> bits.direct
            "O_LARGEFILE" -> bits.largefile
            "O_DIRECTORY" -> bits.directory
            "O_NOFOLLOW" -> bits.nofollow
            "O_TMPFILE" -> O_TMPFILE_UPPER or bits.directory
            else -> null
        }
    }

    fun accessModeSymbol(flags: Long): String? =
        when (flags and ACCMODE_MASK) {
            ACCMODE_RDONLY -> "O_RDONLY"
            ACCMODE_WRONLY -> "O_WRONLY"
            ACCMODE_RDWR -> "O_RDWR"
            else -> null
        }

    fun nonAccessBits(flags: Long): Long = flags and ACCMODE_MASK.inv()
}

/**
 * Decodes raw Linux `open`/`openat`/`openat2` flag bitmasks into SBOB `O_*` symbol names.
 * Any unrecognized bit sets [DecodedOpenFlags.hasUnknownBits] and is omitted rather than invented.
 */
internal object OpenFlagsDecoder {
    fun decode(
        flags: Long,
        arch: Arch = Arch.current(),
    ): DecodedOpenFlags {
        val symbols = ArrayList<String>()
        var hasUnknownBits = false
        val accessSymbol = LinuxOpenFlags.accessModeSymbol(flags)
        if (accessSymbol != null) {
            symbols.add(accessSymbol)
        } else {
            hasUnknownBits = true
        }
        var remaining = LinuxOpenFlags.nonAccessBits(flags)
        for (entry in LinuxOpenFlags.flagTable(arch)) {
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
