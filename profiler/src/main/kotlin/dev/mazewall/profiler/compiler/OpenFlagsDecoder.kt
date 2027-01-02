// @ref: docs/architecture/proposal-sbob-spec-interop.md

package dev.mazewall.profiler.compiler

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.OpenFlagBit
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.ffi.DecodedOpenFlags as PlatformDecodedOpenFlags
import dev.mazewall.ffi.OpenAccessMode as PlatformOpenAccessMode

internal data class DecodedOpenFlags(
    val symbols: List<String>,
    val hasUnknownBits: Boolean,
)

internal enum class OpenAccessMode { PATH_ONLY, WRITE, READ }

/** Arch-aware Linux `open`/`openat`/`openat2` flag bitmasks and access-mode classification. */
internal object LinuxOpenFlags {
    private const val ACCMODE_MASK = NativeConstants.O_ACCMODE.toLong()
    private const val ACCMODE_RDONLY = NativeConstants.O_RDONLY.toLong()
    private const val ACCMODE_WRONLY = NativeConstants.O_WRONLY.toLong()
    private const val ACCMODE_RDWR = NativeConstants.O_RDWR.toLong()

    private const val O_CREAT = NativeConstants.O_CREAT.toLong()

    // Matches private constants in dev.mazewall.ffi.DecodedOpenFlags (:platform).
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

    const val CREAT_FLAG_MASK = ACCMODE_WRONLY or O_CREAT or O_TRUNC

    data class ArchFlagBits(
        val direct: Long,
        val largefile: Long,
        val directory: Long,
        val nofollow: Long,
    )

    fun archBits(arch: Arch): ArchFlagBits {
        val bits = NativeConstants.openFlagsFor(arch)
        return ArchFlagBits(bits.direct.toLong(), bits.largefile.toLong(), bits.directory.toLong(), bits.nofollow.toLong())
    }

    fun tmpfileMask(arch: Arch = Arch.current()): Long = NativeConstants.openFlagsFor(arch).tmpfile.toLong()

    fun isPathOnly(flags: Long): Boolean = (flags and O_PATH) != 0L

    fun isWrite(
        flags: Long,
        arch: Arch = Arch.current(),
    ): Boolean = PlatformDecodedOpenFlags.decode(flags, arch).isWrite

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
        val bits = NativeConstants.openFlagsFor(arch)
        return when (symbol) {
            "O_DIRECT" -> bits.direct.toLong()
            "O_LARGEFILE" -> bits.largefile.toLong()
            "O_DIRECTORY" -> bits.directory.toLong()
            "O_NOFOLLOW" -> bits.nofollow.toLong()
            "O_TMPFILE" -> bits.tmpfile.toLong()
            else -> null
        }
    }
}

/**
 * Decodes raw Linux `open`/`openat`/`openat2` flag bitmasks into SBOB `O_*` symbol names.
 * Any unrecognized bit sets [DecodedOpenFlags.hasUnknownBits] and is omitted rather than invented.
 */
internal object OpenFlagsDecoder {
    private val CANONICAL_FLAG_ORDER: List<OpenFlagBit> = listOf(
        OpenFlagBit.TMPFILE,
        OpenFlagBit.SYNC,
        OpenFlagBit.CREAT,
        OpenFlagBit.EXCL,
        OpenFlagBit.NOCTTY,
        OpenFlagBit.TRUNC,
        OpenFlagBit.APPEND,
        OpenFlagBit.NONBLOCK,
        OpenFlagBit.DSYNC,
        OpenFlagBit.ASYNC,
        OpenFlagBit.DIRECT,
        OpenFlagBit.LARGEFILE,
        OpenFlagBit.DIRECTORY,
        OpenFlagBit.NOFOLLOW,
        OpenFlagBit.NOATIME,
        OpenFlagBit.CLOEXEC,
        OpenFlagBit.PATH,
    )

    private fun flagSymbol(bit: OpenFlagBit): String = "O_${bit.name}"

    fun decode(
        flags: Long,
        arch: Arch = Arch.current(),
    ): DecodedOpenFlags {
        val decoded = PlatformDecodedOpenFlags.decode(flags, arch)
        val symbols = ArrayList<String>()
        var hasUnknownBits = decoded.hasUnknownBits
        when (decoded.accessMode) {
            PlatformOpenAccessMode.RDONLY -> symbols.add("O_RDONLY")
            PlatformOpenAccessMode.WRONLY -> symbols.add("O_WRONLY")
            PlatformOpenAccessMode.RDWR -> symbols.add("O_RDWR")
            PlatformOpenAccessMode.UNKNOWN -> hasUnknownBits = true
        }
        for (bit in CANONICAL_FLAG_ORDER) {
            if (bit in decoded.flags) {
                symbols.add(flagSymbol(bit))
            }
        }
        return DecodedOpenFlags(symbols, hasUnknownBits)
    }
}
