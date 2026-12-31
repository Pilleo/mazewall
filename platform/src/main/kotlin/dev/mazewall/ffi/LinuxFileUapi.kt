package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch

/** Closed classification of Linux `st_mode & S_IFMT` inode file types. */
@MazewallInternal
public sealed interface UnixFileType {
    @MazewallInternal
    public data object Regular : UnixFileType

    @MazewallInternal
    public data object Directory : UnixFileType

    @MazewallInternal
    public data object Symlink : UnixFileType

    @MazewallInternal
    public data object Socket : UnixFileType

    @MazewallInternal
    public data object Fifo : UnixFileType

    @MazewallInternal
    public data object CharDevice : UnixFileType

    @MazewallInternal
    public data object BlockDevice : UnixFileType

    @MazewallInternal
    public data class Unknown(
        public val rawModeType: Int,
    ) : UnixFileType

    @MazewallInternal
    public companion object {
        private const val S_IFIFO: Int = 0x1000
        private const val S_IFCHR: Int = 0x2000
        private const val S_IFBLK: Int = 0x6000

        /** Extracts and classifies the file-type nibble of a POSIX `st_mode` field. */
        public fun fromMode(stMode: Int): UnixFileType =
            when (val masked = stMode and NativeConstants.S_IFMT) {
                NativeConstants.S_IFREG -> Regular
                NativeConstants.S_IFDIR -> Directory
                NativeConstants.S_IFLNK -> Symlink
                NativeConstants.S_IFSOCK -> Socket
                S_IFIFO -> Fifo
                S_IFCHR -> CharDevice
                S_IFBLK -> BlockDevice
                else -> Unknown(masked)
            }
    }
}

/** Linux `open(2)` access mode derived from `flags & O_ACCMODE`. */
@MazewallInternal
public enum class OpenAccessMode {
    RDONLY,
    WRONLY,
    RDWR,
    UNKNOWN,
}

/** Known Linux `open(2)` flag bits across `amd64` and `aarch64`. */
@MazewallInternal
public enum class OpenFlagBit {
    CREAT,
    EXCL,
    NOCTTY,
    TRUNC,
    APPEND,
    NONBLOCK,
    DSYNC,
    ASYNC,
    DIRECT,
    LARGEFILE,
    DIRECTORY,
    NOFOLLOW,
    NOATIME,
    CLOEXEC,
    SYNC,
    PATH,
    TMPFILE,
}

/** Architecture-aware decoded view of raw 64-bit Linux `open(2)`/`openat(2)`/`openat2(2)` flags. */
@MazewallInternal
public data class DecodedOpenFlags(
    public val accessMode: OpenAccessMode,
    public val flags: Set<OpenFlagBit>,
    public val unknownBits: Long,
) {
    public val hasUnknownBits: Boolean
        get() = unknownBits != 0L

    public val isPathOnly: Boolean
        get() = OpenFlagBit.PATH in flags

    public val isWrite: Boolean
        get() =
            accessMode == OpenAccessMode.WRONLY ||
                accessMode == OpenAccessMode.RDWR ||
                OpenFlagBit.CREAT in flags ||
                OpenFlagBit.TRUNC in flags ||
                OpenFlagBit.APPEND in flags ||
                OpenFlagBit.TMPFILE in flags

    /** Returns `true` only when every set bit in [rawFlags] is explicitly present in [allowedMask]. */
    public fun matchesPositiveAllowlist(
        allowedMask: Long,
        rawFlags: Long,
    ): Boolean = (rawFlags and allowedMask.inv()) == 0L

    @MazewallInternal
    public companion object {
        private const val O_EXCL_BIT: Long = 0x80L
        private const val O_NOCTTY_BIT: Long = 0x100L
        private const val O_DSYNC_BIT: Long = 0x1000L
        private const val O_NOATIME_BIT: Long = 0x40000L
        private const val O_SYNC_UPPER_BIT: Long = 0x100000L
        private const val O_SYNC_BIT: Long = O_SYNC_UPPER_BIT or O_DSYNC_BIT

        /** Decodes [rawFlags] using the exact bitmasks for [arch], handling multi-bit `O_TMPFILE` and `O_SYNC`. */
        public fun decode(
            rawFlags: Long,
            arch: Arch,
        ): DecodedOpenFlags {
            val accessMode = decodeAccessMode(rawFlags)
            val matched = mutableSetOf<OpenFlagBit>()
            var remaining = rawFlags and NativeConstants.O_ACCMODE.toLong().inv()
            val archFlags = NativeConstants.openFlagsFor(arch)

            val tmpfileMask = archFlags.tmpfile.toLong()
            if ((remaining and tmpfileMask) == tmpfileMask) {
                matched.add(OpenFlagBit.TMPFILE)
                remaining = remaining and tmpfileMask.inv()
            } else {
                val directoryMask = archFlags.directory.toLong()
                if ((remaining and directoryMask) != 0L) {
                    matched.add(OpenFlagBit.DIRECTORY)
                    remaining = remaining and directoryMask.inv()
                }
            }

            if ((remaining and O_SYNC_BIT) == O_SYNC_BIT) {
                matched.add(OpenFlagBit.SYNC)
                remaining = remaining and O_SYNC_BIT.inv()
            } else if ((remaining and O_DSYNC_BIT) != 0L) {
                matched.add(OpenFlagBit.DSYNC)
                remaining = remaining and O_DSYNC_BIT.inv()
            }

            remaining = collectSingleBitFlags(remaining, archFlags, matched)
            return DecodedOpenFlags(accessMode, matched, remaining)
        }

        private fun decodeAccessMode(rawFlags: Long): OpenAccessMode =
            when (rawFlags and NativeConstants.O_ACCMODE.toLong()) {
                NativeConstants.O_RDONLY.toLong() -> OpenAccessMode.RDONLY
                NativeConstants.O_WRONLY.toLong() -> OpenAccessMode.WRONLY
                NativeConstants.O_RDWR.toLong() -> OpenAccessMode.RDWR
                else -> OpenAccessMode.UNKNOWN
            }

        private fun collectSingleBitFlags(
            initialRemaining: Long,
            archFlags: ArchOpenFlags,
            out: MutableSet<OpenFlagBit>,
        ): Long {
            var remaining = initialRemaining
            remaining = matchBit(remaining, NativeConstants.O_CREAT.toLong(), OpenFlagBit.CREAT, out)
            remaining = matchBit(remaining, O_EXCL_BIT, OpenFlagBit.EXCL, out)
            remaining = matchBit(remaining, O_NOCTTY_BIT, OpenFlagBit.NOCTTY, out)
            remaining = matchBit(remaining, NativeConstants.O_TRUNC.toLong(), OpenFlagBit.TRUNC, out)
            remaining = matchBit(remaining, NativeConstants.O_APPEND.toLong(), OpenFlagBit.APPEND, out)
            remaining = matchBit(remaining, NativeConstants.O_NONBLOCK, OpenFlagBit.NONBLOCK, out)
            remaining = matchBit(remaining, NativeConstants.O_ASYNC.toLong(), OpenFlagBit.ASYNC, out)
            remaining = matchBit(remaining, archFlags.direct.toLong(), OpenFlagBit.DIRECT, out)
            remaining = matchBit(remaining, archFlags.largefile.toLong(), OpenFlagBit.LARGEFILE, out)
            remaining = matchBit(remaining, archFlags.nofollow.toLong(), OpenFlagBit.NOFOLLOW, out)
            remaining = matchBit(remaining, O_NOATIME_BIT, OpenFlagBit.NOATIME, out)
            remaining = matchBit(remaining, NativeConstants.O_CLOEXEC.toLong(), OpenFlagBit.CLOEXEC, out)
            remaining = matchBit(remaining, NativeConstants.O_PATH.toLong(), OpenFlagBit.PATH, out)
            return remaining
        }

        private fun matchBit(
            remaining: Long,
            mask: Long,
            bit: OpenFlagBit,
            out: MutableSet<OpenFlagBit>,
        ): Long {
            if ((remaining and mask) == 0L) return remaining
            out.add(bit)
            return remaining and mask.inv()
        }
    }
}
