package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.FileAttribute
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/** Shared POSIX path ownership, mode, and socket-type checks used across portal launch boundaries. */
@MazewallInternal
public object PosixPathTrust {
    public const val FILE_TYPE_MASK: Int = 0xF000
    public const val SOCKET_TYPE: Int = 0xC000
    public const val PERMISSION_MASK: Int = 0x1FF
    public const val FULL_MODE_MASK: Int = 0xFFF
    public const val STICKY_BIT: Int = 0x200
    public const val SETUID_OR_SETGID_MASK: Int = 0xC00
    public const val GROUP_WRITE_BIT: Int = 0x010
    public const val OTHERS_WRITE_BIT: Int = 0x002
    public const val PRIVATE_DIR_MODE: Int = 0x1C0
    public const val ROOT_UID: Long = 0L

    public val WRITABLE_BY_OTHERS: Set<PosixFilePermission> =
        setOf(
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.OTHERS_WRITE,
        )

    public val PRIVATE_DIR_PERMISSIONS: Set<PosixFilePermission> = PosixFilePermissions.fromString("rwx------")
    public val PRIVATE_FILE_PERMISSIONS: Set<PosixFilePermission> = PosixFilePermissions.fromString("rw-------")
    public val READ_ONLY_OWNER_FILE_PERMISSIONS: Set<PosixFilePermission> = PosixFilePermissions.fromString("r--------")

    /** Single non-following `lstat` metadata snapshot for atomic path trust checks. */
    @MazewallInternal
    public data class UnixPathSnapshot(
        public val uid: Long,
        public val gid: Long,
        public val mode: Int,
        public val isDirectory: Boolean,
        public val isSymbolicLink: Boolean,
    )

    public fun readSnapshot(path: Path): UnixPathSnapshot? =
        try {
            val attrs = Files.readAttributes(path, "unix:uid,gid,mode,isDirectory,isSymbolicLink", NOFOLLOW_LINKS)
            UnixPathSnapshot(
                uid = (attrs.getValue("uid") as Number).toLong(),
                gid = (attrs.getValue("gid") as Number).toLong(),
                mode = (attrs.getValue("mode") as Number).toInt(),
                isDirectory = attrs.getValue("isDirectory") as Boolean,
                isSymbolicLink = attrs.getValue("isSymbolicLink") as Boolean,
            )
        } catch (_: NoSuchFileException) {
            null
        }

    public fun unixId(
        path: Path,
        attribute: String,
    ): Long = (Files.getAttribute(path, attribute, NOFOLLOW_LINKS) as Number).toLong()

    public fun unixMode(path: Path): Int = (Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as Number).toInt()

    public fun privateDirectoryAttributes(): FileAttribute<Set<PosixFilePermission>> = PosixFilePermissions.asFileAttribute(PRIVATE_DIR_PERMISSIONS)

    public fun privateFileAttributes(): FileAttribute<Set<PosixFilePermission>> = PosixFilePermissions.asFileAttribute(PRIVATE_FILE_PERMISSIONS)

    // Follow /proc/self (symlink owned by root:root) to /proc/<pid> to read the current process's uid/gid.
    public fun currentUid(): Long = (Files.getAttribute(PROC_SELF, "unix:uid") as Number).toLong()

    public fun currentGid(): Long = (Files.getAttribute(PROC_SELF, "unix:gid") as Number).toLong()

    private val PROC_SELF: Path = Path.of("/proc/self")
}
