package io.mazewall.portal.spi
import io.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission

/** Shared POSIX path ownership, mode, and socket-type checks used across portal launch boundaries. */
@MazewallInternal
public object PosixPathTrust {
    public const val FILE_TYPE_MASK: Int = 0xF000
    public const val SOCKET_TYPE: Int = 0xC000
    public const val PERMISSION_MASK: Int = 0x1FF

    public val WRITABLE_BY_OTHERS: Set<PosixFilePermission> =
        setOf(
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.OTHERS_WRITE,
        )

    public fun unixId(
        path: Path,
        attribute: String,
    ): Long = (Files.getAttribute(path, attribute, NOFOLLOW_LINKS) as Number).toLong()

    // Follow /proc/self (symlink owned by root:root) to /proc/<pid> to read the current process's uid/gid.
    public fun currentUid(): Long = (Files.getAttribute(PROC_SELF, "unix:uid") as Number).toLong()

    public fun currentGid(): Long = (Files.getAttribute(PROC_SELF, "unix:gid") as Number).toLong()

    private val PROC_SELF: Path = Path.of("/proc/self")
}
