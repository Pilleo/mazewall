package dev.mazewall.kernelhound.api

import java.util.Objects

// @ref: docs/architecture/proposal-testing-profiler.md

/** Unified closed kernel descriptor identity preventing FD-number recycling collisions. */
public sealed interface DescriptorIdentity {
    public val inode: Long
}

/** Kernel socket identity pair `(soCookie, inode)` preventing FD-number recycling collisions across scope boundaries. */
public class SocketIdentity internal constructor(
    public val soCookie: Long,
    override val inode: Long,
) : DescriptorIdentity {
    override fun equals(other: Any?): Boolean = this === other || (other is SocketIdentity && soCookie == other.soCookie && inode == other.inode)

    override fun hashCode(): Int = Objects.hash(soCookie, inode)

    override fun toString(): String = "SocketIdentity(soCookie=$soCookie, inode=$inode)"
}

/** Immutable Linux `(st_dev, st_ino)` identity for a capability-granted read-only regular file descriptor. */
public data class RegularFileIdentity(
    public val device: Long,
    override val inode: Long,
) : DescriptorIdentity
