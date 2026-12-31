package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Immutable portal bytes. The public constructor and [copyToByteArray] copy defensively;
 * internal transport paths use [wrapOwned] and [unsafeBytes] to avoid redundant copies.
 */
@MazewallInternal
public class PortalPayload private constructor(
    bytes: ByteArray,
    copy: Boolean,
) {
    public constructor(bytes: ByteArray) : this(bytes, copy = true)

    private val storage: ByteArray = if (copy) bytes.copyOf() else bytes

    public val size: Int get() = storage.size

    public fun isEmpty(): Boolean = storage.isEmpty()

    public fun copyToByteArray(): ByteArray = storage.copyOf()

    @MazewallInternal
    public fun unsafeBytes(): ByteArray = storage

    override fun equals(other: Any?): Boolean = other is PortalPayload && storage.contentEquals(other.storage)

    override fun hashCode(): Int = storage.contentHashCode()

    override fun toString(): String = "PortalPayload(size=$size)"

    @MazewallInternal
    public companion object {
        @JvmStatic
        public fun wrapOwned(bytes: ByteArray): PortalPayload = PortalPayload(bytes, copy = false)
    }
}
