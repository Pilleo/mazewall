package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Primitive wire-decoding contract implemented by [PortalCodec.Reader].
 *
 * Exposes Java-callable `read*` aliases as JVM interface default methods because Kotlin's
 * keyword-named `boolean()`, `byte()`, `short()`, `int()`, `long()`, `float()`, `double()`,
 * and `char()` methods cannot be invoked directly from Java source.
 */
@MazewallInternal
public interface PortalPrimitiveReader {
    public fun boolean(): Boolean

    public fun byte(): Byte

    public fun short(): Short

    public fun int(): Int

    public fun long(): Long

    public fun float(): Float

    public fun double(): Double

    public fun char(): Char

    /** Java-callable alias for [boolean]. */
    public fun readBoolean(): Boolean = boolean()

    /** Java-callable alias for [byte]. */
    public fun readByte(): Byte = byte()

    /** Java-callable alias for [short]. */
    public fun readShort(): Short = short()

    /** Java-callable alias for [int]. */
    public fun readInt(): Int = int()

    /** Java-callable alias for [long]. */
    public fun readLong(): Long = long()

    /** Java-callable alias for [float]. */
    public fun readFloat(): Float = float()

    /** Java-callable alias for [double]. */
    public fun readDouble(): Double = double()

    /** Java-callable alias for [char]. */
    public fun readChar(): Char = char()
}
