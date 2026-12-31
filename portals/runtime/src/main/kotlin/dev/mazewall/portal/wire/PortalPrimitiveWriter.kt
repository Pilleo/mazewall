package dev.mazewall.portal.wire

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Primitive wire-encoding contract implemented by [PortalRequestWriter].
 *
 * Exposes Java-callable `write*` aliases as JVM interface default methods because Kotlin's
 * keyword-named `boolean(...)`, `byte(...)`, `short(...)`, `int(...)`, `long(...)`, `float(...)`,
 * `double(...)`, and `char(...)` methods cannot be invoked directly from Java source.
 */
@MazewallInternal
public interface PortalPrimitiveWriter {
    public fun boolean(value: Boolean)

    public fun byte(value: Byte)

    public fun short(value: Short)

    public fun int(value: Int)

    public fun long(value: Long)

    public fun float(value: Float)

    public fun double(value: Double)

    public fun char(value: Char)

    /** Java-callable alias for [boolean]. */
    public fun writeBoolean(value: Boolean) {
        boolean(value)
    }

    /** Java-callable alias for [byte]. */
    public fun writeByte(value: Byte) {
        byte(value)
    }

    /** Java-callable alias for [short]. */
    public fun writeShort(value: Short) {
        short(value)
    }

    /** Java-callable alias for [int]. */
    public fun writeInt(value: Int) {
        int(value)
    }

    /** Java-callable alias for [long]. */
    public fun writeLong(value: Long) {
        long(value)
    }

    /** Java-callable alias for [float]. */
    public fun writeFloat(value: Float) {
        float(value)
    }

    /** Java-callable alias for [double]. */
    public fun writeDouble(value: Double) {
        double(value)
    }

    /** Java-callable alias for [char]. */
    public fun writeChar(value: Char) {
        char(value)
    }
}
