package io.mazewall.sbob.core

import java.io.InputStream

/**
 * Optional [java.util.ServiceLoader] SPI for decompressing non-JDK OCI/Docker tar layer encodings
 * such as `zstd`.
 */
public interface OciLayerDecompressor {
    /** Lower-case encoding identifier (for example, `"zstd"`). */
    public val encoding: String

    /** Wraps [raw] in a decompressing stream for [sourceLabel]. */
    public fun decompress(
        raw: InputStream,
        sourceLabel: String,
    ): InputStream
}
