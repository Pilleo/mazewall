package dev.mazewall.sbob.core

import java.io.InputStream

/**
 * Optional [java.util.ServiceLoader] SPI for decompressing non-JDK OCI/Docker tar layer encodings
 * such as `zstd`.
 */
public interface OciLayerDecompressor {
    /** Lower-case encoding identifier (for example, `"zstd"`). */
    public val encoding: String

    /**
     * Wraps [raw] in a decompressing stream for [sourceLabel].
     *
     * Implementations take close-ownership of [raw] via the returned [InputStream] (closing the
     * returned stream must close [raw]). Providers decoding untrusted streams should enforce bounded
     * frame window-size caps (for example, 128 MiB) to prevent memory exhaustion before emitting output.
     */
    public fun decompress(
        raw: InputStream,
        sourceLabel: String,
    ): InputStream
}
