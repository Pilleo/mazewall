package dev.mazewall.sbob.cli.internal

import com.github.luben.zstd.ZstdInputStreamNoFinalizer
import dev.mazewall.sbob.core.OciLayerDecompressor
import java.io.InputStream

/** ServiceLoader provider enabling zstd / zstd:chunked OCI tar decompression in `sbob-cli` via `zstd-jni`. */
public class ZstdJniLayerDecompressor : OciLayerDecompressor {
    override val encoding: String = "zstd"

    // Keep default continuous=false: zstd-jni still decodes concatenated and skippable
    // frames while throwing ZstdIOException on truncated/corrupt streams instead of EOF.
    override fun decompress(
        raw: InputStream,
        sourceLabel: String,
    ): InputStream = ZstdInputStreamNoFinalizer(raw)
}
