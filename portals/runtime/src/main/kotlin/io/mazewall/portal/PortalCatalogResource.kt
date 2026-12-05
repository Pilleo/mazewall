package io.mazewall.portal

import java.net.URL
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException

/** Byte bound and strict text decoding for Portal classpath catalogs. */
internal object PortalCatalogResource {
    private const val MAX_BYTES = 4_096

    fun requireTextSize(
        text: String,
        label: String,
    ) {
        val size = try {
            Charsets.UTF_8
                .newEncoder()
                .encode(CharBuffer.wrap(text))
                .remaining()
        } catch (failure: CharacterCodingException) {
            throw IllegalArgumentException("$label contains text that cannot be encoded as UTF-8", failure)
        }
        require(size <= MAX_BYTES) { "$label exceeds $MAX_BYTES bytes" }
    }

    fun encodeIndex(
        keys: Collection<String>,
        label: String,
    ): String {
        require(keys.toSet().size == keys.size) { "$label contains duplicate entries" }
        return keys.sorted().joinToString(separator = "\n", postfix = "\n").also { requireTextSize(it, label) }
    }

    fun read(
        resource: URL,
        label: String,
    ): String =
        resource.openStream().use { stream ->
            val bytes = stream.readNBytes(MAX_BYTES + 1)
            require(bytes.size <= MAX_BYTES) { "$label exceeds $MAX_BYTES bytes: $resource" }
            try {
                Charsets.UTF_8
                    .newDecoder()
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (failure: CharacterCodingException) {
                throw IllegalArgumentException("$label is not valid UTF-8: $resource", failure)
            }
        }
}
