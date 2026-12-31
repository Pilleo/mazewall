package dev.mazewall.portal.spi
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
        require(encodedSize(text, label) <= MAX_BYTES) { "$label exceeds $MAX_BYTES bytes" }
    }

    private fun encodedSize(
        text: String,
        label: String,
    ): Int {
        require(text.length <= MAX_BYTES) { "$label exceeds $MAX_BYTES bytes" }
        try {
            return Charsets.UTF_8
                .newEncoder()
                .encode(CharBuffer.wrap(text))
                .remaining()
        } catch (failure: CharacterCodingException) {
            throw IllegalArgumentException("$label contains text that cannot be encoded as UTF-8", failure)
        }
    }

    fun encodeIndex(
        keys: Collection<String>,
        label: String,
        validate: (String) -> Unit,
    ): String {
        val accepted = mutableSetOf<String>()
        var bytes = 0
        for (key in keys) {
            bytes += encodedSize(key, label) + 1
            require(bytes <= MAX_BYTES) { "$label exceeds $MAX_BYTES bytes" }
            validate(key)
            require(accepted.add(key)) { "$label contains duplicate entry: $key" }
        }
        return accepted.sorted().joinToString(separator = "\n", postfix = "\n")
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
