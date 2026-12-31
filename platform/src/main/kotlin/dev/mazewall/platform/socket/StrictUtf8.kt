package dev.mazewall.platform.socket

import dev.mazewall.platform.lifecycle.MazewallInternal
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** Shared strict UTF-8 decoder rejecting malformed and unmappable byte sequences. */
@MazewallInternal
public object StrictUtf8 {
    @Throws(CharacterCodingException::class)
    public fun decode(bytes: ByteArray): String =
        Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()

    @Throws(CharacterCodingException::class)
    public fun decode(
        bytes: ByteArray,
        offset: Int,
        length: Int,
    ): String =
        Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes, offset, length))
            .toString()
}
