package dev.mazewall.portal.codegen

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalMalformedPayloadException
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

/**
 * Sub-millisecond in-memory wire/codec/malformed-frame verification backed by [LoopbackPortalWireBroker]
 * and symbolic method IDs — zero Gradle TestKit daemons or OS socket subprocesses.
 */
@OptIn(MazewallInternal::class)
class PortalWireLoopbackTest {
    private interface LoopbackGreeter {
        fun greet(name: String): String
    }

    private val greetMethod = PortalMethod.Generated(
        PortalStubGenerator.methodId(LoopbackGreeter::class.java, LoopbackGreeter::class.java.getMethod("greet", String::class.java)),
    )

    @ParameterizedTest(name = "rejects malformed reply {0}")
    @MethodSource("malformedReplies")
    fun `loopback broker rejects malformed wire replies strictly`(
        label: String,
        payload: ByteArray,
    ) {
        val broker = LoopbackPortalWireBroker { _, _, _ -> payload }
        assertThrows(PortalMalformedPayloadException::class.java, {
            broker.invokeEncoded(
                greetMethod,
                encode = { it.string("ok") },
                decodeReply = { bytes ->
                    val reader = PortalCodec.Reader(bytes, "greet reply")
                    reader.string()
                    reader.requireExhausted()
                },
            )
        }, label)
    }

    @Test
    fun `loopback broker enforces round-trip and reply limits without daemons`() {
        val broker = LoopbackPortalWireBroker { method, payload, _ ->
            assertEquals(greetMethod, method)
            val reader = PortalCodec.Reader(payload, "greet request")
            val name = reader.string()
            reader.requireExhausted()
            PortalRequestWriter.forReply().apply { string("hi $name") }.toByteArray()
        }
        val result = broker.invokeEncoded(
            greetMethod,
            encode = { it.string("mazewall") },
            decodeReply = { bytes ->
                val reader = PortalCodec.Reader(bytes, "greet reply")
                val value = reader.string()
                reader.requireExhausted()
                value
            },
        )
        assertEquals("hi mazewall", result)
        assertTrue(greetMethod.wire >= 1000)
    }

    companion object {
        @JvmStatic
        fun malformedReplies(): Stream<Arguments> =
            Stream.of(
                Arguments.of("empty", ByteArray(0)),
                Arguments.of("truncated length", byteArrayOf(0, 1)),
                Arguments.of("trailing byte", PortalCodec.encodeString("ok") + byteArrayOf(9)),
                Arguments.of("invalid utf8", PortalCodec.encodeInt(2) + byteArrayOf(0xC3.toByte(), 0x28)),
                Arguments.of("negative length", PortalCodec.encodeInt(-1)),
            )
    }
}
