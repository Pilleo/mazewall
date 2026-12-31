package dev.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.enforcer.subprocess.SealedSpawnerProtocol
import dev.mazewall.enforcer.subprocess.SealedSpawnerRequest
import dev.mazewall.enforcer.subprocess.SealedSpawnerResponse
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.ByteBuffer
import kotlin.test.assertEquals

class SealedSpawnerProtocolFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzDecodeRequestAndResponse(provider: FuzzedDataProvider) {
        val useHeader = provider.consumeBoolean()
        val body = provider.consumeRemainingAsBytes()
        val frame =
            if (useHeader) {
                ByteBuffer
                    .allocate(HEADER_BYTES + body.size)
                    .putInt(SealedSpawnerProtocol.MAGIC)
                    .putInt(SealedSpawnerProtocol.VERSION)
                    .put(body)
                    .array()
            } else {
                body
            }
        fuzzRequestFrame(frame)
        fuzzResponseFrame(frame)
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzStatefulCommandSequence(provider: FuzzedDataProvider) {
        val steps = provider.consumeInt(1, 8)
        repeat(steps) {
            when (provider.consumeInt(0, 3)) {
                0 -> {
                    val req = SealedSpawnerRequest.Signal(provider.consumeLong(), provider.consumeBoolean())
                    val encoded = SealedSpawnerProtocol.encodeRequest(req)
                    assertEquals(req, SealedSpawnerProtocol.decodeRequest(encoded))
                    assertArrayEquals(encoded, SealedSpawnerProtocol.encodeRequest(SealedSpawnerProtocol.decodeRequest(encoded)))
                }
                1 -> {
                    val encoded = SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown)
                    assertEquals(SealedSpawnerRequest.Shutdown, SealedSpawnerProtocol.decodeRequest(encoded))
                }
                2 -> {
                    val resp = SealedSpawnerResponse.Ready(provider.consumeInt(), provider.consumeInt(), provider.consumeInt())
                    val encoded = SealedSpawnerProtocol.encodeResponse(resp)
                    assertArrayEquals(encoded, SealedSpawnerProtocol.encodeResponse(SealedSpawnerProtocol.decodeResponse(encoded)))
                }
                else -> {
                    val resp = SealedSpawnerResponse.SpawnOk(provider.consumeLong(), provider.consumeInt(), provider.consumeInt())
                    val encoded = SealedSpawnerProtocol.encodeResponse(resp)
                    assertArrayEquals(encoded, SealedSpawnerProtocol.encodeResponse(SealedSpawnerProtocol.decodeResponse(encoded)))
                }
            }
        }
    }

    private fun fuzzRequestFrame(frame: ByteArray) {
        val decoded =
            try {
                SealedSpawnerProtocol.decodeRequest(frame)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        assertArrayEquals(frame, SealedSpawnerProtocol.encodeRequest(decoded))
    }

    private fun fuzzResponseFrame(frame: ByteArray) {
        val decoded =
            try {
                SealedSpawnerProtocol.decodeResponse(frame)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        assertArrayEquals(frame, SealedSpawnerProtocol.encodeResponse(decoded))
    }

    @Test
    fun `regression seeds roundtrip basic frames and reject noncanonical encodings`() {
        val shutdownBytes = SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown)
        assertEquals(SealedSpawnerRequest.Shutdown, SealedSpawnerProtocol.decodeRequest(shutdownBytes))

        val signal = SealedSpawnerRequest.Signal(handleId = 7L, force = true)
        val signalBytes = SealedSpawnerProtocol.encodeRequest(signal)
        assertEquals(signal, SealedSpawnerProtocol.decodeRequest(signalBytes))
        val nonCanonicalSignal = signalBytes.copyOf().also { it[it.lastIndex] = 2 }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(nonCanonicalSignal) }

        val ackBytes = SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack)
        assertEquals(SealedSpawnerResponse.Ack, SealedSpawnerProtocol.decodeResponse(ackBytes))

        val ready = SealedSpawnerResponse.Ready(helperPid = 123, helperPgid = 123, landlockAbi = 5)
        assertEquals(ready, SealedSpawnerProtocol.decodeResponse(SealedSpawnerProtocol.encodeResponse(ready)))

        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(ByteArray(0)) }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeResponse(ByteArray(4)) }
    }

    private companion object {
        const val HEADER_BYTES = 8
    }
}
