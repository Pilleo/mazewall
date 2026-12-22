package io.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import io.mazewall.enforcer.subprocess.SealedSpawnerProtocol
import io.mazewall.enforcer.subprocess.SealedSpawnerRequest
import io.mazewall.enforcer.subprocess.SealedSpawnerResponse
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

    private fun fuzzRequestFrame(frame: ByteArray) {
        val decoded =
            try {
                SealedSpawnerProtocol.decodeRequest(frame)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        SealedSpawnerProtocol.encodeRequest(decoded)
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
        SealedSpawnerProtocol.encodeResponse(decoded)
    }

    @Test
    fun `regression seeds roundtrip basic frames and reject malformed headers`() {
        val shutdownBytes = SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown)
        assertEquals(SealedSpawnerRequest.Shutdown, SealedSpawnerProtocol.decodeRequest(shutdownBytes))

        val signal = SealedSpawnerRequest.Signal(handleId = 7L, force = true)
        assertEquals(signal, SealedSpawnerProtocol.decodeRequest(SealedSpawnerProtocol.encodeRequest(signal)))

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
