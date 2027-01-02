package dev.mazewall.profiler.internal.engine
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

class ProfilerPreparationProtocolTest {
    @Test
    fun `prepared CONNECT endpoints and read failures survive both private frame boundaries`() {
        val request = ProfilerPreparationProtocol.Request(SeccompNotification(123, 456, 0xC000003E.toInt(), 42, longArrayOf(3, 4096, 16, 0, 0, 0)), "CONNECT")
        val resolutions = listOf(
            ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 8080)),
            ConnectResolution.Resolved(NetworkEndpoint("unix:/tmp/sock")),
            ConnectResolution.Failed(ConnectResolution.Reason.MEMORY_READ_FAILED, "native inspection errno=13"),
        )
        for (resolution in resolutions) {
            val event = SyscallEvent.fromEvidence<SyscallEventState.Resolved>(Tid(456), "CONNECT", request.notification.args.toList(), PathResolution.NotApplicable, resolution)
            val bytes = ByteArrayOutputStream()
            ProfilerPreparationProtocol.writeResponse(DataOutputStream(bytes), request, event)
            val prepared = ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(bytes.toByteArray())), request)
            assertEquals(resolution, prepared.connectResolution)
            val frame = DataInputStream(
                ByteArrayInputStream(
                    dev.mazewall.profiler.internal.TraceEventEncoder
                .encode(prepared),
                ),
            )
            assertEquals(456, frame.readInt())
            val decoded = kotlin.test
                .assertIs<dev.mazewall.profiler.internal.TraceEventDecodeResult.Event>(
                dev.mazewall.profiler.internal.TraceEventDecoder
                .decodeBody(frame, 456),
            ).event
            assertEquals(resolution, decoded.connectResolution)
            val observation = ProfileObservation.fromTraceEvent(decoded)
            when (resolution) {
                is ConnectResolution.Resolved -> assertEquals(resolution.endpoint, kotlin.test.assertIs<ProfileObservation.Connect>(observation).endpoint)
                is ConnectResolution.Failed -> kotlin.test.assertIs<ProfileObservation.Syscall>(observation)
                ConnectResolution.NotApplicable -> error("not a CONNECT fixture")
            }
        }
    }

    @Test
    fun `prepared BIND endpoint survives wire boundaries without polluting connects`() {
        val bindReq = ProfilerPreparationProtocol.Request(SeccompNotification(200, 456, 0xC000003E.toInt(), 49, longArrayOf(3, 4096, 16, 0, 0, 0)), "BIND")
        val endpoint = NetworkEndpoint("127.0.0.1", 18080)
        val event =
            SyscallEvent.fromEvidence<SyscallEventState.Resolved>(
                Tid(456),
                "BIND",
                bindReq.notification.args.toList(),
                PathResolution.NotApplicable,
                ConnectResolution.Resolved(endpoint),
            )
        val bytes = ByteArrayOutputStream()
        ProfilerPreparationProtocol.writeResponse(DataOutputStream(bytes), bindReq, event)
        val prepared = ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(bytes.toByteArray())), bindReq)
        assertEquals(ConnectResolution.Resolved(endpoint), prepared.connectResolution)

        val frame = DataInputStream(
            ByteArrayInputStream(
                dev.mazewall.profiler.internal.TraceEventEncoder
            .encode(prepared),
            ),
        )
        assertEquals(456, frame.readInt())
        val decoded =
            kotlin.test
                .assertIs<dev.mazewall.profiler.internal.TraceEventDecodeResult.Event>(
                    dev.mazewall.profiler.internal.TraceEventDecoder
                        .decodeBody(frame, 456),
                ).event
        assertEquals(ConnectResolution.Resolved(endpoint), decoded.connectResolution)
        val obs = kotlin.test.assertIs<ProfileObservation.Syscall>(ProfileObservation.fromTraceEvent(decoded))
        assertEquals("BIND", obs.name)

        val bob = BillOfBehavior(stackProfile = mapOf(decoded to listOf(arrayOf(StackTraceElement("com.acme.App", "bind", "App.java", 10)))))
        assertEquals(emptySet<NetworkEndpoint>(), bob.connects)
        val json = bob.encodeBehaviorJson()
        org.junit.jupiter.api.Assertions
            .assertTrue(json.contains("\"bindEndpoint\": \"127.0.0.1:18080\""))
        org.junit.jupiter.api.Assertions
            .assertFalse(json.contains("\"connectEndpoint\": \"127.0.0.1:18080\""))
        val decodedBob = BillOfBehavior.decodeJson(json, requireKnownSyscalls = false)
        val restored = decodedBob.stackProfile.keys.single()
        assertEquals(ConnectResolution.Resolved(endpoint), restored.connectResolution)
    }

    private val request = ProfilerPreparationProtocol.Request(SeccompNotification(123, 456, 0xC00000B7.toInt(), 2, LongArray(6)), "OPEN")

    @Test
    fun `private preparation preserves request architecture and typed heap evidence`() {
        val bytes = ByteArrayOutputStream()
        ProfilerPreparationProtocol.writeRequest(DataOutputStream(bytes), request)
        assertEquals(request, ProfilerPreparationProtocol.readRequest(DataInputStream(ByteArrayInputStream(bytes.toByteArray()))))
        val event = SyscallEvent<SyscallEventState.Resolved>(Tid(456), "OPEN", List(6) { 0L }, listOf("/private/data"))
        val response = ByteArrayOutputStream()
        ProfilerPreparationProtocol.writeResponse(DataOutputStream(response), request, event)
        assertEquals(event, ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(response.toByteArray())), request))
    }

    @Test
    fun `private preparation rejects foreign identity architecture and oversized frames`() {
        val event = SyscallEvent<SyscallEventState.Resolved>(Tid(456), "OPEN", List(6) { 0L })
        val response = ByteArrayOutputStream()
        ProfilerPreparationProtocol.writeResponse(DataOutputStream(response), request, event)
        for (different in listOf(request.copy(notification = request.notification.copy(id = 124)), request.copy(notification = request.notification.copy(arch = 0)))) {
            assertThrows(IllegalArgumentException::class.java) { ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(response.toByteArray())), different) }
        }
        val oversized = ByteArrayOutputStream()
        DataOutputStream(oversized).apply {
            writeLong(123)
            writeInt(request.notification.arch)
            writeInt(Int.MAX_VALUE)
        }
        assertThrows(IllegalArgumentException::class.java) { ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(oversized.toByteArray())), request) }
    }

    @Test
    fun `malformed trace event body returns typed PreparationProtocolDecodeException`() {
        val badFrame = ByteArrayOutputStream()
        DataOutputStream(badFrame).apply {
            writeInt(456) // TID
            writeInt(999) // unsupported TraceEvent wire version
        }
        val frameBytes = badFrame.toByteArray()
        val packet = ByteArrayOutputStream()
        DataOutputStream(packet).apply {
            writeLong(request.notification.id)
            writeInt(request.notification.arch)
            writeInt(frameBytes.size)
            write(frameBytes)
        }
        val failure =
            assertThrows(PreparationProtocolDecodeException::class.java) {
                ProfilerPreparationProtocol.readResponse(DataInputStream(ByteArrayInputStream(packet.toByteArray())), request)
            }
        kotlin.test.assertIs<PreparationDecodeError.MalformedResponse>(failure.error)
        org.junit.jupiter.api.Assertions
            .assertTrue(failure.message.orEmpty().contains("Malformed preparation response"))
    }

    @Test
    fun `modifiedUtf8Length matches DataOutput writeUTF encoding rules`() {
        assertEquals(4, ProfilerPreparationProtocol.modifiedUtf8Length("OPEN"))
        assertEquals(2, ProfilerPreparationProtocol.modifiedUtf8Length("\u0000"))
        assertEquals(2, ProfilerPreparationProtocol.modifiedUtf8Length("\u00E9"))
        assertEquals(3, ProfilerPreparationProtocol.modifiedUtf8Length("\u20AC"))
    }
}
