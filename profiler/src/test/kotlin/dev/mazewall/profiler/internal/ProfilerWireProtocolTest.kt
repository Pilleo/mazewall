package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.ExecArgvResolution
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.ValueSource
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

class ProfilerWireProtocolTest {
    @Test
    fun `ProcessContextWire roundtrips NotApplicable with null and non-null opener`() {
        val (argvNull, exeNull) = roundtripProcessContext("OPENAT", ExecArgvResolution.NotApplicable, null)
        assertEquals(ExecArgvResolution.NotApplicable, argvNull)
        assertEquals(null, exeNull)

        val (argvSet, exeSet) = roundtripProcessContext("OPENAT", ExecArgvResolution.NotApplicable, "/usr/bin/java")
        assertEquals(ExecArgvResolution.NotApplicable, argvSet)
        assertEquals("/usr/bin/java", exeSet)
    }

    @ParameterizedTest
    @ValueSource(strings = ["EXECVE", "EXECVEAT"])
    fun `ProcessContextWire roundtrips empty and UTF-8 argv payloads`(syscall: String) {
        val empty = ExecArgvResolution.Resolved(emptyList())
        assertEquals(empty to null, roundtripProcessContext(syscall, empty, null))

        val utf8 = ExecArgvResolution.Resolved(listOf("/usr/bin/env", "café", "日本語"))
        assertEquals(utf8 to "/usr/bin/java", roundtripProcessContext(syscall, utf8, "/usr/bin/java"))
    }

    @ParameterizedTest
    @EnumSource(ExecArgvResolution.Reason::class)
    internal fun `ProcessContextWire roundtrips every ExecArgvResolution failure reason`(reason: ExecArgvResolution.Reason) {
        val failed = ExecArgvResolution.Failed(reason, "detail-${reason.name}")
        assertEquals(failed to null, roundtripProcessContext("EXECVE", failed, null))
    }

    @Test
    fun `ProcessContextWire rejects operation mismatch NUL bytes and size bounds`() {
        assertThrows<IllegalArgumentException> { writeProcessContext("EXECVE", ExecArgvResolution.NotApplicable, null) }
        assertThrows<IllegalArgumentException> { writeProcessContext("OPENAT", ExecArgvResolution.Resolved(listOf("x")), null) }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("EXECVE", ExecArgvResolution.Resolved(List(129) { "a" }), null)
        }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("EXECVE", ExecArgvResolution.Resolved(listOf("a".repeat(4097))), null)
        }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("EXECVE", ExecArgvResolution.Resolved(List(9) { "a".repeat(4000) }), null)
        }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("EXECVE", ExecArgvResolution.Resolved(listOf("bad\u0000arg")), null)
        }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("OPENAT", ExecArgvResolution.NotApplicable, "")
        }
        assertThrows<IllegalArgumentException> {
            writeProcessContext("OPENAT", ExecArgvResolution.NotApplicable, "/bin/\u0000bad")
        }
    }

    @Test
    fun `ProcessContextWire read rejects invalid tags reasons counts and presence byte`() {
        assertThrows<IllegalArgumentException> {
            readProcessContext(byteArrayOf(9), "OPENAT")
        }
        assertThrows<IllegalArgumentException> {
            readProcessContext(byteArrayOf(2, 99), "EXECVE")
        }
        assertThrows<IllegalArgumentException> {
            readProcessContext(byteArrayOf(0, 9), "OPENAT")
        }
        val badCount = ByteArrayOutputStream()
            .apply {
                DataOutputStream(this).use { out ->
                    out.writeByte(1)
                    out.writeInt(129)
                }
            }.toByteArray()
        assertThrows<IllegalArgumentException> {
            readProcessContext(badCount, "EXECVE")
        }
        val negativeCount = ByteArrayOutputStream()
            .apply {
                DataOutputStream(this).use { out ->
                    out.writeByte(1)
                    out.writeInt(-1)
                }
            }.toByteArray()
        assertThrows<IllegalArgumentException> {
            readProcessContext(negativeCount, "EXECVE")
        }
    }

    @Test
    fun `ConnectResolutionWire roundtrips NotApplicable and Resolved endpoints`() {
        assertEquals(ConnectResolution.NotApplicable, roundtripConnect("OPENAT", ConnectResolution.NotApplicable))
        for (port in listOf(0, 443, 65535, null)) {
            val resolved = ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", port))
            assertEquals(resolved, roundtripConnect("CONNECT", resolved))
        }
    }

    @ParameterizedTest
    @EnumSource(ConnectResolution.Reason::class)
    internal fun `ConnectResolutionWire roundtrips every failure reason`(reason: ConnectResolution.Reason) {
        val failed = ConnectResolution.Failed(reason, "connect-${reason.name}")
        assertEquals(failed, roundtripConnect("CONNECT", failed))
    }

    @Test
    fun `ConnectResolutionWire rejects invalid writes and malformed wire bytes`() {
        assertThrows<IllegalArgumentException> { writeConnect("CONNECT", ConnectResolution.NotApplicable) }
        assertThrows<IllegalArgumentException> {
            writeConnect("OPENAT", ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 80)))
        }
        assertThrows<IllegalArgumentException> {
            writeConnect("CONNECT", ConnectResolution.Resolved(NetworkEndpoint("", 80)))
        }
        assertThrows<IllegalArgumentException> {
            writeConnect("CONNECT", ConnectResolution.Resolved(NetworkEndpoint("a".repeat(513), 80)))
        }
        assertThrows<IllegalArgumentException> {
            writeConnect("CONNECT", ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", -2)))
        }
        assertThrows<IllegalArgumentException> {
            writeConnect("CONNECT", ConnectResolution.Resolved(NetworkEndpoint("127.0.0.1", 65536)))
        }
        assertThrows<IllegalArgumentException> { readConnect(byteArrayOf(7), "CONNECT") }
        assertThrows<IllegalArgumentException> { readConnect(byteArrayOf(2, 99), "CONNECT") }
        val nulHost = ByteArrayOutputStream()
            .apply {
                DataOutputStream(this).use { out ->
                    out.writeByte(1)
                    val bytes = "a\u0000b".toByteArray(Charsets.UTF_8)
                    out.writeInt(bytes.size)
                    out.write(bytes)
                    out.writeInt(80)
                }
            }.toByteArray()
        assertThrows<IllegalArgumentException> { readConnect(nulHost, "CONNECT") }
    }

    private fun writeProcessContext(
        syscall: String,
        argv: ExecArgvResolution,
        opener: String?,
    ): ByteArray =
        ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use { out ->
                    ProcessContextWire.write(out, syscall, argv, opener)
                }
            }.toByteArray()

    private fun readProcessContext(
        bytes: ByteArray,
        syscall: String,
    ): Pair<ExecArgvResolution, String?> =
        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            ProcessContextWire.read(input, syscall)
        }

    private fun roundtripProcessContext(
        syscall: String,
        argv: ExecArgvResolution,
        opener: String?,
    ): Pair<ExecArgvResolution, String?> = readProcessContext(writeProcessContext(syscall, argv, opener), syscall)

    private fun writeConnect(
        syscall: String,
        resolution: ConnectResolution,
    ): ByteArray =
        ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use { out ->
                    ConnectResolutionWire.write(out, syscall, resolution)
                }
            }.toByteArray()

    private fun readConnect(
        bytes: ByteArray,
        syscall: String,
    ): ConnectResolution =
        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            ConnectResolutionWire.read(input, syscall)
        }

    private fun roundtripConnect(
        syscall: String,
        resolution: ConnectResolution,
    ): ConnectResolution = readConnect(writeConnect(syscall, resolution), syscall)
}
