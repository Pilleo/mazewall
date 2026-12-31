package dev.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect
import dev.mazewall.enforcer.internal.supervisor.SupervisorRoute
import dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecision
import dev.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocol
import dev.mazewall.enforcer.internal.supervisor.TraceeAuthoritySnapshot
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import kotlin.test.assertEquals

class TraceeAuthorityProtocolFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzReadFrames(provider: FuzzedDataProvider) {
        val bytes = provider.consumeRemainingAsBytes()
        val stubFs = MockNativeEngine().fileSystem
        val stubReceive: () -> SupervisorOwnedFd = {
            SupervisorOwnedFd(TestFileDescriptors.replace<FileDescriptorRole.Generic>(72001), stubFs)
        }
        verifyCanonicalFrame(
            bytes = bytes,
            decode = { TraceeAuthorityProtocol.readRequest(it) },
            reencode = { out, (notif, roots) -> TraceeAuthorityProtocol.writeRequest(out, notif, roots) },
        )
        verifyCanonicalFrame(
            bytes = bytes,
            decode = { TraceeAuthorityProtocol.readSnapshot(it) },
            reencode = { out, snapshot -> TraceeAuthorityProtocol.writeSnapshot(out, snapshot) },
        )
        verifyCanonicalFrame(
            bytes = bytes,
            decode = { TraceeAuthorityProtocol.readDecision(it) },
            reencode = { out, decision -> TraceeAuthorityProtocol.writeDecision(out, decision) },
        )
        verifyCanonicalFrame(
            bytes = bytes,
            decode = { TraceeAuthorityProtocol.readEffect(it, stubReceive) },
            reencode = { out, effect -> TraceeAuthorityProtocol.writeEffect(out, effect) {} },
        )
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzStatefulAuthorityExchange(provider: FuzzedDataProvider) {
        val steps = provider.consumeInt(1, 6)
        repeat(steps) {
            val path = provider.consumeString(32).replace('\u0000', '_')
            val decision = TraceeAuthorityDecision(SupervisorRoute.AskJvm, path.ifEmpty { null })
            val encoded = encode { out -> TraceeAuthorityProtocol.writeDecision(out, decision) }
            val decoded = DataInputStream(ByteArrayInputStream(encoded)).use { TraceeAuthorityProtocol.readDecision(it) }
            assertEquals(decision, decoded)
            assertArrayEquals(encoded, encode { out -> TraceeAuthorityProtocol.writeDecision(out, decoded) })
        }
    }

    private fun <T> verifyCanonicalFrame(
        bytes: ByteArray,
        decode: (DataInputStream) -> T,
        reencode: (DataOutputStream, T) -> Unit,
    ) {
        val bais = ByteArrayInputStream(bytes)
        val decoded =
            try {
                DataInputStream(bais).use(decode)
            } catch (_: IOException) {
                return
            } catch (_: IllegalArgumentException) {
                return
            }
        val consumed = bytes.size - bais.available()
        val reencoded = encode { out -> reencode(out, decoded) }
        assertArrayEquals(bytes.copyOfRange(0, consumed), reencoded)
    }

    private fun encode(write: (DataOutputStream) -> Unit): ByteArray =
        ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use(write)
            }.toByteArray()

    @Test
    fun `regression seeds roundtrip decision snapshot and effect frames`() {
        val decision = TraceeAuthorityDecision(SupervisorRoute.AskJvm, "/etc/hostname")
        val decisionBytes = ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use { out -> TraceeAuthorityProtocol.writeDecision(out, decision) }
            }.toByteArray()
        assertEquals(decision, DataInputStream(ByteArrayInputStream(decisionBytes)).use { TraceeAuthorityProtocol.readDecision(it) })

        val snapshot = TraceeAuthoritySnapshot(ppid = 1, path = "/tmp/a", resolvedPath = "/tmp/a", route = SupervisorRoute.Continue, address = null)
        val snapshotBytes = ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use { out -> TraceeAuthorityProtocol.writeSnapshot(out, snapshot) }
            }.toByteArray()
        val decodedSnapshot = DataInputStream(ByteArrayInputStream(snapshotBytes)).use { TraceeAuthorityProtocol.readSnapshot(it) }
        assertEquals(snapshot.ppid, decodedSnapshot.ppid)
        assertEquals(snapshot.path, decodedSnapshot.path)
        assertEquals(snapshot.resolvedPath, decodedSnapshot.resolvedPath)
        assertEquals(snapshot.route, decodedSnapshot.route)
        assertEquals(snapshot.address, decodedSnapshot.address)

        val effectBytes = ByteArrayOutputStream()
            .also { baos ->
                DataOutputStream(baos).use { out ->
                    TraceeAuthorityProtocol.writeEffect(out, SupervisorReplyEffect.Continue) { error("no fd") }
                }
            }.toByteArray()
        assertEquals(
            SupervisorReplyEffect.Continue,
            DataInputStream(ByteArrayInputStream(effectBytes)).use { input ->
                TraceeAuthorityProtocol.readEffect(input) { error("no fd") }
            },
        )

        assertThrows<IOException> {
            DataInputStream(ByteArrayInputStream(ByteArray(0))).use { TraceeAuthorityProtocol.readRequest(it) }
        }
    }
}
