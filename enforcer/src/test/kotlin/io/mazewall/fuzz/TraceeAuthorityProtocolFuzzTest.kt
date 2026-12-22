package io.mazewall.fuzz

import com.code_intelligence.jazzer.api.FuzzedDataProvider
import com.code_intelligence.jazzer.junit.FuzzTest
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import io.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect
import io.mazewall.enforcer.internal.supervisor.SupervisorRoute
import io.mazewall.enforcer.internal.supervisor.TraceeAuthorityDecision
import io.mazewall.enforcer.internal.supervisor.TraceeAuthorityProtocol
import io.mazewall.enforcer.internal.supervisor.TraceeAuthoritySnapshot
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.TestFileDescriptors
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
        attemptRead(bytes) { TraceeAuthorityProtocol.readRequest(it) }
        attemptRead(bytes) { TraceeAuthorityProtocol.readSnapshot(it) }
        attemptRead(bytes) { TraceeAuthorityProtocol.readDecision(it) }
        attemptRead(bytes) { TraceeAuthorityProtocol.readEffect(it, stubReceive) }
    }

    private fun attemptRead(
        bytes: ByteArray,
        reader: (DataInputStream) -> Unit,
    ) {
        try {
            DataInputStream(ByteArrayInputStream(bytes)).use(reader)
        } catch (_: IOException) {
            // Expected fail-closed rejection for truncated or malformed frames.
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed rejection for out-of-bounds fields.
        }
    }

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
