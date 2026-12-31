package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ArgSegment
import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Path

@OptIn(MazewallExperimental::class)
internal class SealedSpawnerProtocolTest {
    @Test
    fun `round trips SealCatalog Spawn Signal Shutdown and all response variants`() {
        val entry =
            WireCatalogEntry(
                entryId = "worker-tool",
                executable = "/usr/bin/echo",
                executableIdentity = FileIdentity(device = 42L, inode = 9001L),
                extraExecutables = mapOf("/usr/bin/true" to FileIdentity(device = 42L, inode = 9002L)),
                segments =
                    listOf(
                        ArgSegment.Literal("--run"),
                        ArgSegment.Slot(ArgSlot.EnumChoice("mode", setOf("a", "b"))),
                        ArgSegment.Slot(ArgSlot.BoundedInt("n", 1, 10)),
                        ArgSegment.Slot(ArgSlot.Token("tag", "^[a-z]+$", 16)),
                        ArgSegment.Slot(ArgSlot.ScopedPath("file", Path.of("/tmp"), writable = true)),
                    ),
                workingDir = "/tmp",
                readOnlyPaths = listOf("/etc"),
                readWritePaths = listOf("/tmp"),
                environment = mapOf("PATH" to "/usr/bin:/bin", "HOME" to "/nonexistent"),
                includeSystemLibraries = true,
                procAccess = ProcAccess.BASIC_SYSINFO,
                networkPolicy = ProcessNetworkPolicy.AllowTcpConnect(setOf(443, 8443)),
                stdinRedirect = RedirectWireKind.PIPE,
                stdoutRedirect = RedirectWireKind.PIPE,
                stderrRedirect = RedirectWireKind.DISCARD,
                redirectErrorStream = false,
                maxDurationMillis = 30_000L,
                denyChildProcessFork = true,
            )
        val requests =
            listOf(
                SealedSpawnerRequest.SealCatalog(100, 100, 8, "/tmp/canary", listOf(entry)),
                SealedSpawnerRequest.Spawn("worker-tool", mapOf("mode" to "a", "n" to "5")),
                SealedSpawnerRequest.Signal(handleId = 77L, force = true),
                SealedSpawnerRequest.Shutdown,
            )
        for (req in requests) {
            val encoded = SealedSpawnerProtocol.encodeRequest(req)
            assertEquals(req, SealedSpawnerProtocol.decodeRequest(encoded))
        }

        val responses =
            listOf(
                SealedSpawnerResponse.Ready(helperPid = 200, helperPgid = 200, landlockAbi = 8),
                SealedSpawnerResponse.SpawnOk(handleId = 1L, childPid = 300, fdMask = SealedSpawnerProtocol.FD_MASK_STDOUT or SealedSpawnerProtocol.FD_MASK_EXIT),
                SealedSpawnerResponse.Ack,
                SealedSpawnerResponse.Error(SpawnerErrorCode.CAPACITY_EXCEEDED, "full"),
            )
        for (resp in responses) {
            val encoded = SealedSpawnerProtocol.encodeResponse(resp)
            assertEquals(resp, SealedSpawnerProtocol.decodeResponse(encoded))
        }
    }

    @Test
    fun `rejects malformed truncated trailing magic and version headers`() {
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(ByteArray(0)) }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(ByteArray(SealedSpawnerProtocol.MAX_PACKET_BYTES + 1)) }

        val valid = SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Shutdown)
        val badMagic = valid.copyOf().also { it[0] = 0 }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(badMagic) }

        val badVersion = valid.copyOf().also { ByteBuffer.wrap(it).putInt(4, 99) }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(badVersion) }

        val truncated = valid.copyOf(valid.size - 1)
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(truncated) }

        val trailing = valid + byteArrayOf(1)
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(trailing) }

        val unknownOpcode = valid.copyOf().also { it[8] = 99 }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(unknownOpcode) }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeResponse(unknownOpcode) }
        assertTrue(SpawnerErrorCode.fromWireId(1) == SpawnerErrorCode.INVALID_STATE)
        assertThrows<IOException> { SpawnerErrorCode.fromWireId(999) }
    }

    @Test
    fun `rejects invalid UTF-8 bytes in wire strings`() {
        val valid = SealedSpawnerProtocol.encodeRequest(SealedSpawnerRequest.Spawn("ab", emptyMap()))
        val corrupted = valid.copyOf().also { bytes ->
            // Spawn payload starts at offset 9: int len=2, then 2 UTF-8 bytes ('a', 'b').
            bytes[13] = 0xC3.toByte()
            bytes[14] = 0x28.toByte()
        }
        assertThrows<IOException> { SealedSpawnerProtocol.decodeRequest(corrupted) }
    }
}
