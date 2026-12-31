@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.portal

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.portal.spi.PortalFilePins
import dev.mazewall.portal.spi.PortalSealedGroupEntry
import dev.mazewall.portal.spi.PortalSealedSpawnerProtocol
import dev.mazewall.portal.spi.PortalSealedSpawnerRequest
import dev.mazewall.portal.spi.PortalSealedSpawnerResponse
import dev.mazewall.portal.spi.PortalSpawnerErrorCode
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalSealedSpawnerProtocolTest {
    @Test
    fun `request and response codecs round-trip all sealed variants and reject corruption`() {
        val pin = PathPin.Pinned(device = 42L, inode = 99L)
        val group =
            PortalSealedGroupEntry(
                groupId = "digest-1",
                modulePath = listOf("/opt/m1.jar"),
                modulePathPins = listOf(pin),
                guestClasspath = listOf("/opt/g1.jar"),
                guestClasspathPins = listOf(pin),
                workerBundle = "/opt/bundle.zip",
                workerBundlePin = pin,
                workingDir = "/tmp",
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = 256,
                maxConcurrency = 2,
                activeProcessorCount = 2,
                cgroupRoot = "/sys/fs/cgroup/mazewall",
                memoryMaxBytes = 134_217_728L,
                cpuQuotaMicros = 50_000L,
                cpuPeriodMicros = 100_000L,
                maxTasks = 64,
                environment = mapOf("MAZEWALL_APPROVED_MARKER" to "ok"),
                extraJvmArgs = listOf("-XX:+UseG1GC"),
                allowScratchFsWrites = false,
                passWorkerGroup = true,
            )
        val requests =
            listOf(
                PortalSealedSpawnerRequest.Seal(100, 100, "/opt/java", pin, "/opt/jdk", 8, listOf(group)),
                PortalSealedSpawnerRequest.SpawnWorker("digest-1", "a".repeat(32), 10_000L, "contract", "${"1".repeat(64)}:${"2".repeat(64)}:${"3".repeat(64)}"),
                PortalSealedSpawnerRequest.TerminateWorker(7L, true),
                PortalSealedSpawnerRequest.WorkerStatus(7L),
                PortalSealedSpawnerRequest.Shutdown,
            )
        requests.forEach { request ->
            val encoded = PortalSealedSpawnerProtocol.encodeRequest(request)
            assertEquals(request, PortalSealedSpawnerProtocol.decodeRequest(encoded))
        }

        val responses =
            listOf(
                PortalSealedSpawnerResponse.Ready(200, 200, 6),
                PortalSealedSpawnerResponse.Spawned(7L, 300, 6),
                PortalSealedSpawnerResponse.Status(alive = false, exitCode = 137),
                PortalSealedSpawnerResponse.Status(alive = true, exitCode = null),
                PortalSealedSpawnerResponse.Ack,
                PortalSealedSpawnerResponse.Error(PortalSpawnerErrorCode.INTEGRITY_FAILURE, "pin changed"),
            )
        responses.forEach { response ->
            val encoded = PortalSealedSpawnerProtocol.encodeResponse(response)
            assertEquals(response, PortalSealedSpawnerProtocol.decodeResponse(encoded))
        }

        assertFailsWith<IOException> { PortalSealedSpawnerProtocol.decodeRequest(ByteArray(0)) }
        val trailing = PortalSealedSpawnerProtocol.encodeRequest(PortalSealedSpawnerRequest.Shutdown) + byteArrayOf(0)
        assertFailsWith<IOException> { PortalSealedSpawnerProtocol.decodeRequest(trailing) }
        val badHeader = PortalSealedSpawnerProtocol.encodeResponse(PortalSealedSpawnerResponse.Ack).also { it[0] = 0x11 }
        assertFailsWith<IOException> { PortalSealedSpawnerProtocol.decodeResponse(badHeader) }
        assertFailsWith<IOException> { PortalSpawnerErrorCode.fromWireId(999) }
    }

    @Test
    fun `PortalFilePins captures regular files verifies match and rejects symlinks or replacement`(
        @TempDir dir: Path,
    ) {
        val file = Files.writeString(dir.resolve("artifact.jar"), "abc")
        val pin = PortalFilePins.capture(file)
        PortalFilePins.verifyUnchanged(file, pin)

        val symlink = Files.createSymbolicLink(dir.resolve("link.jar"), file)
        assertFailsWith<IllegalArgumentException> { PortalFilePins.capture(symlink) }

        val replacement = Files.writeString(dir.resolve("replacement.jar"), "xyz")
        Files.move(replacement, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        assertFailsWith<IllegalStateException> { PortalFilePins.verifyUnchanged(file, pin) }
        assertTrue(pin.inode != PortalFilePins.capture(file).inode || pin.device != PortalFilePins.capture(file).device)
    }

    @Test
    fun `PortalSealedWorkerGroup validates identifiers and classpath`() {
        val group = PortalSealedWorkerGroup(groupId = "svc.v1_a", workerClasspath = "/a.jar")
        assertEquals("svc.v1_a", group.groupId)
        assertFailsWith<IllegalArgumentException> { PortalSealedWorkerGroup(groupId = "../bad", workerClasspath = "/a.jar") }
        assertFailsWith<IllegalArgumentException> { PortalSealedWorkerGroup(groupId = "ok", workerClasspath = "   ") }
        assertFailsWith<IllegalArgumentException> { PortalSealedWorkerGroup(groupId = "ok", workerClasspath = "/a.jar", activeProcessorCount = 0) }
    }
}
