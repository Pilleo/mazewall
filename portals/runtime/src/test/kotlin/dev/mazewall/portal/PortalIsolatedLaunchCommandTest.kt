package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLaunchCommand
import dev.mazewall.portal.internal.PortalIsolatedLaunchRequest
import dev.mazewall.portal.internal.PortalIsolatedLauncherEntry
import dev.mazewall.portal.internal.PortalIsolatedWorkerCredentials
import dev.mazewall.portal.internal.PortalIsolatedWorkerObservation
import dev.mazewall.portal.internal.isolatedLaunchContract
import dev.mazewall.portal.spi.PortalOpenFileLimit
import dev.mazewall.portal.spi.PortalWorkerGeneration
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.time.Duration
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedLaunchCommandTest {
    @Test
    fun `operator definition produces fixed namespace credential and JVM command`() {
        val profile =
            PortalWorkerProfile(
                maxHeapBytes = 67_108_864,
                memoryMaxBytes = 134_217_728,
                cpuLimit = PortalCpuLimit(Duration.ofMillis(50), Duration.ofMillis(100)),
                maxTasks = 64,
                resources = PortalWorkerResourceLimits.of(maxOpenFiles = 128),
            )
        val entry =
            PortalIsolatedLauncherEntry(
                profile = "portal-compute",
                workerArtifact = "d".repeat(64),
                isolationGroup = "digest",
                classpath = listOf(Path.of("/opt/mazewall/runtime.jar"), Path.of("/opt/mazewall/worker.jar")),
                workerBundle = Path.of("/opt/mazewall/digest-worker.zip"),
                maxHeapBytes = 67_108_864,
                workerProfile = profile,
                startupTimeoutMs = 30_000,
            )
        val request =
            PortalIsolatedLaunchRequest(
                profile = entry.profile,
                workerArtifact = entry.workerArtifact,
                isolationGroup = entry.isolationGroup,
                session = "1".repeat(32),
                startupTimeoutMs = 12_345,
                launchContract = isolatedLaunchContract().identity,
                resourceContract = entry.resourceContract.identity,
                generation = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64)),
            )
        val command =
            PortalIsolatedLaunchCommand.build(
                javaPath = Path.of("/opt/jdk-25/bin/java"),
                unsharePath = Path.of("/usr/bin/unshare"),
                setprivPath = Path.of("/usr/bin/setpriv"),
                entry = entry,
                request = request,
                generation = request.generation,
                credentials = PortalIsolatedWorkerCredentials(61_297, 71_297),
                workerEndpoint = Path.of("/run/mazewall/workers/launch-1/worker.sock"),
                launchId = UUID.fromString("12345678-1234-1234-1234-123456789abc"),
            )

        assertEquals("/usr/bin/setpriv", command.first())
        assertEquals(
            listOf("--pdeathsig", "KILL", "--", "/usr/bin/unshare", "--fork", "--pid", "--ipc", "--net", "--mount-proc", "--propagation", "private", "--kill-child", "--"),
            command.drop(1).take(13),
        )
        assertTrue(PortalIsolatedLaunchCommand.DISABLE_DYNAMIC_AGENT_LOADING_FLAG in command)
        assertEquals("/opt/jdk-25/bin/java", command.single { it == "/opt/jdk-25/bin/java" })
        assertEquals("-Xmx67108864", command.single { it.startsWith("-Xmx") })
        assertEquals("61_297".replace("_", ""), command[command.indexOf("--reuid") + 1])
        assertEquals("71_297".replace("_", ""), command[command.indexOf("--regid") + 1])
        assertEquals("128", command[command.indexOf(PortalOpenFileLimit.ARGUMENT) + 1])
        assertEquals("12345678-1234-1234-1234-123456789abc", command[command.indexOf("--isolated-launch-id") + 1])
        assertEquals("12345", command[command.indexOf("--parent-timeout-ms") + 1])
        assertEquals(2, command.windowed(2).count { it == listOf("--pdeathsig", "KILL") })
        assertFalse(command.any { it == "/bin/sh" || it == "-c" })
    }

    @Test
    fun `verifyStatusLines rejects retained capabilities groups bad uid gid and missing nnp`() {
        val creds = PortalIsolatedWorkerCredentials(61_297, 71_297)

        fun statusWith(
            uid: String = "61297\t61297\t61297\t61297",
            gid: String = "71297\t71297\t71297\t71297",
            groups: String = "",
            capInh: String = "0000000000000000",
            capPrm: String = "0000000000000000",
            capEff: String = "0000000000000000",
            capBnd: String = "0000000000000000",
            capAmb: String = "0000000000000000",
            nnp: String = "1",
        ): List<String> =
            listOf(
                "NSpid:\t4242\t1",
                "Uid:\t$uid",
                "Gid:\t$gid",
                "Groups:\t$groups",
                "CapInh:\t$capInh",
                "CapPrm:\t$capPrm",
                "CapEff:\t$capEff",
                "CapBnd:\t$capBnd",
                "CapAmb:\t$capAmb",
                "NoNewPrivs:\t$nnp",
            )

        PortalIsolatedWorkerObservation.verifyStatusLines(statusWith(), 4242L, creds)
        for (bad in listOf(
            statusWith(capInh = "0000000000000001"),
            statusWith(capPrm = "0000000000000001"),
            statusWith(capEff = "0000000000000001"),
            statusWith(capBnd = "0000000000000001"),
            statusWith(capAmb = "0000000000000001"),
            statusWith(nnp = "0"),
            statusWith(groups = "100"),
            statusWith(uid = "61297\t0\t61297\t61297"),
            statusWith(uid = "61297\t61297\t61297"),
            statusWith(gid = "71297\t71297\t0\t71297"),
        )) {
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedWorkerObservation.verifyStatusLines(bad, 4242L, creds)
            }
        }
    }
}
