package io.mazewall.portal

import io.mazewall.portal.internal.PortalIsolatedLaunchCommand
import io.mazewall.portal.internal.PortalIsolatedLaunchRequest
import io.mazewall.portal.internal.PortalIsolatedLauncherEntry
import io.mazewall.portal.internal.PortalIsolatedWorkerCredentials
import io.mazewall.portal.internal.isolatedLaunchContract
import io.mazewall.portal.spi.PortalOpenFileLimit
import io.mazewall.portal.spi.PortalWorkerGeneration
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.time.Duration
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertFalse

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
        assertEquals(listOf("--pdeathsig", "KILL", "--", "/usr/bin/unshare", "--fork", "--pid", "--mount-proc", "--propagation", "private", "--kill-child", "--"), command.drop(1).take(11))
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
}
