package io.mazewall.portal

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.ProcessLockdown
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.internal.BrokerRegistries
import io.mazewall.portal.internal.BrokerSpawnContext
import io.mazewall.portal.internal.BrokerSpawnState
import io.mazewall.portal.internal.PortalBrokerPolicy
import io.mazewall.portal.internal.PortalIsolatedLaunchCommand
import io.mazewall.portal.internal.PortalIsolatedLaunchRequest
import io.mazewall.portal.internal.PortalIsolatedLauncherEntry
import io.mazewall.portal.internal.PortalIsolatedWorkerCredentials
import io.mazewall.portal.internal.RealPortalCgroupController
import io.mazewall.portal.internal.StartupHandshake
import io.mazewall.portal.internal.StartupRetirement
import io.mazewall.portal.internal.WorkerLaunchPreparer
import io.mazewall.portal.internal.WorkerSlot
import io.mazewall.portal.internal.isolatedLaunchContract
import io.mazewall.portal.internal.spawnWorkerFlow
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalGenerationCaptures
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalWorkerGeneration
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import java.util.Collections
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.logging.Logger
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@OptIn(MazewallExperimental::class)
class PortalUnderProcessLockdownIntegrationTest {
    @Test
    fun `sealed spawner launches and replaces FD-3 workers after MAZEWALL_STRICT host lockdown`() {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val workerClasspath = System.getProperty("io.mazewall.portal.worker.classpath")
        assumeTrue(!workerClasspath.isNullOrBlank(), "io.mazewall.portal.worker.classpath is required")
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val process =
            ProcessBuilder(
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-Dio.mazewall.portal.worker.classpath=$workerClasspath",
                "-cp",
                System.getProperty("java.class.path"),
                PortalLockdownSpawnerProbeMain::class.java.name,
            ).redirectErrorStream(true).start()
        val output = process.inputStream.use { it.readAllBytes().toString(Charsets.UTF_8) }
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "Lockdown probe JVM timed out:\n$output")
        assertEquals(0, process.exitValue(), "Lockdown probe JVM failed:\n$output")
        assertTrue(output.contains("LOCKDOWN_PORTAL_OK"), output)
    }

    @Test
    fun `isolated launch command includes hardened JVM flags and private tmpfs over tmp`() {
        val entry =
            PortalIsolatedLauncherEntry(
                profile = "portal-compute",
                workerArtifact = "d".repeat(64),
                isolationGroup = "digest",
                classpath = listOf(Path.of("/opt/mazewall/runtime.jar"), Path.of("/opt/mazewall/worker.jar")),
                workerBundle = Path.of("/opt/mazewall/digest-worker.zip"),
                maxHeapBytes = 67_108_864,
                workerProfile = PortalWorkerProfile(),
                startupTimeoutMs = 30_000,
            )
        val request =
            PortalIsolatedLaunchRequest(
                profile = entry.profile,
                workerArtifact = entry.workerArtifact,
                isolationGroup = entry.isolationGroup,
                session = "1".repeat(32),
                startupTimeoutMs = 15_000,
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
                options = PortalIsolatedLaunchCommand.Options(bwrapPath = Path.of("/usr/bin/bwrap")),
            )
        assertTrue("-XX:-UsePerfData" in command, command.toString())
        assertTrue("-XX:-UseContainerSupport" in command, command.toString())
        assertTrue("-XX:+DisableAttachMechanism" in command, command.toString())
        assertTrue(command.containsAll(listOf("--as-pid-1", "--perms", "0555", "--tmpfs", "/tmp")), command.toString())
        assertFalse(command.any { it == "/bin/sh" || it == "-c" }, command.toString())
    }
}

@OptIn(MazewallExperimental::class)
internal object PortalLockdownSpawnerProbeMain {
    private const val GROUP_ID = "lockdown-echo"

    @JvmStatic
    fun main(args: Array<String>) {
        val workerClasspath = requireNotNull(System.getProperty("io.mazewall.portal.worker.classpath"))
        val spawner =
            PortalSealedSpawner
                .builder()
                .registerGroup(
                    PortalSealedWorkerGroup(
                        groupId = GROUP_ID,
                        workerClasspath = workerClasspath,
                    ),
                ).open()
        spawner.use {
            val installation = ProcessLockdown.install(ProcessLockdown.Preset.MAZEWALL_STRICT, RuntimeProfile.HOTSPOT_JIT)
            check(installation.filterDepth >= 1) { "Expected active MAZEWALL_STRICT filter depth >= 1" }
            val hostStatus = Files.readAllLines(Path.of("/proc/self/status"))
            check(hostStatus.any { it.startsWith("Seccomp:") && it.endsWith("2") }) { "Host Seccomp mode != 2" }
            check(hostStatus.any { it.startsWith("NoNewPrivs:") && it.endsWith("1") }) { "Host NoNewPrivs != 1" }
            val directRefused =
                try {
                    ContainmentChildLaunch.requireUnfiltered("Portal worker")
                    false
                } catch (_: ContainmentChildLaunch.Refused) {
                    true
                }
            check(directRefused) { "Expected direct unfiltered portal worker spawn to be refused post-lockdown" }

            val context = buildSpawnContext(workerClasspath, spawner)
            val state = buildSpawnState()
            val first = spawnWorkerFlow(context, state, Deadline.afterMillis(30_000)) { true }.slot
            val firstPid = first.process.workerPid
            try {
                verifyEcho(first, "first-under-lockdown")
                verifyWorkerContainment(firstPid)
                first.process.terminate()
                check(first.process.awaitExit(10, TimeUnit.SECONDS)) { "First worker did not exit after crash" }
            } finally {
                retireSlot(first)
            }

            val replacement = spawnWorkerFlow(context, state, Deadline.afterMillis(30_000)) { true }.slot
            val replacementPid = replacement.process.workerPid
            try {
                assertNotEquals(firstPid, replacementPid, "Expected a fresh replacement worker PID")
                verifyEcho(replacement, "replacement-under-lockdown")
                verifyWorkerContainment(replacementPid)
            } finally {
                retireSlot(replacement)
            }
            println("LOCKDOWN_PORTAL_OK firstPid=$firstPid replacementPid=$replacementPid")
            System.out.flush()
        }
    }

    private fun buildSpawnContext(
        workerClasspath: String,
        spawner: PortalSealedSpawner,
    ): BrokerSpawnContext {
        val limits = PortalRuntimeLimits(workers = 1, startupTimeout = java.time.Duration.ofMillis(30_000L))
        val workerProfile = PortalWorkerProfile()
        val launchProfile = PortalLaunchProfile.strict()
        val launchContract = launchProfile.contract()
        val registries =
            BrokerRegistries(
                idle = ArrayBlockingQueue(1),
                trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
                acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
                lifecycleGate = Any(),
            )
        val logger = Logger.getLogger(PortalLockdownSpawnerProbeMain::class.java.name)
        val handshake =
            StartupHandshake(
                workerProfile = workerProfile,
                launchContract = launchContract,
                limits = limits,
                sockets = RealSocketManager,
                acceptedHandoffs = registries.acceptedHandoffs,
                retireHandoff = {},
            )
        val preparer =
            WorkerLaunchPreparer(
                workerClasspath = workerClasspath,
                workerLaunch = null,
                workerProfile = workerProfile,
                launchProfile = launchProfile,
                limits = limits,
                generationCaptures = PortalGenerationCaptures(),
                launcher = RealProcessLauncher,
                sealedSpawner = spawner,
            )
        return BrokerSpawnContext(
            limits = limits,
            sockets = RealSocketManager,
            policy = PortalBrokerPolicy(),
            launchProfile = launchProfile,
            workerProfile = workerProfile,
            cgroupRoot = null,
            cgroupController = RealPortalCgroupController,
            preparer = preparer,
            handshake = handshake,
            retirement = StartupRetirement(RealSocketManager, RealPortalCgroupController, logger),
        )
    }

    private fun buildSpawnState(): BrokerSpawnState =
        BrokerSpawnState(
            registries =
                BrokerRegistries(
                    idle = ArrayBlockingQueue(1),
                    trackedSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                    provisionalSlots = Collections.newSetFromMap(ConcurrentHashMap()),
                    provisionalAttempts = Collections.newSetFromMap(ConcurrentHashMap()),
                    acceptedHandoffs = Collections.newSetFromMap(ConcurrentHashMap()),
                    lifecycleGate = Any(),
                ),
            spawned = AtomicInteger(0),
            logger = Logger.getLogger(PortalLockdownSpawnerProbeMain::class.java.name),
            onGeneration = {},
            onFailedLifecycle = {},
        )

    private fun verifyEcho(
        slot: WorkerSlot,
        message: String,
    ) {
        val bytes = message.toByteArray(Charsets.UTF_8)
        slot.channel.send(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, bytes, 0), Deadline.afterMillis(10_000))
        val reply = slot.channel.receiveReply(Deadline.afterMillis(10_000))
        assertEquals(PortalKind.Response, reply.kind)
        assertEquals(1, reply.requestId)
        assertEquals(message, reply.payload.copyToByteArray().toString(Charsets.UTF_8))
    }

    private fun verifyWorkerContainment(workerPid: Long) {
        val status = Files.readAllLines(Path.of("/proc/$workerPid/status"))
        check(status.any { it.startsWith("NoNewPrivs:") && it.endsWith("1") }) { "Worker NoNewPrivs != 1" }
        check(status.any { it.startsWith("Seccomp:") && it.endsWith("2") }) { "Worker Seccomp != 2" }
        check(status.any { it.startsWith("Seccomp_filters:") && it.substringAfter(':').trim().toInt() >= 1 }) {
            "Worker Seccomp_filters < 1"
        }
    }

    private fun retireSlot(slot: WorkerSlot) {
        slot.channel.retire()
        slot.process.terminate()
        slot.process.awaitExit(5, TimeUnit.SECONDS)
    }
}
