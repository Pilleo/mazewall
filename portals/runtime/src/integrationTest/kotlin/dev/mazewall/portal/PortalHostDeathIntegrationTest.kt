package dev.mazewall.portal

import dev.mazewall.portal.internal.Portal
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@EnabledIfEnvironmentVariable(named = "MAZEWALL_QUALIFY_PORTAL_SUPERVISOR", matches = "1")
class PortalHostDeathIntegrationTest {
    @org.junit.jupiter.api.io.TempDir lateinit var directory: Path

    @ParameterizedTest
    @EnumSource(PortalHostDeathCase::class)
    internal fun `owned systemd unit retires exact Portal worker after host exit`(scenario: PortalHostDeathCase) {
        val unit = "mazewall-portal-${UUID.randomUUID()}.service"
        val log = directory.resolve("host.log")
        val workerClasspath = System.getProperty("dev.mazewall.portal.worker.classpath")
        val fixtureClasspath = Path.of(
            PortalHostDeathFixture::class.java.protectionDomain.codeSource.location
            .toURI(),
        )
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val qualifiedProperties = mapOf("Type" to "exec", "ExitType" to "main", "KillMode" to "control-group", "TimeoutStopUSec" to "5s", "Restart" to "no")
        val properties = qualifiedProperties.map { (key, value) -> "--property=${if (key == "TimeoutStopUSec") "TimeoutStopSec" else key}=$value" }
        val run = ProcessBuilder(
            listOf("systemd-run", "--user", "--wait", "--pipe", "--unit=$unit") +
                properties +
                listOf(
                "--",
                    java,
                    "--enable-native-access=ALL-UNNAMED",
                    "-Xmx128m",
                    "-cp",
                    "$fixtureClasspath${File.pathSeparator}$workerClasspath",
                "-Ddev.mazewall.portal.worker.classpath=$workerClasspath",
                    PortalHostDeathFixture::class.java.name,
                    scenario.name,
                    directory.toString(),
            ),
        ).redirectErrorStream(true).redirectOutput(log.toFile()).start()

        var observed = false
        try {
            val acquired = awaitArmed(scenario, run, log)
            val host = acquired.getValue("HOST_STARTED")
            val worker = acquired.getValue("WORKER_ACQUIRED")
            assertEquals(worker, acquired.getValue("CASE_ARMED"))
            if (scenario == PortalHostDeathCase.LINGERING_THREAD) assertEquals(worker, acquired.getValue("GUEST_ARMED"))
            val active = unitProperties(unit)
            qualifiedProperties.forEach { (key, value) -> assertEquals(value, active[key], key) }
            assertEquals(host.pid.toString(), active["MainPID"])
            val group = active.getValue("ControlGroup")
            assertTrue(group.endsWith("/$unit"))
            assertDistinctOwnedIdentities(host, worker, group)
            if (scenario == PortalHostDeathCase.GRACEFUL) {
                run.outputStream.write(1)
                run.outputStream.flush()
            } else {
                // This targets the main process of the verified transient unit owned by the test.
                unitCommand("kill", "--kill-whom=main", "--signal=KILL", unit)
            }
            awaitCondition(Duration.ofSeconds(5), "physical host exit from $scenario") { procGone(host) }
            val hostEndedAt = System.nanoTime()
            println("HOST_DEATH_OBSERVED $scenario $host")
            awaitCondition(Duration.ofSeconds(10), "physical worker exit from $scenario") { procGone(worker) }
            val workerRetirementMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - hostEndedAt)
            val cgroup = Path.of("/sys/fs/cgroup", group.removePrefix("/"))
            awaitCondition(Duration.ofSeconds(5), "removal of the empty owned cgroup from $scenario") { Files.notExists(cgroup) }
            println("WORKER_DEATH_OBSERVED $scenario $worker after ${workerRetirementMs}ms")
            observed = true
            assertTrue(run.waitFor(5, TimeUnit.SECONDS))
            if (scenario == PortalHostDeathCase.GRACEFUL) {
                assertEquals(0, run.exitValue(), Files.readString(log))
            } else {
                assertEquals("2", unitProperties(unit)["ExecMainCode"], Files.readString(log))
                assertEquals("9", unitProperties(unit)["ExecMainStatus"], Files.readString(log))
            }
        } finally {
            if (!observed) {
                println("RESCUE_REQUIRED $scenario $unit")
                unitCommand("stop", unit)
            }
            run.destroy()
            assertTrue(run.waitFor(5, TimeUnit.SECONDS), "systemd-run client did not exit")
            unitCommand("reset-failed", unit, allowMissing = true)
        }
    }

    private fun awaitArmed(
        scenario: PortalHostDeathCase,
        run: Process,
        log: Path,
    ): Map<String, PortalHostDeathIdentity> {
        var events = emptyMap<String, PortalHostDeathIdentity>()
        val required = setOf("HOST_STARTED", "WORKER_ACQUIRED", "CASE_ARMED") + if (scenario == PortalHostDeathCase.LINGERING_THREAD) setOf("GUEST_ARMED") else emptySet()
        awaitCondition(Duration.ofSeconds(15), "owned startup/barrier for $scenario") {
            check(Files.size(log) <= 64 * 1024) { "oversized supervisor fixture output" }
            val output = Files.readString(log)
            check(run.isAlive) { output }
            events = output
                .substringBeforeLast('\n', "")
                .lineSequence()
                .mapNotNull { line ->
                val fields = line.split(' ')
                if (fields.first() !in required) return@mapNotNull null
                require(fields.size == 3) { "invalid supervisor event: $line" }
                fields[0] to PortalHostDeathIdentity(fields[1].toLong(), Instant.parse(fields[2]))
            }.toList()
                .also { check(it.distinctBy(Pair<String, PortalHostDeathIdentity>::first).size == it.size) }
                .toMap()
            events.keys == required
        }
        return events
    }

    private fun assertDistinctOwnedIdentities(
        host: PortalHostDeathIdentity,
        worker: PortalHostDeathIdentity,
        group: String,
    ) {
        assertFalse(host.pid == worker.pid)
        for (identity in listOf(host, worker)) {
            assertEquals(identity, PortalHostDeathIdentity.of(ProcessHandle.of(identity.pid).orElseThrow()))
            assertTrue("0::$group" in Files.readAllLines(Path.of("/proc/${identity.pid}/cgroup")))
        }
    }

    private fun unitProperties(unit: String): Map<String, String> =
        unitCommand("show", unit)
        .lineSequence()
        .filter { '=' in it }
        .associate { it.substringBefore('=') to it.substringAfter('=') }

    private fun unitCommand(
        vararg arguments: String,
        allowMissing: Boolean = false,
    ): String {
        val file = Files.createTempFile(directory, "systemctl-", ".log")
        val command = ProcessBuilder(listOf("systemctl", "--user") + arguments).redirectErrorStream(true).redirectOutput(file.toFile()).start()
        if (!command.waitFor(10, TimeUnit.SECONDS)) {
            command.destroyForcibly()
            assertTrue(command.waitFor(5, TimeUnit.SECONDS))
            error("timed out waiting for systemctl ${arguments.first()}")
        }
        val output = Files.readString(file)
        if (!allowMissing) assertEquals(0, command.exitValue(), output)
        return output
    }

    private fun procGone(identity: PortalHostDeathIdentity): Boolean = Files.notExists(Path.of("/proc/${identity.pid}"))
}
