package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.profiler.jvmtiebpf.testing.EnabledIfTierERootfulAvailable
import dev.mazewall.testing.conformance.CanonicalScenarioCatalog
import dev.mazewall.testing.containers.ContainerEndpoint
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import dev.mazewall.testing.containers.runContainerCommand
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Verifies real-kernel `bpf_get_ns_current_pid_tgid` (helper 120) loading and syscall
 * attribution inside a container WITHOUT `--pid=host`.
 */
@EnabledIfTierERootfulAvailable
@Tag("rootful-container")
@Tag("conformance:jvmti_ebpf")
class JvmtiEbpfContainerPidNamespaceIntegrationTest {
    private val image: String
        get() = System.getenv("TIER_E_DOCKER_IMAGE")?.takeIf { it.isNotBlank() } ?: "mazewall-tier-e-rootful:latest"

    @TempDir
    lateinit var tempDir: Path

    @Test
    @Timeout(value = 3, unit = TimeUnit.MINUTES)
    fun `agent-run attributes real file opens inside a non-host PID namespace with policy_eligibility false`() {
        runAndAssertAttribution(captureProfile = null)
    }

    @Test
    @Timeout(value = 3, unit = TimeUnit.MINUTES)
    fun `agent-run narrowed jdk25-unix-openat0 profile attributes opens inside a non-host PID namespace`() {
        runAndAssertAttribution(captureProfile = "jdk25-unix-openat0")
    }

    private fun runAndAssertAttribution(captureProfile: String?) {
        val endpoint = discoverEndpoint()
        assumeTrue(
            runContainerCommand(endpoint.command("image", "inspect", image)).exitCode == 0,
            "Rootful container image $image not present locally",
        )
        // Project dir is the Gradle test working directory; the artifacts are the host checkout's own build outputs.
        val project = Path.of("").toAbsolutePath()
        val agent = project.resolve("native/build/libmazewall_jvmti_ebpf_profiler.so")
        val installed = project.resolve("build/install/jvmti-ebpf-daemon")
        assumeTrue(Files.isRegularFile(agent), "Native agent not built: $agent")
        assumeTrue(Files.isExecutable(installed.resolve("bin/jvmti-ebpf-tools")), "jvmti-ebpf-tools not installed: $installed")
        val workloadJar = resolveWorkloadJar()
        assumeTrue(workloadJar != null && Files.isRegularFile(workloadJar), "conformanceWorkloadJar not supplied")
        val resolvedWorkloadJar = checkNotNull(workloadJar)
        val appDir = Files.createDirectories(tempDir.resolve("app")).toRealPath()
        val data = Files.writeString(appDir.resolve("pidns-workload.txt"), "pidns").toRealPath()
        val report = tempDir.resolve("container-pidns-report.json")
        val profileArgs = captureProfile?.let { listOf("--capture-profile", it) }.orEmpty()
        val expectedMethod = if (captureProfile == null) "readAllowed" else "readViaOpenat"
        // `--privileged` only: deliberately NO `--pid=host`, so the tracee runs in a child PID namespace and the
        // collector must attribute through bpf_get_ns_current_pid_tgid (helper 120). Root-owned outputs are
        // re-opened to the host user so JUnit can read and delete them.
        val script =
            "echo NS=\$(readlink /proc/self/ns/pid); " +
                "/installed/bin/jvmti-ebpf-tools agent-run --agent /agent/libmazewall_jvmti_ebpf_profiler.so " +
                "\"\$@\" --classpath \"\$WORKLOAD\" --out \"\$REPORT\" -- " +
                "java -cp \"\$WORKLOAD\" ${CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS} core \"\$DATA\" \"\$APP\"; rc=\$?; " +
                "chmod -R a+rwX \"\$TMP\"; echo RC=\$rc; exit \$rc"
        val run =
            runContainerCommand(
                endpoint.command(
                    "run",
                    "--rm",
                    "--privileged",
                    "--mount",
                    "type=bind,source=$agent,target=/agent/libmazewall_jvmti_ebpf_profiler.so,readonly",
                    "--mount",
                    "type=bind,source=$installed,target=/installed,readonly",
                    "--mount",
                    "type=bind,source=$resolvedWorkloadJar,target=$resolvedWorkloadJar,readonly",
                    "--mount",
                    "type=bind,source=$tempDir,target=$tempDir",
                    "--env",
                    "WORKLOAD=$resolvedWorkloadJar",
                    "--env",
                    "REPORT=$report",
                    "--env",
                    "DATA=$data",
                    "--env",
                    "APP=$appDir",
                    "--env",
                    "TMP=$tempDir",
                    "--entrypoint",
                    "sh",
                    image,
                    "-c",
                    script,
                    "sh",
                    *profileArgs.toTypedArray(),
                ),
                Duration.ofMinutes(2),
            )
        assertEquals(0, run.exitCode, run.output)
        assertContainerPidNamespaceIsNotInitial(run.output)
        val document = Json.parseToJsonElement(Files.readString(report)).jsonObject
        val integrity =
            document
                .getValue("coverage")
                .jsonObject
                .getValue("integrity")
                .jsonObject
        assertFalse(integrity.getValue("complete").jsonPrimitive.boolean, "JVMTI-eBPF observational profile must remain incomplete")
        assertAttributedOpen(document.getValue("behavior").jsonObject, data, expectedMethod, expectResolvedPath = captureProfile == null)
    }

    private fun assertContainerPidNamespaceIsNotInitial(output: String) {
        val namespace =
            output
                .lineSequence()
                .firstOrNull { it.startsWith("NS=") }
                ?.removePrefix("NS=")
                ?.trim()
        assertTrue(namespace != null && namespace.startsWith("pid:["), "container PID namespace not reported: $output")
        assertNotEquals(INITIAL_PID_NAMESPACE, namespace, "container must not run in the initial PID namespace")
        assertNotEquals(Files.readSymbolicLink(Path.of("/proc/self/ns/pid")).toString(), namespace, "container shares the test PID namespace")
    }

    private fun assertAttributedOpen(
        behavior: JsonObject,
        data: Path,
        expectedMethod: String,
        expectResolvedPath: Boolean,
    ) {
        assertTrue(behavior.getValue("syscalls").jsonArray.any { it.jsonPrimitive.content == "OPENAT" }, "no OPENAT observed")
        if (expectResolvedPath) {
            assertTrue(
                behavior.getValue("opens").jsonArray.any { it.jsonPrimitive.content == data.toString() },
                "workload open of $data not observed",
            )
        }
        val attributed =
            behavior.getValue("stackProfile").jsonArray.map { it.jsonObject }.filter { event ->
                event.getValue("syscall").jsonPrimitive.content == "OPENAT" &&
                    event.getValue("stackTrace").jsonArray.any { frame ->
                        val fields = frame.jsonObject
                        fields["className"]?.jsonPrimitive?.content == CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS &&
                            fields["methodName"]?.jsonPrimitive?.content == expectedMethod
                    }
            }
        assertTrue(attributed.isNotEmpty(), "no OPENAT stack attributed to ${CanonicalScenarioCatalog.WORKLOAD_MAIN_CLASS}#$expectedMethod across the PID namespace")
    }

    private fun resolveWorkloadJar(): Path? =
        System
            .getProperty("mazewall.conformance.workloadJar")
            ?.takeIf { it.isNotBlank() }
            ?.let(Path::of)
            ?.takeIf(Files::isRegularFile)

    private fun env(
        name: String,
        default: String,
    ): String = System.getenv(name)?.takeIf { it.isNotBlank() } ?: default

    private fun discoverEndpoint(): ContainerEndpoint {
        // Gradle forwards unset variables as empty strings, so blank must mean "default".
        val engine = ContainerEngine.valueOf(env("TIER_E_CONTAINER_ENGINE", "docker").uppercase(Locale.ROOT))
        val uri =
            if (engine == ContainerEngine.PODMAN) {
                System.getenv("MAZEWALL_CONTAINER_HOST")?.takeIf { it.isNotBlank() }
            } else {
                env("MAZEWALL_DOCKER_HOST", "unix:///var/run/docker.sock")
            }
        return when (val selected = ContainerEndpointDiscovery().discover(EndpointConfig(engine, uri))) {
            is EndpointSelection.Ready -> selected.endpoint
            is EndpointSelection.Skipped -> {
                assumeTrue(false, "Rootful container endpoint unavailable: ${selected.reason}")
                error("unreachable")
            }
        }
    }

    private companion object {
        const val INITIAL_PID_NAMESPACE = "pid:[4026531836]"
    }
}
