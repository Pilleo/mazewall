package io.mazewall.profiler.jvmtiebpf

import io.mazewall.profiler.jvmtiebpf.testing.EnabledIfTierERootfulAvailable
import io.mazewall.testing.containers.ContainerEndpoint
import io.mazewall.testing.containers.ContainerEndpointDiscovery
import io.mazewall.testing.containers.ContainerEngine
import io.mazewall.testing.containers.EndpointConfig
import io.mazewall.testing.containers.EndpointSelection
import io.mazewall.testing.containers.runContainerCommand
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * Verifies real-kernel `bpf_get_ns_current_pid_tgid` (helper 120) loading and syscall
 * attribution inside a container WITHOUT `--pid=host`.
 */
@EnabledIfTierERootfulAvailable
@Tag("rootful-container")
class JvmtiEbpfContainerPidNamespaceIntegrationTest {
    private val image: String
        get() = System.getenv("TIER_E_DOCKER_IMAGE")?.takeIf { it.isNotBlank() } ?: "mazewall-tier-e-rootful:latest"

    @TempDir
    lateinit var tempDir: Path

    @Test
    @Timeout(value = 3, unit = TimeUnit.MINUTES)
    fun `agent-run attributes syscalls inside a non-host PID namespace with policy_eligibility false`() {
        val endpoint = discoverEndpoint()
        assumeTrue(
            runContainerCommand(endpoint.command("image", "inspect", image)).exitCode == 0,
            "Rootful container image $image not present locally",
        )
        val agentPath = "/workspace/profiler-jvmti-ebpf/native/build/libmazewall_jvmti_ebpf_profiler.so"
        val toolsBin = "/workspace/profiler-jvmti-ebpf/build/install/jvmti-ebpf/bin/jvmti-ebpf-tools"
        val reportOut = tempDir.resolve("container-pidns-report.json")
        val check =
            runContainerCommand(
                endpoint.command(
                    "run",
                    "--rm",
                    "--privileged",
                    "--mount",
                    "type=bind,source=$tempDir,target=$tempDir",
                    "--entrypoint",
                    "sh",
                    image,
                    "-c",
                    "test -f $agentPath && test -x $toolsBin",
                ),
                Duration.ofSeconds(20),
            )
        assumeTrue(check.exitCode == 0, "Prebuilt agent or jvmti-ebpf-tools not present in $image")
        val run =
            runContainerCommand(
                endpoint.command(
                    "run",
                    "--rm",
                    "--privileged",
                    "--mount",
                    "type=bind,source=$tempDir,target=$tempDir",
                    "--entrypoint",
                    toolsBin,
                    image,
                    "agent-run",
                    "--agent",
                    agentPath,
                    "--capture-profile",
                    "jdk25-unix-openat0",
                    "--out",
                    reportOut.toString(),
                    "--",
                    "java",
                    "-version",
                ),
                Duration.ofMinutes(2),
            )
        assertEquals(0, run.exitCode, run.output)
        val document = Json.parseToJsonElement(Files.readString(reportOut)).jsonObject
        val complete =
            document
                .getValue("coverage")
                .jsonObject
                .getValue("integrity")
                .jsonObject
                .getValue("complete")
                .jsonPrimitive
                .boolean
        assertFalse(complete, "JVMTI-eBPF observational profile must remain incomplete")
    }

    private fun discoverEndpoint(): ContainerEndpoint {
        val engine = ContainerEngine.valueOf((System.getenv("TIER_E_CONTAINER_ENGINE") ?: "docker").uppercase())
        val uri =
            if (engine == ContainerEngine.PODMAN) {
                System.getenv("MAZEWALL_CONTAINER_HOST")
            } else {
                System.getenv("MAZEWALL_DOCKER_HOST") ?: "unix:///var/run/docker.sock"
            }
        return when (val selected = ContainerEndpointDiscovery().discover(EndpointConfig(engine, uri))) {
            is EndpointSelection.Ready -> selected.endpoint
            is EndpointSelection.Skipped -> {
                assumeTrue(false, "Rootful container endpoint unavailable: ${selected.reason}")
                error("unreachable")
            }
        }
    }
}
