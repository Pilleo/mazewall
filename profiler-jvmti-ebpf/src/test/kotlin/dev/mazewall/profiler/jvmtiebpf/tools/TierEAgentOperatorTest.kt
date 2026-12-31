@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf.tools

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import dev.mazewall.profiler.api.EbpfCapability
import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.jvmtiebpf.agent.AgentCollection
import dev.mazewall.profiler.jvmtiebpf.agent.AgentCollector
import dev.mazewall.profiler.jvmtiebpf.agent.AgentEvent
import dev.mazewall.profiler.jvmtiebpf.agent.AgentFrame
import dev.mazewall.profiler.jvmtiebpf.agent.AgentProfiler
import dev.mazewall.profiler.jvmtiebpf.agent.AgentWorkload
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class TierEAgentOperatorTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `argument uses the existing full-stream contract`() {
        assertEquals(
            "-agentpath:/opt/libmazewall_jvmti_ebpf_profiler.so=session=4d5a,session-bound-definitions,definitions=/opt/definitions.mzse,mode=full-stream",
            AgentProfiler.agentPathArgument(Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"), Path.of("/opt/definitions.mzse")),
        )
    }

    @Test
    fun `relative comma or percent paths are refused`() {
        val agent = Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so")
        assertThrows(IllegalArgumentException::class.java) {
            AgentProfiler.agentPathArgument(agent, Path.of("definitions.mzse"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AgentProfiler.run(agent, Path.of("/opt/def,initions.mzse"), listOf("java"), { error("started") }, { error("collector") }, { 1 })
        }
    }

    @Test
    fun `run attaches until the workload exits`() {
        val workload = FakeWorkload()
        val collector = FakeCollector()
        var started: List<String>? = null
        val outcome =
            AgentProfiler.run(
                Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                Path.of("/opt/definitions.mzse"),
                listOf("java", "-version"),
                start = { command ->
                    started = command
                    workload
                },
                openCollector = { collector },
                markerOffset = { 0x120 },
            )
        assertEquals(0, outcome.exitCode)
        assertEquals(7, outcome.collection.resolvedSyscalls)
        assertEquals(
            1,
            outcome.collection.events
                .single()
                .syscallNumber,
        )
        assertEquals("java", started?.first())
        assertEquals(listOf("attach", "poll", "poll", "finish", "close"), collector.events)
    }

    @Test
    fun `attach failure destroys the workload`() {
        val workload = FakeWorkload()
        assertThrows(IllegalStateException::class.java) {
            AgentProfiler.run(
                Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                Path.of("/opt/definitions.mzse"),
                listOf("java", "-version"),
                start = { workload },
                openCollector = { FailingCollector() },
                markerOffset = { 0x120 },
            )
        }
        assertTrue(workload.destroyed)
    }

    @Test
    fun `collector authority accepts only an initial-namespace probe`() {
        assertDoesNotThrow { AgentProfiler.requireCollectorAuthority(EbpfLoad.Available) }
        val nested =
            assertThrows(IllegalArgumentException::class.java) {
                AgentProfiler.requireCollectorAuthority(EbpfLoad.UserNamespaceRoot)
            }
        assertTrue(nested.message!!.contains("user namespace"))
        val denied =
            assertThrows(IllegalArgumentException::class.java) {
                AgentProfiler.requireCollectorAuthority(EbpfLoad.Denied("missing CAP_BPF"))
            }
        assertTrue(denied.message!!.contains("missing CAP_BPF"))
    }

    @Test
    fun `live run refuses before launch when tracing eBPF is unavailable`() {
        assumeTrue(EbpfCapability.probe() != EbpfLoad.Available)
        val agent = Files.writeString(directory.resolve("agent.so"), "not-elf")
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                AgentProfiler.runLive(agent, directory.resolve("definitions.mzse"), listOf("java", "-version"))
            }
        assertTrue(failure.message!!.contains("cannot load tracing eBPF"))
        assertFalse(Files.exists(directory.resolve("ready")))
    }

    @Test
    fun `parseAgentRunArgs supports capture-profile repeatable classpath and nullable definitions`() {
        val minimal =
            parseAgentRunArgs(
                listOf("--agent", "/opt/agent.so", "--out", "/tmp/report.json", "--", "java", "-version"),
            )
        assertEquals(null, minimal.definitions)
        assertEquals("full", minimal.captureProfile)
        assertEquals(AgentCollectionMode.JVMTI_EBPF, minimal.collectionMode)
        assertEquals(emptyList<Path>(), minimal.classpathEntries)

        val full =
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--definitions",
                    "/tmp/defs.mzse",
                    "--capture-profile",
                    "jdk25-unix-openat0",
                    "--classpath",
                    "/opt/a.jar",
                    "--classpath",
                    "/opt/b.jar",
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                    "Main",
                ),
            )
        assertEquals(Path.of("/tmp/defs.mzse"), full.definitions)
        assertEquals("jdk25-unix-openat0", full.captureProfile)
        assertEquals(listOf(Path.of("/opt/a.jar"), Path.of("/opt/b.jar")), full.classpathEntries)

        assertThrows(IllegalArgumentException::class.java) {
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--capture-profile",
                    "full",
                    "--capture-profile",
                    "jdk25-unix-openat0",
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseAgentRunArgs(
                listOf("--agent", "/opt/agent.so", "--classpath", "   ", "--out", "/tmp/report.json", "--", "java"),
            )
        }
    }

    @Test
    fun `parseAgentRunArgs validates mode and defaults capture-profile per mode`() {
        val jvmtiOnly =
            parseAgentRunArgs(
                listOf("--agent", "/opt/agent.so", "--mode", "jvmti-only", "--out", "/tmp/report.json", "--", "java", "-version"),
            )
        assertEquals(AgentCollectionMode.JVMTI_ONLY, jvmtiOnly.collectionMode)
        assertEquals("jdk25-unix-openat0", jvmtiOnly.captureProfile)

        val explicitEbpf =
            parseAgentRunArgs(
                listOf("--agent", "/opt/agent.so", "--mode", "ebpf", "--out", "/tmp/report.json", "--", "java", "-version"),
            )
        assertEquals(AgentCollectionMode.JVMTI_EBPF, explicitEbpf.collectionMode)
        assertEquals("full", explicitEbpf.captureProfile)

        val explicitOverride =
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--mode",
                    "jvmti-only",
                    "--capture-profile",
                    "full",
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                    "-version",
                ),
            )
        assertEquals(AgentCollectionMode.JVMTI_ONLY, explicitOverride.collectionMode)
        assertEquals("full", explicitOverride.captureProfile)

        assertThrows(IllegalArgumentException::class.java) {
            parseAgentRunArgs(
                listOf("--agent", "/opt/agent.so", "--mode", "auto", "--out", "/tmp/report.json", "--", "java"),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--mode",
                    "ebpf",
                    "--mode",
                    "jvmti-only",
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                ),
            )
        }
    }

    @Test
    fun `parseAgentRunArgs loads artifacts manifest defaults to jvmti-only and deduplicates classpath`() {
        val jarPath = Files.writeString(directory.resolve("app.jar"), "jar-content").toAbsolutePath().normalize()
        val sha =
            java.util.HexFormat.of().formatHex(
                java.security.MessageDigest
                    .getInstance("SHA-256")
                    .digest(Files.readAllBytes(jarPath)),
            )
        val manifest =
            PinnedArtifactsManifest(
                entry = LiveCorridorFrame.parse("com.example.Main#run()V"),
                classPath = listOf(PinnedManifestEntry("app", jarPath, sha)),
            )
        val manifestFile = Files.writeString(directory.resolve("pinned-artifacts.json"), manifest.toJson())

        val defaulted =
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--artifacts",
                    manifestFile.toString(),
                    "--classpath",
                    jarPath.toString(),
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                    "com.example.Main",
                ),
            )
        assertEquals(AgentCollectionMode.JVMTI_ONLY, defaulted.collectionMode)
        assertEquals("jdk25-unix-openat0", defaulted.captureProfile)
        assertEquals(listOf(jarPath), defaulted.classpathEntries)

        val explicitEbpf =
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/agent.so",
                    "--artifacts",
                    manifestFile.toString(),
                    "--mode",
                    "ebpf",
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                    "com.example.Main",
                ),
            )
        assertEquals(AgentCollectionMode.JVMTI_EBPF, explicitEbpf.collectionMode)
        assertEquals("full", explicitEbpf.captureProfile)
        assertEquals(listOf(jarPath), explicitEbpf.classpathEntries)

        val autoStackSlot =
            parseAgentRunArgs(
                listOf(
                    "--agent",
                    "/opt/libmazewall_stack_slot.so",
                    "--artifacts",
                    manifestFile.toString(),
                    "--out",
                    "/tmp/report.json",
                    "--",
                    "java",
                    "com.example.Main",
                ),
            )
        assertEquals(AgentCollectionMode.JVMTI_USER_NOTIF, autoStackSlot.collectionMode)
    }

    @Test
    fun `parseAgentRunArgs rejects mismatched known agent library and mode`() {
        val stackSlotWithEbpf =
            assertThrows(IllegalArgumentException::class.java) {
                parseAgentRunArgs(
                    listOf(
                        "--agent",
                        "/opt/libmazewall_stack_slot.so",
                        "--mode",
                        "ebpf",
                        "--out",
                        "/tmp/report.json",
                        "--",
                        "java",
                        "-version",
                    ),
                )
            }
        assertTrue(stackSlotWithEbpf.message!!.contains("jvmti-usernotif"))

        val stackSlotWithOnly =
            assertThrows(IllegalArgumentException::class.java) {
                parseAgentRunArgs(
                    listOf(
                        "--agent",
                        "/opt/libmazewall_stack_slot.so",
                        "--mode",
                        "jvmti-only",
                        "--out",
                        "/tmp/report.json",
                        "--",
                        "java",
                        "-version",
                    ),
                )
            }
        assertTrue(stackSlotWithOnly.message!!.contains("jvmti-usernotif"))

        val ebpfWithUserNotif =
            assertThrows(IllegalArgumentException::class.java) {
                parseAgentRunArgs(
                    listOf(
                        "--agent",
                        "/opt/libmazewall_jvmti_ebpf_profiler.so",
                        "--mode",
                        "jvmti-usernotif",
                        "--out",
                        "/tmp/report.json",
                        "--",
                        "java",
                        "-version",
                    ),
                )
            }
        assertTrue(ebpfWithUserNotif.message!!.contains("libmazewall_stack_slot.so"))
    }

    @Test
    fun `ready gate is written only after attach`() {
        val gate = directory.resolve("ready")
        val collector = GateOrderCollector(gate)
        AgentProfiler.run(
            Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
            directory.resolve("definitions.mzse"),
            listOf("java", "-version"),
            start = { FakeWorkload() },
            openCollector = { collector },
            markerOffset = { 1 },
            readyGate = gate,
        )
        assertFalse(collector.gateExistedAtAttach)
        assertTrue(Files.exists(gate))
        assertEquals(listOf("attach", "poll", "poll", "finish", "close"), collector.events)
    }

    @Test
    fun `a child that dies during attach is not finished and does not release main`() {
        val gate = directory.resolve("ready")
        val workload = FakeWorkload()
        val collector = DyingCollector(workload)
        val failure =
            assertThrows(IllegalStateException::class.java) {
                AgentProfiler.run(
                    Path.of("/opt/libmazewall_jvmti_ebpf_profiler.so"),
                    directory.resolve("definitions.mzse"),
                    listOf("java", "-version"),
                    start = { workload },
                    openCollector = { collector },
                    markerOffset = { 1 },
                    readyGate = gate,
                )
            }
        assertEquals("target exited before attach", failure.message)
        assertFalse(Files.exists(gate))
        assertFalse(collector.finished)
    }
}

private class FakeWorkload : AgentWorkload {
    override val pid: Int = 4242
    private var alive = true
    var destroyed: Boolean = false

    fun die() {
        alive = false
    }

    override fun isAlive(): Boolean = alive

    override fun waitMillis(timeoutMillis: Long) {
        alive = false
    }

    override fun exitCode(): Int = 0

    override fun destroy() {
        destroyed = true
        alive = false
    }
}

private class FakeCollector : AgentCollector {
    val events = mutableListOf<String>()

    override fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) {
        events += "attach"
    }

    override fun poll() {
        events += "poll"
    }

    override fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection {
        check(producerClosed)
        events += "finish"
        return AgentCollection(7, listOf(AgentEvent(1, 9, frames = listOf(AgentFrame("Hold", "main")))))
    }

    override fun close() {
        events += "close"
    }
}

private class GateOrderCollector(
    private val gate: Path,
) : AgentCollector {
    val events = mutableListOf<String>()
    var gateExistedAtAttach: Boolean = true

    override fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) {
        gateExistedAtAttach = Files.exists(gate)
        events += "attach"
    }

    override fun poll() {
        events += "poll"
    }

    override fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection {
        events += "finish"
        return AgentCollection(0)
    }

    override fun close() {
        events += "close"
    }
}

private class DyingCollector(
    private val workload: FakeWorkload,
) : AgentCollector {
    var finished: Boolean = false

    override fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) {
        workload.die()
    }

    override fun poll() = Unit

    override fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection {
        finished = true
        return AgentCollection(0)
    }

    override fun close() = Unit
}

private class FailingCollector : AgentCollector {
    override fun attach(
        pid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) {
        error("attach refused")
    }

    override fun poll() = Unit

    override fun finish(
        definitions: Path,
        producerClosed: Boolean,
    ): AgentCollection = AgentCollection(0)

    override fun close() = Unit
}
