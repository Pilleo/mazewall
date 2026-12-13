package io.mazewall.profiler.tierE.tools

import io.mazewall.profiler.internal.agent.AgentEvent
import io.mazewall.profiler.internal.agent.AgentCollector
import io.mazewall.profiler.internal.agent.AgentCollection
import io.mazewall.profiler.internal.agent.AgentProfiler
import io.mazewall.profiler.internal.agent.AgentWorkload
import org.junit.jupiter.api.Assertions.assertEquals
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
            "-agentpath:/opt/libmazewall_stack_agent.so=session=4d5a,session-bound-definitions,definitions=/opt/definitions.mzse,mode=full-stream",
            AgentProfiler.agentPathArgument(Path.of("/opt/libmazewall_stack_agent.so"), Path.of("/opt/definitions.mzse")),
        )
    }

    @Test
    fun `relative comma or percent paths are refused`() {
        val agent = Path.of("/opt/libmazewall_stack_agent.so")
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
                Path.of("/opt/libmazewall_stack_agent.so"),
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
        assertEquals(1, outcome.collection.events.single().syscallNumber)
        assertEquals("java", started?.first())
        assertEquals(listOf("attach", "poll", "poll", "finish", "close"), collector.events)
    }

    @Test
    fun `attach failure destroys the workload`() {
        val workload = FakeWorkload()
        assertThrows(IllegalStateException::class.java) {
            AgentProfiler.run(
                Path.of("/opt/libmazewall_stack_agent.so"),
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
    fun `live run refuses before launch when the collector is unprivileged`() {
        val uid = Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number
        assumeTrue(uid.toLong() != 0L)
        val agent = Files.writeString(directory.resolve("agent.so"), "not-elf")
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                AgentProfiler.runLive(agent, directory.resolve("definitions.mzse"), listOf("java", "-version"))
            }
        assertEquals("TIER_E_AGENT requires root to install the eBPF collector", failure.message)
    }
}

private class FakeWorkload : AgentWorkload {
    override val pid: Int = 4242
    private var alive = true
    var destroyed: Boolean = false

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
        return AgentCollection(7, listOf(AgentEvent(1, 9, "Hold", "main")))
    }

    override fun close() {
        events += "close"
    }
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
