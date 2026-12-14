package io.mazewall.profiler

import io.mazewall.profiler.api.AgentOptions
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileOptions
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.internal.agent.AgentRunOutcome
import io.mazewall.profiler.internal.agent.finishCollection
import io.mazewall.profiler.internal.attribution.AgentDefinitionFile
import io.mazewall.profiler.internal.attribution.SessionEpoch
import io.mazewall.profiler.internal.attribution.TierEEventSource
import io.mazewall.profiler.internal.attribution.TierEOptions
import io.mazewall.profiler.internal.attribution.TierEProfilerSession
import io.mazewall.profiler.tierE.ringbuf.SyscallInvocationEvent
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.absolute

class AgentLossFileTest {
    @Test
    fun `a JVM stack drop is the dropped event count`() {
        val found = agentLibrary()
        val foundClasses = found?.parent?.resolve("agent-test-classes")
        assumeTrue(found != null && foundClasses != null && Files.isDirectory(foundClasses)) {
            "built mazewall_stack_agent is required"
        }
        val library = checkNotNull(found)
        val classes = checkNotNull(foundClasses)
        val work = Files.createTempDirectory("tier-e-loss")
        val definitions = work.resolve("definitions.mzse")
        val java = Path.of(System.getProperty("java.home"), "bin", "java")
        val process =
            ProcessBuilder(
                java.toString(),
                "-agentpath:$library=fail-alloc=stack-publish,session=4d5a,session-bound-definitions,definitions=$definitions,mode=full-stream",
                "-cp",
                classes.toString(),
                "AgentWorkload",
                "0",
                "platform",
                "1",
            ).redirectErrorStream(true).start()
        val output = process.inputStream.readAllBytes().decodeToString()
        assertEquals(0, process.waitFor(), output)
        assertTrue(Files.isRegularFile(definitions), output)
        val session =
            TierEProfilerSession(
                QuietEventSource(),
                1L,
                TierEOptions(),
                AgentDefinitionFile::read,
                configuredSessionEpoch = SessionEpoch(0x4d5aL),
            )
        val collection = session.use { finishCollection(it, definitions, producerClosed = true) }
        val recorded = AgentDefinitionFile.read(definitions).agentLosses
        assertTrue(recorded > 0, output)
        assertEquals(recorded, collection.agentLosses)
        val result =
            MazewallProfiler
                .open(
                    ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                    AgentOptions(library, definitions),
                ) { _, _, _ -> AgentRunOutcome(0, collection) }
                .use { it.profileCommand(listOf("java", "-version")) }
        assertEquals(recorded.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), result.coverage.droppedEvents)
        assertEquals(IoUringVisibility.UNSEEN, result.coverage.ioUring)
        assertEquals(PathResolutionQuality.NONE, result.coverage.pathResolution)
        assertFalse(result.coverage.drainComplete)
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }
    }
}

private fun agentLibrary(): Path? {
    var dir = Path.of("").absolute()
    repeat(4) {
        for (name in listOf("native/build/libmazewall_stack_agent.so", "profiler/native/build/libmazewall_stack_agent.so")) {
            val candidate = dir.resolve(name)
            if (Files.isRegularFile(candidate)) return candidate
        }
        dir = dir.parent ?: return null
    }
    return null
}

private class QuietEventSource : TierEEventSource {
    override fun install(
        targetPid: Int,
        sessionTag: Int,
        options: TierEOptions,
    ) = Unit

    override fun attachMarker(
        targetPid: Int,
        agentLibrary: Path,
        markerOffset: Long,
    ) = Unit

    override fun drainEvents(): List<SyscallInvocationEvent> = emptyList()

    override fun readLossCount(): Long = 0

    override fun readMarkerFailureCount(): Long = 0

    override fun readMarkerTransitionCount(): Long = 0

    override fun readLastMarkerPidTgid(): Long = 0

    override fun close() = Unit
}
