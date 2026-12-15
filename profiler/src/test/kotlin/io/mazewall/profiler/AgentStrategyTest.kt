package io.mazewall.profiler

import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.AgentCommandRunner
import io.mazewall.profiler.api.AgentOptions
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.PathResolutionQuality
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileOptions
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.internal.agent.AgentCollection
import io.mazewall.profiler.internal.agent.AgentEvent
import io.mazewall.profiler.internal.agent.AgentRunOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class AgentStrategyTest {
    @Test
    fun `explicit agent strategy stays explicit and AUTO remains USER_NOTIF`() {
        for (load in listOf(EbpfLoad.Available, EbpfLoad.UserNamespaceRoot, EbpfLoad.Denied("ordinary parent"))) {
            assertEquals(ProfileStrategy.TIER_E_AGENT, MazewallProfiler.resolve(ProfileStrategy.TIER_E_AGENT, load).first)
            assertEquals(ProfileStrategy.USER_NOTIF, MazewallProfiler.resolve(ProfileStrategy.AUTO, load).first)
        }
    }

    @Test
    fun `current JVM profile refuses and does not run the block`() {
        val ran = AtomicBoolean()
        val options = AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/definitions.mzse"))
        MazewallProfiler.open(ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true), options).use { profiler ->
            assertThrows(IllegalArgumentException::class.java) { profiler.profile { ran.set(true) } }
        }
        assertFalse(ran.get())
    }

    @Test
    fun `profileCommand returns an incomplete Mazewall result`() {
        val runner =
            AgentCommandRunner { _, _, command ->
                assertEquals(listOf("java", "-version"), command)
                AgentRunOutcome(
                    0,
                    AgentCollection(
                        resolvedSyscalls = 1,
                        events =
                            listOf(
                                AgentEvent(
                                    1,
                                    9,
                                    "java.lang.Object",
                                    "toString",
                                    listOf("java.lang.Object" to "toString", "Hold" to "main"),
                                ),
                            ),
                        agentLosses = 4,
                    ),
                )
            }
        val result =
            MazewallProfiler
                .open(
                ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/definitions.mzse")),
                runner,
            ).use { it.profileCommand(listOf("java", "-version")) }
        assertEquals(0, result.value)
        assertEquals(ProfileStrategy.TIER_E_AGENT, result.coverage.strategy)
        assertFalse(result.coverage.complete)
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }
        assertEquals(ProfileStrategy.TIER_E_AGENT, ProfileDocument.fromJson(result.toProfileDocumentJson()).coverage.strategy)
        assertEquals(1, result.stackProfile.size)
        val event = result.stackProfile.keys.single()
        val expectedName = Syscall.entries.find { it.numberFor(Arch.current()) == 1 }?.name ?: "syscall_1"
        assertEquals(expectedName, event.syscallName)
        val frames =
            result.stackProfile.values
                .single()
                .single()
        assertEquals("java.lang.Object", frames[0].className)
        assertEquals("toString", frames[0].methodName)
        assertEquals("Hold", frames[1].className)
        assertEquals("main", frames[1].methodName)
        assertEquals(-1, frames[1].lineNumber)
        assertEquals(4, result.coverage.droppedEvents)
        assertEquals(IoUringVisibility.UNSEEN, result.coverage.ioUring)
        assertEquals(PathResolutionQuality.NONE, result.coverage.pathResolution)
        assertTrue(result.behavior.opens.isEmpty())
    }

    @Test
    fun `profileCommand rejects blank agentLibrary without invoking runner`() {
        val runnerCalled = AtomicBoolean(false)
        val runner = AgentCommandRunner { _, _, _ ->
            runnerCalled.set(true)
            AgentRunOutcome(0, AgentCollection(resolvedSyscalls = 0, events = emptyList(), agentLosses = 0))
        }
        for (blank in listOf(Path.of(""), Path.of("   "))) {
            MazewallProfiler
                .open(
                    ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                    AgentOptions(blank, Path.of("/opt/definitions.mzse")),
                    runner,
                ).use { profiler ->
                    assertThrows(IllegalArgumentException::class.java) { profiler.profileCommand(listOf("java", "-version")) }
                }
        }
        assertFalse(runnerCalled.get())
    }

    @Test
    fun `profileCommand deletes runner-owned definition directory on return and throw`() {
        val observedDir = AtomicReference<Path?>()
        val successRunner = AgentCommandRunner { _, definitions, _ ->
            val ownedDir = checkNotNull(definitions.parent)
            observedDir.set(ownedDir)
            Files.writeString(definitions, "defs")
            Files.writeString(ownedDir.resolve("ready"), "ready\n")
            AgentRunOutcome(0, AgentCollection(resolvedSyscalls = 0, events = emptyList(), agentLosses = 0))
        }
        MazewallProfiler
            .open(
                ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                AgentOptions(Path.of("/opt/agent.so"), definitions = null),
                successRunner,
            ).use { profiler ->
                assertEquals(0, profiler.profileCommand(listOf("java", "-version")).value)
            }
        val firstDir = checkNotNull(observedDir.get())
        assertTrue(firstDir.fileName.toString().startsWith("tier-e-agent"))
        assertFalse(Files.exists(firstDir))

        val failingDir = AtomicReference<Path?>()
        val throwingRunner = AgentCommandRunner { _, definitions, _ ->
            val ownedDir = checkNotNull(definitions.parent)
            failingDir.set(ownedDir)
            Files.writeString(definitions, "defs")
            throw IllegalStateException("runner failed")
        }
        val thrown =
            MazewallProfiler
                .open(
                    ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                    AgentOptions(Path.of("/opt/agent.so"), definitions = null),
                    throwingRunner,
                ).use { profiler ->
                    assertThrows(IllegalStateException::class.java) { profiler.profileCommand(listOf("java", "-version")) }
                }
        assertEquals("runner failed", thrown.message)
        val secondDir = checkNotNull(failingDir.get())
        assertNotNull(secondDir)
        assertFalse(Files.exists(secondDir))
    }

    @Test
    fun `profileCommand leaves caller-supplied definition directory in place on return and throw`(
        @TempDir tempDir: Path,
    ) {
        val callerDefinitions = tempDir.resolve("custom.mzse")
        Files.writeString(callerDefinitions, "keep")
        val okRunner = AgentCommandRunner { _, definitions, _ ->
            assertEquals(callerDefinitions, definitions)
            AgentRunOutcome(0, AgentCollection(resolvedSyscalls = 0, events = emptyList(), agentLosses = 0))
        }
        MazewallProfiler
            .open(
                ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                AgentOptions(Path.of("/opt/agent.so"), callerDefinitions),
                okRunner,
            ).use { it.profileCommand(listOf("java", "-version")) }
        assertTrue(Files.exists(tempDir))
        assertTrue(Files.exists(callerDefinitions))

        val failingRunner = AgentCommandRunner { _, _, _ -> throw IllegalStateException("boom") }
        MazewallProfiler
            .open(
                ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                AgentOptions(Path.of("/opt/agent.so"), callerDefinitions),
                failingRunner,
            ).use { profiler ->
                assertThrows(IllegalStateException::class.java) { profiler.profileCommand(listOf("java", "-version")) }
            }
        assertTrue(Files.exists(tempDir))
        assertTrue(Files.exists(callerDefinitions))
    }
}
