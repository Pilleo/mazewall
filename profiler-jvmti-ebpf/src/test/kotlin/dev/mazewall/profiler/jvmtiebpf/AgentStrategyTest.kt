package dev.mazewall.profiler.jvmtiebpf

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.PathResolutionQuality
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.jvmtiebpf.agent.AgentCollection
import dev.mazewall.profiler.jvmtiebpf.agent.AgentEvent
import dev.mazewall.profiler.jvmtiebpf.agent.AgentFrame
import dev.mazewall.profiler.jvmtiebpf.agent.AgentRunOutcome
import dev.mazewall.profiler.jvmtiebpf.api.AgentCommandRunner
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.profiler.jvmtiebpf.attribution.ManagedFrameKind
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
                                    syscallNumber = 1,
                                    tid = 9,
                                    args = listOf(3L, 0x200L, 0L),
                                    frames =
                                        listOf(
                                            AgentFrame("sun.nio.fs.UnixNativeDispatcher", "openat0", "(IJII)I", 0L, ManagedFrameKind.NATIVE_METHOD),
                                            AgentFrame("java.lang.Object", "toString", "()Ljava/lang/String;", 12L, ManagedFrameKind.JAVA),
                                            AgentFrame("Hold", "main", "([Ljava/lang/String;)V", 4L, ManagedFrameKind.JAVA),
                                        ),
                                ),
                            ),
                        agentLosses = 4,
                    ),
                )
            }
        val result =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/definitions.mzse")),
                    runner,
                ).use { it.profileCommand(listOf("java", "-version")) }
        assertEquals(0, result.value)
        assertEquals(ProfileStrategy.EBPF, result.coverage.strategy)
        assertFalse(result.coverage.complete)
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }
        assertEquals(ProfileStrategy.EBPF, ProfileDocument.fromJson(result.toProfileDocumentJson()).coverage.strategy)
        assertEquals(1, result.stackProfile.size)
        val event = result.stackProfile.keys.single()
        val expectedName = Syscall.entries.find { it.numberFor(Arch.current()) == 1 }?.name ?: "syscall_1"
        assertEquals(expectedName, event.syscallName)
        val frames =
            result.stackProfile.values
                .single()
                .single()
        assertEquals("sun.nio.fs.UnixNativeDispatcher", frames[0].className)
        assertEquals("openat0", frames[0].methodName)
        assertEquals(-2, frames[0].lineNumber)
        assertTrue(frames[0].isNativeMethod)
        assertEquals("java.lang.Object", frames[1].className)
        assertEquals("toString", frames[1].methodName)
        assertEquals("Hold", frames[2].className)
        assertEquals("main", frames[2].methodName)
        assertEquals(-1, frames[2].lineNumber)
        val json = result.toProfileDocumentJson()
        assertTrue(json.contains("\"descriptor\": \"(IJII)I\""), json)
        assertTrue(json.contains("\"bci\": 12"), json)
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
            JvmtiEbpfProfiler
                .open(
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
        JvmtiEbpfProfiler
            .open(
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
            JvmtiEbpfProfiler
                .open(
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
        JvmtiEbpfProfiler
            .open(
                AgentOptions(Path.of("/opt/agent.so"), callerDefinitions),
                okRunner,
            ).use { it.profileCommand(listOf("java", "-version")) }
        assertTrue(Files.exists(tempDir))
        assertTrue(Files.exists(callerDefinitions))

        val failingRunner = AgentCommandRunner { _, _, _ -> throw IllegalStateException("boom") }
        JvmtiEbpfProfiler
            .open(
                AgentOptions(Path.of("/opt/agent.so"), callerDefinitions),
                failingRunner,
            ).use { profiler ->
                assertThrows(IllegalStateException::class.java) { profiler.profileCommand(listOf("java", "-version")) }
            }
        assertTrue(Files.exists(tempDir))
        assertTrue(Files.exists(callerDefinitions))
    }
}
