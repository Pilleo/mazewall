package io.mazewall.profiler

import io.mazewall.profiler.api.AgentCommandRunner
import io.mazewall.profiler.api.AgentOptions
import io.mazewall.profiler.api.EbpfLoad
import io.mazewall.profiler.api.IncompleteProfileException
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.ProfileOptions
import io.mazewall.profiler.api.ProfileStrategy
import io.mazewall.profiler.internal.agent.AgentCollection
import io.mazewall.profiler.internal.agent.AgentRunOutcome
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean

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
                AgentRunOutcome(0, AgentCollection(3, setOf(1)))
            }
        val result =
            MazewallProfiler.open(
                ProfileOptions(strategy = ProfileStrategy.TIER_E_AGENT, processWide = true),
                AgentOptions(Path.of("/opt/agent.so"), Path.of("/opt/definitions.mzse")),
                runner,
            ).use { it.profileCommand(listOf("java", "-version")) }
        assertEquals(0, result.value)
        assertEquals(ProfileStrategy.TIER_E_AGENT, result.coverage.strategy)
        assertFalse(result.coverage.complete)
        assertThrows(IncompleteProfileException::class.java) { result.toPolicy() }
        assertEquals(ProfileStrategy.TIER_E_AGENT, ProfileDocument.fromJson(result.toProfileDocumentJson()).coverage.strategy)
    }
}
