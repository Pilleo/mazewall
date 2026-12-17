package io.mazewall.demo.sbob

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobDemoUnitTest {
    @Test
    fun `5-Act demo runner validates sealed archive, live agent enforcement, Spring Stage K1, and GraalVM parity`(
        @TempDir tmp: Path,
    ) {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing -Dsbob.agent.bundleJar" })
        val report = SbobFiveActRunner.runAll(tmp, agentJar)

        assertTrue(report.act1.deadGadgetPruned)
        assertTrue(report.act1.discoveredEndpoints.any { it.contains("/api/v1/orders/") })
        assertTrue(report.act2.unboundWitnessLastHop.contains("PluginLoader#loadPlugin"))
        assertEquals(0, report.act3.normalLaunchExitCode)
        assertTrue(report.act3.poisonClassBlocked)
        assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG.code, report.act3.aotCacheFlagExitCode)
        assertTrue(report.act4.deferredMqStartedAfterK1)
        assertEquals(JvmEffect.entries.size, report.act5.aiToolDeniedEffectCount)
        assertTrue(report.act5.graalBenchmarkReport.isSound)
    }
}
