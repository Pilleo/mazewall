package dev.mazewall.demo.sbob

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

@Tag("presentation")
@DisplayName("09 SBoB 5-Act End-to-End Showcase")
class SbobPresentationTest {
    @Test
    fun `executes all 5 Acts from AOT Fat JAR analysis to live -javaagent, Spring Stage K1, @Tool enclave, and GraalVM benchmark`(
        @TempDir tmp: Path,
    ) {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing -Dsbob.agent.bundleJar" })
        val report = SbobFiveActRunner.runAll(tmp, agentJar)

        assertTrue(report.act1.deadGadgetPruned)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in report.act1.absentAndDeniedEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in report.act1.steadyStateDrops)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in report.act1.steadyStateDrops)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in report.act1.steadyStateDrops)

        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, report.act2.unboundEscapeExitCode)
        assertTrue(report.act2.boundReflectionSucceeded)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, report.act2.allowlistTamperExitCode)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, report.act2.closedSetSmuggleExitCode)

        assertEquals(0, report.act3.normalLaunchExitCode)
        assertTrue(report.act3.poisonClassBlocked)
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT.code, report.act3.aotDisabledExitCode)
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG.code, report.act3.fileWriterFlagExitCode)
        assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG.code, report.act3.aotCacheFlagExitCode)

        assertFalse(report.act4.childRefreshPrematurelyRatcheted)
        assertTrue(report.act4.listenerOrderHighestPrecedence)
        assertTrue(report.act4.phase0PreInitCount >= 0)
        assertTrue(report.act4.ratchetIdempotent)
        assertEquals(listOf("LANDLOCK:tsync=true", "SECCOMP"), report.act4.stageK1KernelEvents)

        assertEquals(JvmEffect.entries.size, report.act5.aiToolDeniedEffectCount)
        assertTrue(report.act5.aiToolEnclaveDispatched)
        assertEquals("ok", report.act5.aiToolEnclaveOutput)
        assertTrue(report.act5.processRetainsTcpConnect)
        assertTrue(report.act5.graalBenchmarkReport.isSound)
        assertTrue(
            report.act5.graalBenchmarkReport.missingInRtaEffects
            .isEmpty(),
        )
        assertEquals(listOf("LANDLOCK:tsync=false", "SECCOMP"), report.act5.nativeStageK0Events)
    }
}
