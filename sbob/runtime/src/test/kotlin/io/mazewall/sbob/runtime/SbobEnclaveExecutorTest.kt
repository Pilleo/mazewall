package io.mazewall.sbob.runtime

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.Sha256
import io.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.Callable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class SbobEnclaveExecutorTest {
    @Test
    fun `ContainedThreadEnclaveExecutor confines fresh ephemeral platform thread and propagates results and failures`() {
        val profile = sampleProfile()
        val installedPolicies = mutableListOf<Policy<PolicyScope.ThreadLocalOnly, Uncompiled>>()
        val installerRanBeforeAction = AtomicBoolean(false)
        val workerThreadRef = AtomicReference<Thread>()
        val callerThread = Thread.currentThread()

        val executor =
            ContainedThreadEnclaveExecutor(
                threadInstaller = { policy ->
                    installedPolicies.add(policy)
                    installerRanBeforeAction.set(true)
                },
                threadNamePrefix = "sbob-test-enclave-",
            )
        val runner = SbobEnclaveRunner(profile, executor)
        assertEquals(setOf("com/acme/ai/SanitizerTool#clean"), runner.declaredEntrypointIds())

        val expectedPolicy = runner.policyFor("com/acme/ai/SanitizerTool#clean")
        val output =
            runner.execute(
                "com/acme/ai/SanitizerTool#clean",
                Callable {
                    assertTrue(installerRanBeforeAction.get(), "Thread-local policy must install before action execution")
                    val current = Thread.currentThread()
                    assertFalse(current.isVirtual, "Enclave must run on a platform thread, not a virtual thread")
                    assertTrue(current.name.startsWith("sbob-test-enclave-"))
                    assertNotSame(callerThread, current, "Enclave must not run directly on the caller thread")
                    workerThreadRef.set(current)
                    "CLEAN_RESULT"
                },
            )
        assertEquals("CLEAN_RESULT", output)
        assertEquals(1, installedPolicies.size)
        assertSame(expectedPolicy, installedPolicies.single())
        assertFalse(checkNotNull(workerThreadRef.get()).isAlive, "Ephemeral enclave platform thread must exit after return")

        val ioError =
            assertThrows(IOException::class.java) {
                runner.execute("com/acme/ai/SanitizerTool#clean", Callable<String> { throw IOException("enclave io blocked") })
            }
        assertEquals("enclave io blocked", ioError.message)
    }

    @Test
    fun `SbobEnclaveRunner fails closed on undeclared entrypoints and preExecutionCheck failures`() {
        val profile = sampleProfile()
        val dryRun = DryRunEnclaveExecutor()
        val gateOpen = AtomicBoolean(false)
        val runner =
            SbobEnclaveRunner(
                profile = profile,
                executor = dryRun,
                preExecutionCheck = {
                    if (!gateOpen.get()) {
                        throw SbobFailureException(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, "Stage K1 not engaged")
                    }
                },
            )

        val preK1Ex =
            assertThrows(SbobFailureException::class.java) {
                runner.execute("com/acme/ai/SanitizerTool#clean", Callable { "never" })
            }
        assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, preK1Ex.exitCode)
        assertTrue(dryRun.recordedExecutions().isEmpty())

        gateOpen.set(true)
        val undeclaredEx =
            assertThrows(SbobFailureException::class.java) {
                runner.execute("com/acme/ai/UnknownTool#run", Callable { "never" })
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, undeclaredEx.exitCode)
        assertThrows(SbobFailureException::class.java) {
            runner.policyFor("com/acme/ai/UnknownTool#run")
        }

        val value = runner.execute("com/acme/ai/SanitizerTool#clean", Callable { "OK_DRY_RUN" })
        assertEquals("OK_DRY_RUN", value)
        assertEquals(1, dryRun.recordedExecutions().size)
        val record = dryRun.recordedExecutions().single()
        assertEquals("com/acme/ai/SanitizerTool#clean", record.entrypointId)
        assertEquals(TriggerType.SPRING_AI_TOOL, record.triggerType)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC), record.deniedEffects)
    }

    private fun sampleProfile(): SbobJvmProfile {
        val digest = Sha256.hex(ByteArray(0))
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    unsealedArchiveSha256 = digest,
                    canonicalContentSha256 = digest,
                    springBootVersion = "4.2.0",
                    startClass = "com/acme/orders/OrderApplication",
                    aotInitializer = "com/acme/orders/OrderApplication__ApplicationContextInitializer",
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25", "linux", "amd64"),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = digest,
                    allowlistSha256 = digest,
                    proxyAllowlistSha256 = digest,
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                ),
            scopedEntrypoints =
                listOf(
                    SbobJvmProfile.ScopedEntrypoint(
                        id = "com/acme/ai/SanitizerTool#clean",
                        triggerType = TriggerType.SPRING_AI_TOOL,
                        executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                        handlerEffects = emptyList(),
                        envelopeEffects = emptyList(),
                        deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    ),
                ),
        )
    }
}
