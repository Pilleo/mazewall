package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.schema.ExecutionModel
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.Sha256
import dev.mazewall.sbob.schema.TriggerType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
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
        assertEquals(TriggerType.AI_TOOL, record.triggerType)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC), record.deniedEffects)
    }

    @Test
    fun `ContainedThreadEnclaveExecutor performs bounded join and preserves caller interrupt status`() {
        val profile = sampleProfile()
        val entrypoint = profile.scopedEntrypoints.single()
        val executor = ContainedThreadEnclaveExecutor(threadInstaller = {}, threadNamePrefix = "sbob-interrupt-")
        val policy = SbobEnclaveRunner(profile, DryRunEnclaveExecutor()).policyFor(entrypoint.id)
        val workerStarted = CountDownLatch(1)
        val releaseWorker = CountDownLatch(1)
        val workerInterrupted = AtomicBoolean(false)
        val workerRef = AtomicReference<Thread>()
        val caller = Thread.currentThread()

        val interrupter =
            Thread.ofPlatform().daemon(true).name("sbob-test-interrupter").start {
                if (workerStarted.await(5, TimeUnit.SECONDS)) {
                    releaseWorker.await(25L, TimeUnit.MILLISECONDS)
                    caller.interrupt()
                }
            }

        try {
            val startedNanos = System.nanoTime()
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    executor.executeWithInstallers(
                        entrypoint = entrypoint,
                        policy = policy,
                        action =
                            Callable {
                                workerRef.set(Thread.currentThread())
                                workerStarted.countDown()
                                val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                                while (releaseWorker.count > 0L && System.nanoTime() < deadlineNanos) {
                                    try {
                                        releaseWorker.await(500, TimeUnit.MILLISECONDS)
                                    } catch (_: InterruptedException) {
                                        workerInterrupted.set(true)
                                    }
                                }
                                "done"
                            },
                        landlockInstaller = null,
                        seccompInstaller = {},
                        interruptJoinTimeoutMillis = 100L,
                    )
                }
            val elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos)
            assertEquals(ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE, ex.exitCode)
            assertTrue(Thread.currentThread().isInterrupted, "Caller interrupt status must be preserved")
            assertTrue(workerInterrupted.get(), "Worker thread must be interrupted when caller is interrupted")
            assertTrue(elapsedMillis < 2_000L, "Bounded join must return promptly instead of hanging ($elapsedMillis ms)")
        } finally {
            Thread.interrupted()
            releaseWorker.countDown()
            workerRef.get()?.join(2_000L)
            interrupter.join(2_000L)
        }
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
                    entryClass = "com/acme/orders/OrderApplication",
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
                        triggerType = TriggerType.AI_TOOL,
                        executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                        handlerEffects = emptyList(),
                        envelopeEffects = emptyList(),
                        deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    ),
                ),
        )
    }
}
