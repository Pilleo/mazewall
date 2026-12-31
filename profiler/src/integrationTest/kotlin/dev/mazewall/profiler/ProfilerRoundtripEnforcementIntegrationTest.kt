package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@EnabledIfLinuxAndSupported
class ProfilerRoundtripEnforcementIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `profiled policy allows observed read and write and denies unobserved secret file`() {
        val className = "dev.mazewall.profiler.api.ProfilerRoundtripEnforcementIntegrationTest\$SubprocessMain"
        IsolatedProcessTester.runIsolatedTest(className)
    }

    object SubprocessMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val workDir = Files.createTempDirectory("mazewall-profiler-roundtrip")
            val allowed = Files.writeString(workDir.resolve("allowed.txt"), "allowed-data")
            val writable = Files.writeString(workDir.resolve("writable.txt"), "initial")
            val secret = Files.writeString(workDir.resolve("secret.txt"), "top-secret")
            try {
                val result = Profiler.profile {
                    assertEquals("allowed-data", Files.readString(allowed))
                    Files.writeString(writable, "updated")
                }
                assertTrue(result.coverage.complete, "Expected complete profiling coverage, warnings=${result.coverage.warnings}")
                val allowedPath = allowed.toAbsolutePath().normalize().toString()
                val writablePath = writable.toAbsolutePath().normalize().toString()
                val secretPath = secret.toAbsolutePath().normalize().toString()
                assertTrue(allowedPath in result.behavior.opens, "Expected $allowedPath in opens=${result.behavior.opens}")
                assertTrue(writablePath in result.behavior.fsWritePaths, "Expected $writablePath in fsWritePaths=${result.behavior.fsWritePaths}")
                assertFalse(secretPath in result.behavior.opens, "Unexpected $secretPath in opens")
                assertFalse(secretPath in result.behavior.fsWritePaths, "Unexpected $secretPath in fsWritePaths")

                val policy = result.behavior.toPolicy(
                    base = ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build(),
                    coverage = result.coverage,
                )
                val outcome = CompletableFuture<Unit>()
                val worker = Thread.ofPlatform().start {
                    try {
                        ContainedExecutors.installOnCurrentThread(policy)
                        assertEquals("allowed-data", Files.readString(allowed))
                        Files.writeString(writable, "enforced-write")
                        var denied = false
                        try {
                            Files.readString(secret)
                        } catch (_: IOException) {
                            denied = true
                        }
                        assertTrue(denied, "Unobserved secret file read must fail closed")
                        outcome.complete(Unit)
                    } catch (failure: Throwable) {
                        outcome.completeExceptionally(failure)
                    }
                }
                outcome.get(10, TimeUnit.SECONDS)
                worker.join(5_000)
                assertFalse(worker.isAlive, "Enforced worker thread must terminate")
                assertEquals("enforced-write", Files.readString(writable))
            } finally {
                Profiler.shutdown()
                workDir.toFile().deleteRecursively()
            }
        }
    }
}
