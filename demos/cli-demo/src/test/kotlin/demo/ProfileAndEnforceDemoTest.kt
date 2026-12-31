package demo

import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.ProfilingResult
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ProfileAndEnforceDemoTest {
    @Test
    @EnabledOnOs(OS.LINUX)
    fun `compiled file profile preserves the positive operation without stack supervision`() {
        if (!dev.mazewall.enforcer.api.Platform.isSupported()) return
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "compiledFileBody")
    }

    fun compiledFileBody() {
        DemoFixture.create().use { fixture ->
            val file = fixture.root.resolve("config").toFile().apply { writeText("before") }
            val workload = ProfiledFileWorkload(file)
            val result = dev.mazewall.profiler.api.MazewallProfiler.open().use { it.profile { workload.readConfiguration() } }
            val policy = compileProfileForDemo(result)
            file.writeText("after")
            val baseline = dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().allowNonThreadClone().build()
            OwnedDemoRuntime.run(baseline) { runtime ->
                val domain = runtime.prepare(policy, dev.mazewall.enforcer.api.execution.DomainLimits(1, 1))
                val invocation = runtime.submit(domain, java.util.concurrent.Callable { workload.readConfiguration() })
                assertEquals("after", OwnedDemoRuntime.await(invocation))
                kotlin.test.assertIs<dev.mazewall.enforcer.api.execution.ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, java.util.concurrent.TimeUnit.SECONDS))
            }
        }
    }
    @Test
    fun `incomplete observation cannot compile an enforcement policy`() {
        val incomplete = ProfilingResult("diagnostic", BillOfBehavior())
        assertFailsWith<IncompleteProfileException> { compileProfileForDemo(incomplete) }
    }

    @Test
    fun `positive workload reads the file again instead of reusing profiled content`() {
        DemoFixture.create().use { fixture ->
            val file = fixture.root.resolve("config").toFile()
            file.writeText("profiled")
            val workload = ProfiledFileWorkload(file)
            assertEquals("profiled", workload.readConfiguration())
            file.writeText("enforced")
            assertEquals("enforced", workload.readConfiguration())
        }
    }

    @Test
    fun `profile stack authority requires exact class and method`() {
        fun frame(owner: String, method: String) = StackTraceElement(owner, method, "test.kt", 1)
        assertTrue(ProfiledFileWorkload.authorizes(listOf(frame("demo.ProfiledFileWorkload", "readConfiguration"))))
        assertFalse(ProfiledFileWorkload.authorizes(listOf(frame("evil.ProfiledFileWorkload", "readConfiguration"))))
        assertFalse(ProfiledFileWorkload.authorizes(listOf(frame("demo.ProfiledFileWorkload", "readConfigurationEvil"))))
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    fun `profile demo does not claim success from inferred containment`() {
        if (!dev.mazewall.enforcer.api.Platform.isSupported()) return

        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "profileBody")
    }

    fun profileBody() {
        val report = runProfileAndEnforce()
        assertTrue(report.results.single { it.name == "contained legitimate workload" }.passed, report.summary())
        val attacks = report.results.filter { it.expected == ExpectedResult.DENIED }
        // The public-facade demo keeps the synchronous path probe. Stack-scoped
        // and raw-native probes were deliberately removed with their unsupported APIs.
        assertEquals(1, attacks.size)
        attacks.forEach { result ->
            when (val outcome = result.outcome) {
                is ScenarioOutcome.Completed -> kotlin.test.fail(report.summary())
                is ScenarioOutcome.Denied -> assertTrue(result.passed)
                is ScenarioOutcome.PermissionRefused -> kotlin.test.fail("Profile mode still requires authenticated denial")
                is ScenarioOutcome.InfrastructureFailure -> {
                    assertEquals(dev.mazewall.enforcer.api.ContainmentViolationEvidence.JDK_PERMISSION_DENIAL,
                        dev.mazewall.enforcer.api.ContainmentViolationDetector.diagnose(outcome.cause)?.evidence,
                        report.summary())
                    assertFalse(report.passed, report.summary())
                }
            }
        }
    }
}
