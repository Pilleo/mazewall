package dev.mazewall.testing.conformance

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.platform.engine.ConfigurationParameters
import org.junit.platform.engine.OutputDirectoryCreator
import org.junit.platform.engine.TestDescriptor
import org.junit.platform.engine.TestExecutionResult
import org.junit.platform.engine.TestSource
import org.junit.platform.engine.TestTag
import org.junit.platform.engine.UniqueId
import org.junit.platform.engine.support.descriptor.AbstractTestDescriptor
import org.junit.platform.launcher.Launcher
import org.junit.platform.launcher.LauncherSession
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestIdentifier
import org.junit.platform.launcher.TestPlan
import java.nio.file.Path
import java.util.Optional
import java.util.function.Function

class ConformanceCompletenessListenerTest {
    @Test
    fun `unset or blank requiredFlavours property is a complete no-op`() {
        withRequiredFlavours(null) {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            assertTrue(listeners.isEmpty(), "Expected no listener registered when property is unset")
            listener.launcherSessionClosed(session)
        }

        withRequiredFlavours("   ") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            assertTrue(listeners.isEmpty(), "Expected no listener registered when property is blank")
            listener.launcherSessionClosed(session)
        }
    }

    @Test
    fun `passes when every required flavour executes at least one test`() {
        withRequiredFlavours("user_notif_in_process,arch_b_stack_slot") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            assertEquals(1, listeners.size)
            val tracking = listeners.single()

            tracking.executionFinished(
                testIdentifier("t1", "core USER_NOTIF", setOf("conformance:user_notif_in_process")),
                TestExecutionResult.successful(),
            )
            tracking.executionFinished(
                testIdentifier("t2", "core Arch B", setOf("conformance:arch_b_stack_slot")),
                TestExecutionResult.successful(),
            )
            listener.launcherSessionClosed(session)
        }
    }

    @Test
    fun `throws AssertionError when any required flavour is missing`() {
        withRequiredFlavours("user_notif_in_process,jvmti_only") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            listeners.single().executionFinished(
                testIdentifier("t1", "core USER_NOTIF", setOf("conformance:user_notif_in_process")),
                TestExecutionResult.successful(),
            )

            val error = assertThrows(AssertionError::class.java) { listener.launcherSessionClosed(session) }
            assertTrue(error.message!!.contains("jvmti_only"), "Expected missing flavour in message: ${error.message}")
        }
    }

    @Test
    fun `throws AssertionError when a conformance test is skipped`() {
        withRequiredFlavours("arch_b_stack_slot") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            val tracking = listeners.single()

            val id = testIdentifier("t1", "retransform Arch B", setOf("conformance:arch_b_stack_slot"))
            tracking.executionFinished(id, TestExecutionResult.successful())
            tracking.executionSkipped(id, "disabled for test")

            val error = assertThrows(AssertionError::class.java) { listener.launcherSessionClosed(session) }
            assertTrue(error.message!!.contains("SKIPPED"), "Expected SKIPPED in message: ${error.message}")
        }
    }

    @Test
    fun `throws AssertionError when a conformance test is aborted`() {
        withRequiredFlavours("arch_b_stack_slot") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            val tracking = listeners.single()

            val id = testIdentifier("t1", "retransform Arch B", setOf("conformance:arch_b_stack_slot"))
            tracking.executionFinished(id, TestExecutionResult.aborted(IllegalStateException("assumption failed")))

            val error = assertThrows(AssertionError::class.java) { listener.launcherSessionClosed(session) }
            assertTrue(error.message!!.contains("ABORTED"), "Expected ABORTED in message: ${error.message}")
            assertTrue(error.message!!.contains("arch_b_stack_slot"), "Expected missing flavour in message: ${error.message}")
        }
    }

    @Test
    fun `throws AssertionError when a disabled class container skips conformance child tests`() {
        withRequiredFlavours("arch_b_stack_slot") {
            val (session, listeners) = fakeSession()
            val listener = ConformanceCompletenessListener()
            listener.launcherSessionOpened(session)
            val tracking = listeners.single()

            val containerDesc =
                object : AbstractTestDescriptor(
                    UniqueId.forEngine("fake-engine").append("class", "DisabledSuite"),
                    "DisabledSuite",
                    null as TestSource?,
                ) {
                    override fun getType(): TestDescriptor.Type = TestDescriptor.Type.CONTAINER

                    override fun getTags(): Set<TestTag> = emptySet()
                }
            val childDesc =
                object : AbstractTestDescriptor(
                    containerDesc.uniqueId.append("method", "t1"),
                    "arch B method",
                    null as TestSource?,
                ) {
                    override fun getType(): TestDescriptor.Type = TestDescriptor.Type.TEST

                    override fun getTags(): Set<TestTag> = setOf(TestTag.create("conformance:arch_b_stack_slot"))
                }
            containerDesc.addChild(childDesc)
            val config =
                object : ConfigurationParameters {
                    override fun get(key: String): Optional<String> = Optional.empty()

                    override fun getBoolean(key: String): Optional<Boolean> = Optional.empty()

                    override fun <T : Any> get(
                        key: String,
                        transformer: Function<in String, out T?>,
                    ): Optional<T> = Optional.empty()

                    override fun keySet(): Set<String> = emptySet()
                }
            val outputDir =
                object : OutputDirectoryCreator {
                    override fun getRootDirectory(): Path = throw UnsupportedOperationException("unused in test")

                    override fun createOutputDirectory(testDescriptor: TestDescriptor): Path = throw UnsupportedOperationException("unused in test")
                }
            val testPlan = TestPlan.from(true, listOf(containerDesc), config, outputDir)

            tracking.testPlanExecutionStarted(testPlan)
            tracking.executionFinished(
                testIdentifier("other", "other Arch B", setOf("conformance:arch_b_stack_slot")),
                TestExecutionResult.successful(),
            )
            tracking.executionSkipped(TestIdentifier.from(containerDesc), "@Disabled on class")

            val error = assertThrows(AssertionError::class.java) { listener.launcherSessionClosed(session) }
            assertTrue(error.message!!.contains("SKIPPED"), "Expected SKIPPED in message: ${error.message}")
            assertTrue(error.message!!.contains("DisabledSuite"), "Expected container name in message: ${error.message}")
        }
    }

    private fun withRequiredFlavours(
        value: String?,
        block: () -> Unit,
    ) {
        val key = CanonicalScenarioCatalog.REQUIRED_FLAVOURS_PROPERTY
        val previous = System.getProperty(key)
        try {
            if (value == null) {
                System.clearProperty(key)
            } else {
                System.setProperty(key, value)
            }
            block()
        } finally {
            if (previous == null) {
                System.clearProperty(key)
            } else {
                System.setProperty(key, previous)
            }
        }
    }

    private fun fakeSession(): Pair<LauncherSession, MutableList<TestExecutionListener>> {
        val registered = mutableListOf<TestExecutionListener>()
        val launcher =
            object : Launcher {
                override fun registerLauncherDiscoveryListeners(vararg listeners: org.junit.platform.launcher.LauncherDiscoveryListener) = throw UnsupportedOperationException("unused in test")

                override fun registerTestExecutionListeners(vararg listeners: TestExecutionListener) {
                    registered.addAll(listeners)
                }

                override fun discover(discoveryRequest: org.junit.platform.launcher.LauncherDiscoveryRequest): TestPlan = throw UnsupportedOperationException("unused in test")

                override fun execute(
                    discoveryRequest: org.junit.platform.launcher.LauncherDiscoveryRequest,
                    vararg listeners: TestExecutionListener,
                ) = throw UnsupportedOperationException("unused in test")

                override fun execute(
                    testPlan: TestPlan,
                    vararg listeners: TestExecutionListener,
                ) = throw UnsupportedOperationException("unused in test")

                override fun execute(executionRequest: org.junit.platform.launcher.LauncherExecutionRequest) = throw UnsupportedOperationException("unused in test")
            }
        val session =
            object : LauncherSession {
                override fun getLauncher(): Launcher = launcher

                override fun getStore(): org.junit.platform.engine.support.store.NamespacedHierarchicalStore<
                    org.junit.platform.engine.support.store.Namespace,
                > =
                    throw UnsupportedOperationException("unused in test")

                override fun close() = Unit
            }
        return session to registered
    }

    private fun testIdentifier(
        id: String,
        displayName: String,
        tags: Set<String>,
    ): TestIdentifier {
        val descriptor =
            object : AbstractTestDescriptor(
                UniqueId.forEngine("fake-engine").append("test", id),
                displayName,
                null as TestSource?,
            ) {
                override fun getType(): TestDescriptor.Type = TestDescriptor.Type.TEST

                override fun getTags(): Set<TestTag> = tags.mapTo(LinkedHashSet(), TestTag::create)
            }
        return TestIdentifier.from(descriptor)
    }
}
