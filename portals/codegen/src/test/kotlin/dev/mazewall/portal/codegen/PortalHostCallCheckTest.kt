package dev.mazewall.portal.codegen

import org.gradle.api.GradleException
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.nio.file.Files
import java.nio.file.Path
import java.util.stream.Stream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PortalHostCallCheckTest {
    @TempDir
    lateinit var tempDir: Path

    @ParameterizedTest(name = "PortalJvmMethod accepts valid symbol ({0})")
    @MethodSource("validMethods")
    fun `PortalJvmMethod validate accepts valid class and array owners`(
        label: String,
        owner: String,
        name: String,
        descriptor: String,
    ) {
        val method = PortalJvmMethod(owner, name, descriptor)
        method.validate()
        assertEquals("$owner.$name$descriptor", method.toString(), label)
    }

    @ParameterizedTest(name = "PortalJvmMethod rejects invalid symbol ({0})")
    @MethodSource("invalidMethods")
    fun `PortalJvmMethod validate rejects invalid owner name or descriptor`(
        label: String,
        owner: String,
        name: String,
        descriptor: String,
    ) {
        val method = PortalJvmMethod(owner, name, descriptor)
        assertFailsWith<IllegalArgumentException>(label) {
            method.validate()
        }
    }

    @ParameterizedTest(name = "PortalHostCallCheckTask rejects invalid rules ({0})")
    @MethodSource("invalidRuleSets")
    fun `verify rejects invalid rule sets`(
        label: String,
        rules: List<PortalHostCallRule>,
    ) {
        val task = createTask()
        task.rules.set(rules)
        assertFailsWith<IllegalArgumentException>(label) {
            task.verify()
        }
    }

    @Test
    fun `verify scans class bytes and enforces allowedCallers`() {
        val classesDir = tempDir.resolve("classes")
        val targetPath = classesDir.resolve("dev/mazewall/portal/codegen/HostCallFixture.class")
        Files.createDirectories(targetPath.parent)
        val classBytes =
            requireNotNull(HostCallFixture::class.java.getResourceAsStream("HostCallFixture.class")) {
                "HostCallFixture.class must be present on test classpath"
            }.use { it.readAllBytes() }
        Files.write(targetPath, classBytes)

        val forbiddenTarget = PortalJvmMethod("java/lang/Integer", "toHexString", "(I)Ljava/lang/String;")
        val fixtureCaller = PortalJvmMethod("dev/mazewall/portal/codegen/HostCallFixture", "invokeTarget", "(I)Ljava/lang/String;")

        val task = createTask()
        task.hostClasses.from(classesDir.toFile())

        // Non-matching rule passes
        task.rules.set(
            listOf(
                PortalHostCallRule(
                    target = PortalJvmMethod("java/lang/Long", "toHexString", "(J)Ljava/lang/String;"),
                    portalEntry = "LongHexPortal",
                ),
            ),
        )
        task.verify()

        // Matching rule without allowedCaller fails with diagnostic
        task.rules.set(listOf(PortalHostCallRule(target = forbiddenTarget, portalEntry = "HexPortal")))
        val failure = assertFailsWith<GradleException> { task.verify() }
        assertTrue(failure.message.orEmpty().contains("Prohibited Portal host calls:"), failure.message)
        assertTrue(failure.message.orEmpty().contains(fixtureCaller.toString()), failure.message)
        assertTrue(failure.message.orEmpty().contains(forbiddenTarget.toString()), failure.message)
        assertTrue(failure.message.orEmpty().contains("HexPortal"), failure.message)

        // Matching rule with explicit allowedCaller passes
        task.rules.set(
            listOf(
                PortalHostCallRule(
                    target = forbiddenTarget,
                    portalEntry = "HexPortal",
                    allowedCallers = listOf(fixtureCaller),
                ),
            ),
        )
        task.verify()
    }

    @Test
    fun `configurePortalHostCallCheck registers extension and task when java plugin is applied`() {
        val project = ProjectBuilder.builder().withProjectDir(tempDir.toFile()).build()
        project.pluginManager.apply("java")
        configurePortalHostCallCheck(project)

        assertNotNull(project.extensions.findByName("portalHostCalls"))
        assertNotNull(project.tasks.findByName("portalHostCallCheck"))
    }

    private fun createTask(): PortalHostCallCheckTask {
        val project = ProjectBuilder.builder().withProjectDir(tempDir.resolve("proj-${System.nanoTime()}").toFile()).build()
        return project.tasks.register("portalHostCallCheck", PortalHostCallCheckTask::class.java).get()
    }

    private companion object {
        val VALID_TARGET = PortalJvmMethod("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;")

        @JvmStatic
        fun validMethods(): Stream<Arguments> =
            Stream.of(
                Arguments.of("class-owner", "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;"),
                Arguments.of("array-owner", "[Ljava/lang/String;", "clone", "()Ljava/lang/Object;"),
            )

        @JvmStatic
        fun invalidMethods(): Stream<Arguments> =
            Stream.of(
                Arguments.of("blank-name", "java/lang/Object", "", "()V"),
                Arguments.of("dot-in-name", "java/lang/Object", "a.b", "()V"),
                Arguments.of("slash-in-name", "java/lang/Object", "a/b", "()V"),
                Arguments.of("semicolon-in-name", "java/lang/Object", "a;b", "()V"),
                Arguments.of("bracket-in-name", "java/lang/Object", "a[b", "()V"),
                Arguments.of("bad-descriptor", "java/lang/Object", "run", "not-a-descriptor"),
                Arguments.of("bad-owner", "java.lang.Object", "run", "()V"),
            )

        @JvmStatic
        fun invalidRuleSets(): Stream<Arguments> =
            Stream.of(
                Arguments.of("empty-rules", emptyList<PortalHostCallRule>()),
                Arguments.of(
                    "duplicate-targets",
                    listOf(
                        PortalHostCallRule(VALID_TARGET, "EntryA"),
                        PortalHostCallRule(VALID_TARGET, "EntryB"),
                    ),
                ),
                Arguments.of("blank-portal-entry", listOf(PortalHostCallRule(VALID_TARGET, "   "))),
                Arguments.of(
                    "invalid-target-descriptor",
                    listOf(PortalHostCallRule(PortalJvmMethod("java/lang/Object", "foo", "bad"), "Entry")),
                ),
                Arguments.of(
                    "invalid-allowed-caller",
                    listOf(
                        PortalHostCallRule(
                            target = VALID_TARGET,
                            portalEntry = "Entry",
                            allowedCallers = listOf(PortalJvmMethod("java/lang/Object", "bad.name", "()V")),
                        ),
                    ),
                ),
            )
    }
}

private class HostCallFixture {
    fun invokeTarget(value: Int): String = Integer.toHexString(value)
}
