package io.mazewall

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.readText

/**
 * Verifies two test-quality invariants across core modules without relying on fragile regex checks:
 * 1. Every `@Test` / `@ParameterizedTest` / `@RepeatedTest` method in compiled unit test classes
 *    transitively calls a recognized assertion, exception-expectation, property-check, or Lincheck sink.
 * 2. The total count of `Thread.sleep(...)` calls across core test source trees cannot grow past its
 *    reviewed fixture-hold floor.
 */
class TestAssertionReachabilityArchitectureTest {
    @Test
    fun `every compiled unit test method transitively reaches a verifier sink`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val classDirs =
            CORE_UNIT_TEST_CLASS_DIRS
                .map(repoRoot::resolve)
                .filter(Files::isDirectory)
        assertTrue(classDirs.isNotEmpty(), "Expected compiled unit test class directories under $repoRoot")

        val classFile = ClassFile.of()
        val testMethods = mutableListOf<MethodRef>()
        val callGraph = mutableMapOf<MethodRef, Set<MethodRef>>()
        val methodsByOwner = mutableMapOf<String, MutableSet<MethodRef>>()

        for (dir in classDirs) {
            Files.walk(dir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) && it.extension == "class" }
                    .forEach { file ->
                        val model = classFile.parse(Files.readAllBytes(file))
                        val owner = model.thisClass().asInternalName()
                        for (method in model.methods()) {
                            val ref = MethodRef(owner, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
                            if (isJunitTestMethod(method)) {
                                testMethods.add(ref)
                            }
                            callGraph[ref] = invokedTargets(method)
                            methodsByOwner.getOrPut(owner) { mutableSetOf() }.add(ref)
                        }
                    }
            }
        }

        assertTrue(testMethods.isNotEmpty(), "Expected discovered @Test methods")
        val offenders =
            testMethods
                .filterNot { reachesVerifier(it, callGraph, methodsByOwner) }
                .map { "${it.owner}#${it.name}${it.descriptor}" }
                .sorted()

        assertTrue(
            offenders.isEmpty(),
            "Found ${offenders.size} unit test(s) that do not transitively invoke any assertion/verification sink:\n" +
                offenders.joinToString("\n") { "  - $it" },
        )
    }

    @Test
    fun `Thread sleep usage in core test sources does not exceed reviewed fixture floor`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val sleepRegex = Regex("""\bThread\.sleep\s*\(""")
        val found = mutableListOf<String>()
        for (rel in CORE_TEST_SOURCE_ROOTS) {
            val root = repoRoot.resolve(rel)
            if (!Files.isDirectory(root)) continue
            Files.walk(root).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) && (it.extension == "kt" || it.extension == "java") }
                    .forEach { file ->
                        file.readText().lines().forEachIndexed { idx, line ->
                            if (sleepRegex.containsMatchIn(line)) {
                                found.add("${repoRoot.relativize(file)}:${idx + 1}")
                            }
                        }
                    }
            }
        }
        assertTrue(
            found.size <= MAX_ALLOWED_THREAD_SLEEP_SITES,
            "Thread.sleep count (${found.size}) exceeded reviewed fixture floor ($MAX_ALLOWED_THREAD_SLEEP_SITES):\n" +
                found.sorted().joinToString("\n") { "  - $it" },
        )
    }

    private fun isJunitTestMethod(method: MethodModel): Boolean {
        val annos = method.findAttribute(Attributes.runtimeVisibleAnnotations()).orElse(null) ?: return false
        return annos.annotations().any { ann ->
            ann.classSymbol().descriptorString() in TEST_ANNOTATIONS
        }
    }

    private fun invokedTargets(method: MethodModel): Set<MethodRef> {
        val code = method.findAttribute(Attributes.code()).orElse(null) ?: return emptySet()
        val targets = mutableSetOf<MethodRef>()
        for (el in code.elementList()) {
            when (el) {
                is InvokeInstruction -> {
                    targets.add(
                        MethodRef(
                            el.owner().asInternalName(),
                            el.name().stringValue(),
                            el.typeSymbol().descriptorString(),
                        ),
                    )
                }

                is InvokeDynamicInstruction -> {
                    for (arg in el.bootstrapArgs()) {
                        if (arg is DirectMethodHandleDesc) {
                            val desc = arg.owner().descriptorString()
                            if (desc.startsWith("L") && desc.endsWith(";")) {
                                val internalOwner = desc.substring(1, desc.length - 1)
                                targets.add(MethodRef(internalOwner, arg.methodName(), arg.lookupDescriptor()))
                            }
                        }
                    }
                }

                else -> Unit
            }
        }
        return targets
    }

    private fun reachesVerifier(
        start: MethodRef,
        callGraph: Map<MethodRef, Set<MethodRef>>,
        methodsByOwner: Map<String, Set<MethodRef>>,
    ): Boolean {
        val visited = HashSet<MethodRef>()
        val queue = ArrayDeque<MethodRef>()
        queue.addLast(start)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            if (!visited.add(current)) continue
            val targets = callGraph[current] ?: continue
            for (target in targets) {
                if (isVerifierTarget(target)) return true
                if (target in callGraph && target !in visited) {
                    queue.addLast(target)
                }
                if (target.name == "<init>" && target.owner.startsWith("${current.owner}$")) {
                    methodsByOwner[target.owner]
                        ?.filter { it !in visited }
                        ?.forEach(queue::addLast)
                }
            }
        }
        return false
    }

    private fun isVerifierTarget(ref: MethodRef): Boolean {
        val owner = ref.owner
        val name = ref.name
        if (VERIFIER_OWNER_PREFIXES.any(owner::startsWith)) return true
        val lowerName = name.lowercase(java.util.Locale.ROOT)
        return VERIFIER_METHOD_PREFIXES.any(lowerName::startsWith)
    }

    private data class MethodRef(
        val owner: String,
        val name: String,
        val descriptor: String,
    )

    private companion object {
        // Reviewed genuine workload/timeout/interrupt holds and standalone fixture files across core test roots.
        const val MAX_ALLOWED_THREAD_SLEEP_SITES = 26

        val TEST_ANNOTATIONS =
            setOf(
                "Lorg/junit/jupiter/api/Test;",
                "Lorg/junit/jupiter/params/ParameterizedTest;",
                "Lorg/junit/jupiter/api/RepeatedTest;",
                "Lorg/junit/jupiter/api/TestFactory;",
                "Lcom/tngtech/archunit/junit/ArchTest;",
            )

        val VERIFIER_OWNER_PREFIXES =
            listOf(
                "org/junit/jupiter/api/Assertions",
                "org/junit/jupiter/api/Assumptions",
                "kotlin/test/",
                "io/kotest/",
                "org/jetbrains/lincheck/",
                "com/tngtech/archunit/",
                "org/assertj/",
                "java/lang/AssertionError",
                "kotlin/PreconditionsKt",
            )

        val VERIFIER_METHOD_PREFIXES =
            listOf(
                "assert",
                "verify",
                "fail",
                "expect",
                "check",
                "require",
                "should",
            )

        val CORE_UNIT_TEST_CLASS_DIRS =
            listOf(
                "platform/build/classes/kotlin/test",
                "platform/build/classes/java/test",
                "enforcer/build/classes/kotlin/test",
                "enforcer/build/classes/java/test",
                "profiler/build/classes/kotlin/test",
                "profiler/build/classes/java/test",
                "portals/runtime/build/classes/kotlin/test",
                "portals/codegen/build/classes/kotlin/test",
                "portals/codegen/build/classes/java/test",
                "portals/worker/build/classes/kotlin/test",
                "sbob/schema/build/classes/kotlin/test",
                "sbob/core/build/classes/kotlin/test",
                "sbob/graalvm-feature/build/classes/kotlin/test",
                "sbob/cli/build/classes/kotlin/test",
                "sbob/gradle-plugin/build/classes/kotlin/test",
                "sbob/runtime/build/classes/kotlin/test",
                "sbob/agent/build/classes/kotlin/test",
                "sbob/spring-boot/build/classes/kotlin/test",
            )

        val CORE_TEST_SOURCE_ROOTS =
            listOf(
                "platform/src/test",
                "platform/src/integrationTest",
                "enforcer/src/test",
                "enforcer/src/integrationTest",
                "enforcer/src/freshJvmTest",
                "enforcer/src/confinedIntegrationTest",
                "profiler/src/test",
                "profiler/src/integrationTest",
                "profiler/src/freshJvmTest",
                "portals/runtime/src/test",
                "portals/runtime/src/integrationTest",
                "portals/codegen/src/test",
                "portals/worker/src/test",
                "portals/worker/src/integrationTest",
                "sbob/schema/src/test",
                "sbob/core/src/test",
                "sbob/graalvm-feature/src/test",
                "sbob/cli/src/test",
                "sbob/gradle-plugin/src/test",
                "sbob/runtime/src/test",
                "sbob/agent/src/test",
                "sbob/spring-boot/src/test",
            )
    }
}
