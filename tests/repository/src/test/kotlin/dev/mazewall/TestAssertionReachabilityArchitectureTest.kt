package dev.mazewall

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.FieldInstruction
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
        val superClassByOwner = mutableMapOf<String, String>()

        for (dir in classDirs) {
            Files.walk(dir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) && it.extension == "class" }
                    .forEach { file ->
                        val model = classFile.parse(Files.readAllBytes(file))
                        val owner = model.thisClass().asInternalName()
                        model.superclass().ifPresent { superClass ->
                            superClassByOwner[owner] = superClass.asInternalName()
                        }
                        for (method in model.methods()) {
                            val ref = MethodRef(owner, method.methodName().stringValue(), method.methodTypeSymbol().descriptorString())
                            if (isJunitTestMethod(method)) {
                                testMethods.add(ref)
                            }
                            callGraph[ref] = invokedTargets(method, owner)
                            methodsByOwner.getOrPut(owner) { mutableSetOf() }.add(ref)
                        }
                    }
            }
        }

        assertTrue(testMethods.isNotEmpty(), "Expected discovered @Test methods")
        val offenders =
            testMethods
                .filterNot { reachesVerifier(it, callGraph, methodsByOwner, superClassByOwner) }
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

    private fun invokedTargets(
        method: MethodModel,
        owner: String,
    ): Set<MethodRef> {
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

                is FieldInstruction -> {
                    val fieldOwner = el.owner().asInternalName()
                    if (fieldOwner.startsWith("$owner$")) {
                        targets.add(MethodRef(fieldOwner, "<init>", "()V"))
                    }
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

    private fun resolveTarget(
        target: MethodRef,
        callGraph: Map<MethodRef, Set<MethodRef>>,
        superClassByOwner: Map<String, String>,
    ): MethodRef? {
        if (target in callGraph) return target
        var superOwner = superClassByOwner[target.owner]
        while (superOwner != null) {
            val candidate = MethodRef(superOwner, target.name, target.descriptor)
            if (candidate in callGraph) return candidate
            superOwner = superClassByOwner[superOwner]
        }
        return null
    }

    private fun reachesVerifier(
        start: MethodRef,
        callGraph: Map<MethodRef, Set<MethodRef>>,
        methodsByOwner: Map<String, Set<MethodRef>>,
        superClassByOwner: Map<String, String>,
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
                val resolved = resolveTarget(target, callGraph, superClassByOwner)
                if (resolved != null && resolved !in visited) {
                    queue.addLast(resolved)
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
        if (owner.startsWith("kotlin/jvm/internal/Intrinsics")) return false
        return VERIFIER_OWNER_PREFIXES.any(owner::startsWith)
    }

    @Test
    fun `negative canary rejects zero-assertion method calling Intrinsics checkNotNullExpressionValue`() {
        val className = "dev/mazewall/SyntheticZeroAssertionCanary"
        val classDesc = java.lang.constant.ClassDesc
            .ofInternalName(className)
        val intrinsicsDesc = java.lang.constant.ClassDesc
            .ofInternalName("kotlin/jvm/internal/Intrinsics")
        val checkMethodDesc = java.lang.constant.MethodTypeDesc
            .ofDescriptor("(Ljava/lang/Object;Ljava/lang/String;)V")
        val bytes =
            java.lang.classfile.ClassFile
                .of()
                .build(classDesc) { builder ->
                    builder.withMethodBody(
                        "zeroAssertion",
                        java.lang.constant.ConstantDescs.MTD_void,
                        java.lang.classfile.ClassFile.ACC_PUBLIC,
                    ) { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokestatic(intrinsicsDesc, "checkNotNullExpressionValue", checkMethodDesc)
                        code.return_()
                    }
                }
        val parsed =
            java.lang.classfile.ClassFile
                .of()
                .parse(bytes)
        val callGraph = HashMap<MethodRef, Set<MethodRef>>()
        val methodsByOwner = HashMap<String, Set<MethodRef>>()
        val methodRefs = HashSet<MethodRef>()
        for (method in parsed.methods()) {
            val ref = MethodRef(className, method.methodName().stringValue(), method.methodType().stringValue())
            methodRefs.add(ref)
            val targets = HashSet<MethodRef>()
            method.code().ifPresent { code ->
                for (element in code) {
                    if (element is java.lang.classfile.instruction.InvokeInstruction) {
                        targets.add(MethodRef(element.owner().asInternalName(), element.name().stringValue(), element.type().stringValue()))
                    }
                }
            }
            callGraph[ref] = targets
        }
        methodsByOwner[className] = methodRefs
        val start = MethodRef(className, "zeroAssertion", "()V")
        assertFalse(
            reachesVerifier(start, callGraph, methodsByOwner, emptyMap()),
            "Intrinsics.checkNotNullExpressionValue must never satisfy assertion reachability",
        )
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
                "org/junit/jupiter/api/AssertionFailureBuilder",
                "org/junit/jupiter/api/Assumptions",
                "org/opentest4j/",
                "kotlin/test/",
                "io/kotest/",
                "org/jetbrains/lincheck/",
                "com/tngtech/archunit/",
                "org/assertj/",
                "java/lang/AssertionError",
                "kotlin/PreconditionsKt",
                "dev/mazewall/core/ResourceLeakAssertions",
                "dev/mazewall/core/FaultMatrix",
                "dev/mazewall/core/StateMachineModelChecker",
                "dev/mazewall/enforcer/api/IsolatedProcessTester",
                "dev/mazewall/testing/",
                "dev/mazewall/kernelhound/",
            )

        val CORE_UNIT_TEST_CLASS_DIRS =
            listOf(
                "platform/build/classes/kotlin/test",
                "platform/build/classes/java/test",
                "enforcer/build/classes/kotlin/test",
                "enforcer/build/classes/java/test",
                "profiler/build/classes/kotlin/test",
                "profiler/build/classes/java/test",
                "kernelhound/build/classes/kotlin/test",
                "kernelhound/build/classes/java/test",
                "portals/runtime/build/classes/kotlin/test",
                "portals/codegen/build/classes/kotlin/test",
                "portals/codegen/build/classes/java/test",
                "portals/worker/build/classes/kotlin/test",
                "sbob/schema/build/classes/kotlin/test",
                "sbob/core/build/classes/kotlin/test",
                "sbob/graalvm-feature/build/classes/kotlin/test",
                "sbob/cli/build/classes/kotlin/test",
                "sbob/gradle-plugin/build/classes/kotlin/test",
                "sbob/maven-plugin/build/classes/java/test",
                "sbob/runtime/build/classes/kotlin/test",
                "sbob/agent/build/classes/kotlin/test",
                "sbob/spring-boot/build/classes/kotlin/test",
                "sbob/adapters/build/classes/kotlin/test",
                "sbob/micronaut/build/classes/java/test",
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
                "kernelhound/src/test",
                "kernelhound/src/integrationTest",
                "kernelhound/src/freshJvmTest",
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
                "sbob/maven-plugin/src/test",
                "sbob/runtime/src/test",
                "sbob/agent/src/test",
                "sbob/spring-boot/src/test",
                "sbob/adapters/src/test",
                "sbob/micronaut/src/test",
            )
    }
}
