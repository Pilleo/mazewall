package io.mazewall.enforcer.api

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel
import java.lang.classfile.instruction.FieldInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Files
import java.nio.file.Path

/**
 * Fast bytecode verification of test-isolation and FFM boundaries across compiled test classes.
 *
 * Uses JDK 25's built-in `java.lang.classfile` parser instead of ArchUnit's multi-hundred-MB
 * reflection graph so `:enforcer:test` checks all compiled test classes in milliseconds.
 */
class TestArchitectureTest {
    @Test
    fun `process-wide containment must only be called in isolated processes`() {
        val classes = loadCompiledTestClasses()
        val violations = findProcessContainmentViolations(classes)
        assertTrue(violations.isEmpty()) {
            "Test methods calling installOnProcess in-process (use IsolatedProcessTester):\n${violations.joinToString("\n")}"
        }
    }

    @Test
    fun `ffm api must be isolated to ffi package across test classes`() {
        val classes = loadCompiledTestClasses()
        val violations = findTestFfmViolations(classes)
        assertTrue(violations.isEmpty()) {
            "Test classes outside io.mazewall.ffi.. referencing java.lang.foreign..:\n${violations.joinToString("\n")}"
        }
    }

    @Test
    fun `containment rule detects synthetic test calling installOnProcess`() {
        val bytecode =
            ClassFile.of().build(ClassDesc.of("io.mazewall.synthetic.BadIsolationTest")) { cb ->
                cb.withMethod("bad", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { mb ->
                    mb.with(
                        java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute.of(
                            java.lang.classfile.Annotation
                                .of(ClassDesc.of("org.junit.jupiter.api.Test")),
                        ),
                    )
                    mb.withCode { code ->
                        code.aload(0)
                        code.invokevirtual(
                            ClassDesc.of("io.mazewall.enforcer.api.ContainedExecutors"),
                            "installOnProcess",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        val model = ClassFile.of().parse(bytecode)
        val violations = findProcessContainmentViolations(listOf(model))
        assertTrue(violations.isNotEmpty()) { "Expected installOnProcess violation on synthetic @Test class" }
    }

    @Test
    fun `ffm rule detects synthetic test referencing java lang foreign`() {
        val ffmArena = "Ljava/lang/" + "foreign/Arena;"
        val bytecode =
            ClassFile.of().build(ClassDesc.of("io.mazewall.synthetic.BadFfmTest")) { cb ->
                cb.withMethod("bad", MethodTypeDesc.ofDescriptor("($ffmArena)V"), ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code -> code.return_() }
                }
            }
        val model = ClassFile.of().parse(bytecode)
        val violations = findTestFfmViolations(listOf(model))
        assertTrue(violations.isNotEmpty()) { "Expected FFM isolation violation on synthetic class" }
    }

    private fun loadCompiledTestClasses(): List<ClassModel> {
        val classpathEntries = System.getProperty("java.class.path").split(File.pathSeparator)
        val testRoots =
            classpathEntries
                .asSequence()
                .map { Path.of(it) }
                .filter { path ->
                    val normalized = path
                        .toAbsolutePath()
                        .normalize()
                        .toString()
                        .replace(File.separatorChar, '/')
                    Files.isDirectory(path) && normalized.contains("/build/classes/") && normalized.endsWith("/test")
                }.distinct()
                .toList()
        check(testRoots.isNotEmpty()) { "No compiled test output directories found on java.class.path" }

        val classFile = ClassFile.of()
        val loaded = mutableListOf<ClassModel>()
        for (root in testRoots) {
            val packageDir = root.resolve("io/mazewall")
            if (!Files.isDirectory(packageDir)) continue
            Files.walk(packageDir).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
                    .forEach { file -> loaded.add(classFile.parse(file)) }
            }
        }
        check(loaded.size >= 100) { "Expected >= 100 compiled io.mazewall test classes, found ${loaded.size}" }
        return loaded
    }

    private fun findProcessContainmentViolations(classes: List<ClassModel>): List<String> {
        val violations = mutableListOf<String>()
        for (model in classes) {
            val owner = model.thisClass().asInternalName()
            if (owner in EXEMPT_ISOLATION_TEST_CLASSES) continue
            for (method in model.methods()) {
                if (!hasJunitTestAnnotation(method)) continue
                violations.addAll(findInstallOnProcessCalls(owner, method))
            }
        }
        return violations
    }

    private fun hasJunitTestAnnotation(method: MethodModel): Boolean {
        val annotations = method.findAttribute(Attributes.runtimeVisibleAnnotations()).orElse(null) ?: return false
        return annotations.annotations().any { it.className().stringValue() == JUNIT_TEST_DESCRIPTOR }
    }

    private fun findInstallOnProcessCalls(
        owner: String,
        method: MethodModel,
    ): List<String> {
        val code = method.code().orElse(null) ?: return emptyList()
        return code
            .elementList()
            .asSequence()
            .filterIsInstance<InvokeInstruction>()
            .filter { invoke ->
                val targetName = invoke.name().stringValue()
                val targetOwner = invoke.owner().asInternalName()
                (targetName == "installOnProcess" || targetName.startsWith("installOnProcess\$")) &&
                    targetOwner in CONTAINMENT_OWNERS
            }.map { invoke ->
                "${owner.replace('/', '.')}.${method.methodName().stringValue()} calls " +
                    "${invoke.owner().asInternalName()}.${invoke.name().stringValue()}"
            }.toList()
    }

    private fun findTestFfmViolations(classes: List<ClassModel>): List<String> {
        val ffmPrefix = "java/lang/foreign/"
        val violations = mutableListOf<String>()
        for (model in classes) {
            val owner = model.thisClass().asInternalName()
            if (!owner.startsWith("io/mazewall/") || owner.startsWith("io/mazewall/ffi/")) continue
            val declaredViolation =
                model
                    .superclass()
                    .orElse(null)
                    ?.asInternalName()
                    ?.startsWith(ffmPrefix) == true ||
                    model.interfaces().any { it.asInternalName().startsWith(ffmPrefix) } ||
                    model.fields().any { ffmPrefix in it.fieldType().stringValue() } ||
                    model.methods().any { ffmPrefix in it.methodType().stringValue() }
            val codeViolation =
                model.methods().any { method ->
                    method.code().orElse(null)?.elementList()?.any { element ->
                        when (element) {
                            is InvokeInstruction -> element.owner().asInternalName().startsWith(ffmPrefix)
                            is FieldInstruction -> element.owner().asInternalName().startsWith(ffmPrefix)
                            else -> false
                        }
                    } == true
                }
            if (declaredViolation || codeViolation) {
                violations.add("${owner.replace('/', '.')} references java.lang.foreign..")
            }
        }
        return violations
    }

    companion object {
        private const val JUNIT_TEST_DESCRIPTOR = "Lorg/junit/jupiter/api/Test;"
        private val EXEMPT_ISOLATION_TEST_CLASSES =
            setOf(
                "io/mazewall/enforcer/api/IsolatedTestRunner",
                "io/mazewall/seccomp/PureJavaBpfEngineThreadStateSynchronizationTest",
            )
        private val CONTAINMENT_OWNERS =
            setOf(
                "io/mazewall/enforcer/api/ContainedExecutors",
                "io/mazewall/enforcer/api/ContainedExecutors\$Companion",
                "io/mazewall/seccomp/PureJavaBpfEngine",
                "io/mazewall/seccomp/PureJavaBpfEngine\$Companion",
                "io/mazewall/seccomp/SeccompEngine",
            )
    }
}
