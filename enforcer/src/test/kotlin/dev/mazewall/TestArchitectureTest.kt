package dev.mazewall.enforcer.api

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.lang.classfile.Annotation
import java.lang.classfile.AnnotationElement
import java.lang.classfile.AnnotationValue
import java.lang.classfile.AttributedElement
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.MethodModel
import java.lang.classfile.attribute.RuntimeVisibleAnnotationsAttribute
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
            "Test classes outside dev.mazewall.ffi.. referencing java.lang.foreign..:\n${violations.joinToString("\n")}"
        }
    }

    @Test
    fun `containment rule detects synthetic test calling installOnProcess`() {
        val bytecode =
            ClassFile.of().build(ClassDesc.of("dev.mazewall.synthetic.BadIsolationTest")) { cb ->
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
                            ClassDesc.of("dev.mazewall.enforcer.api.ContainedExecutors"),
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
            ClassFile.of().build(ClassDesc.of("dev.mazewall.synthetic.BadFfmTest")) { cb ->
                cb.withMethod("bad", MethodTypeDesc.ofDescriptor("($ffmArena)V"), ClassFile.ACC_PUBLIC) { mb ->
                    mb.withCode { code -> code.return_() }
                }
            }
        val model = ClassFile.of().parse(bytecode)
        val violations = findTestFfmViolations(listOf(model))
        assertTrue(violations.isNotEmpty()) { "Expected FFM isolation violation on synthetic class" }
    }

    @Test
    fun `concurrent tests must declare process descriptor lock`() {
        val classes = loadCompiledTestClasses()
        val violations = findConcurrentDescriptorLockViolations(classes)
        assertTrue(violations.isEmpty()) {
            "Concurrent test methods missing @UsesProcessDescriptors / @GuardProcessDescriptors / @Isolated:\n" +
                violations.joinToString("\n")
        }
    }

    @Test
    fun `concurrent descriptor lock rule detects synthetic concurrent test without lock`() {
        val concurrentAnnotation =
            Annotation.of(
                ClassDesc.of("org.junit.jupiter.api.parallel.Execution"),
                AnnotationElement.of(
                    "value",
                    AnnotationValue.ofEnum(
                        ClassDesc.of("org.junit.jupiter.api.parallel.ExecutionMode"),
                        "CONCURRENT",
                    ),
                ),
            )
        val bytecode =
            ClassFile.of().build(ClassDesc.of("dev.mazewall.synthetic.BadConcurrentTest")) { cb ->
                cb.with(RuntimeVisibleAnnotationsAttribute.of(concurrentAnnotation))
                cb.withMethod("bad", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC) { mb ->
                    mb.with(RuntimeVisibleAnnotationsAttribute.of(Annotation.of(ClassDesc.of("org.junit.jupiter.api.Test"))))
                    mb.withCode { code -> code.return_() }
                }
            }
        val model = ClassFile.of().parse(bytecode)
        val violations = findConcurrentDescriptorLockViolations(listOf(model))
        assertTrue(violations.isNotEmpty()) {
            "Expected missing process-descriptor lock violation on synthetic concurrent @Test class"
        }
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
            val packageDir = root.resolve("dev/mazewall")
            if (!Files.isDirectory(packageDir)) continue
            Files.walk(packageDir).use { paths ->
                paths
                    .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
                    .forEach { file -> loaded.add(classFile.parse(file)) }
            }
        }
        check(loaded.size >= 100) { "Expected >= 100 compiled dev.mazewall test classes, found ${loaded.size}" }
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

    private fun hasJunitTestAnnotation(method: MethodModel): Boolean = annotationsOf(method).any { it.className().stringValue() in JUNIT_TEST_DESCRIPTORS }

    private fun annotationsOf(element: AttributedElement): List<Annotation> =
        element
            .findAttribute(Attributes.runtimeVisibleAnnotations())
            .orElse(null)
            ?.annotations()
            .orEmpty()

    private fun hasDescriptorLock(element: AttributedElement): Boolean = annotationsOf(element).any { it.className().stringValue() in PROCESS_DESCRIPTOR_LOCK_DESCRIPTORS }

    private fun hasConcurrentExecution(element: AttributedElement): Boolean =
        annotationsOf(element).any { annotation ->
            annotation.className().stringValue() == JUNIT_EXECUTION_DESCRIPTOR &&
                annotation.elements().any { member ->
                    member.name().stringValue() == "value" &&
                        (member.value() as? AnnotationValue.OfEnum)?.constantName()?.stringValue() == "CONCURRENT"
                }
        }

    private fun findConcurrentDescriptorLockViolations(classes: List<ClassModel>): List<String> {
        val violations = mutableListOf<String>()
        for (model in classes) {
            val testMethods = model.methods().filter(::hasJunitTestAnnotation)
            if (testMethods.isEmpty()) continue
            val classConcurrent = hasConcurrentExecution(model)
            val classLocked = hasDescriptorLock(model)
            if (classLocked) continue
            val ownerName = model.thisClass().asInternalName().replace('/', '.')
            for (method in testMethods) {
                val isConcurrent = classConcurrent || hasConcurrentExecution(method)
                if (isConcurrent && !hasDescriptorLock(method)) {
                    violations.add("$ownerName.${method.methodName().stringValue()} uses @Execution(CONCURRENT) without a descriptor lock")
                }
            }
        }
        return violations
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
            if (!owner.startsWith("dev/mazewall/") || owner.startsWith("dev/mazewall/ffi/")) continue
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
        private val JUNIT_TEST_DESCRIPTORS =
            setOf(
                "Lorg/junit/jupiter/api/Test;",
                "Lorg/junit/jupiter/params/ParameterizedTest;",
                "Lorg/junit/jupiter/api/RepeatedTest;",
                "Lorg/junit/jupiter/api/TestFactory;",
            )
        private const val JUNIT_EXECUTION_DESCRIPTOR = "Lorg/junit/jupiter/api/parallel/Execution;"
        private val PROCESS_DESCRIPTOR_LOCK_DESCRIPTORS =
            setOf(
                "Ldev/mazewall/platform/lifecycle/UsesProcessDescriptors;",
                "Ldev/mazewall/platform/lifecycle/GuardProcessDescriptors;",
                "Lorg/junit/jupiter/api/parallel/Isolated;",
            )
        private val EXEMPT_ISOLATION_TEST_CLASSES =
            setOf(
                "dev/mazewall/enforcer/api/IsolatedTestRunner",
                "dev/mazewall/seccomp/PureJavaBpfEngineThreadStateSynchronizationTest",
            )
        private val CONTAINMENT_OWNERS =
            setOf(
                "dev/mazewall/enforcer/api/ContainedExecutors",
                "dev/mazewall/enforcer/api/ContainedExecutors\$Companion",
                "dev/mazewall/seccomp/PureJavaBpfEngine",
                "dev/mazewall/seccomp/PureJavaBpfEngine\$Companion",
                "dev/mazewall/seccomp/SeccompEngine",
            )
    }
}
