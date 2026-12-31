package dev.mazewall.detekt

import dev.detekt.api.Issue
import dev.detekt.api.Severity
import dev.detekt.tooling.api.AnalysisMode
import dev.detekt.tooling.api.DetektProvider
import dev.detekt.tooling.api.spec.ProcessingSpec
import dev.detekt.tooling.api.spec.RulesSpec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

class MazewallRegionAndCapabilityRulesTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `ForbiddenAmbientNativeAccess flags capability access but allows snapshot`() {
        val issues =
            analyze(
                """
                package dev.mazewall.platform.engine

                object LinuxNative {
                    val fileSystem: String = "fs"
                    fun snapshot(): String = "snap"
                }

                fun bad(): String = LinuxNative.fileSystem
                fun good(): String = LinuxNative.snapshot()
                """.trimIndent(),
                rule = "ForbiddenAmbientNativeAccess",
            )
        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("LinuxNative.fileSystem"))
    }

    @Test
    fun `NoEscapingConfinedSegment flags heap field escape and use return escape`() {
        val issues =
            analyze(
                """
                package dev.mazewall.ffi.memory

                class ConfinedSegment
                class NativeArena : AutoCloseable {
                    fun allocate(): ConfinedSegment = ConfinedSegment()
                    override fun close() = Unit
                    companion object {
                        fun ofConfined(): NativeArena = NativeArena()
                    }
                }

                class Holder(val bad: ConfinedSegment) {
                    fun escapeReturn(): ConfinedSegment = NativeArena.ofConfined().use { arena -> arena.allocate() }
                }

                @JvmInline
                value class Wrapper(val ok: ConfinedSegment)
                """.trimIndent(),
                rule = "NoEscapingConfinedSegment",
            )
        assertEquals(2, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoVirtualThreadContainmentCall flags install inside virtual thread but allows platform thread`() {
        val issues =
            analyze(
                """
                package dev.mazewall.seccomp

                object PureJavaBpfEngine {
                    fun install() = Unit
                }

                fun test() {
                    Thread.ofVirtual().start { PureJavaBpfEngine.install() }
                    Thread.ofPlatform().start { PureJavaBpfEngine.install() }
                }
                """.trimIndent(),
                rule = "NoVirtualThreadContainmentCall",
            )
        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("install"))
    }

    @Test
    fun `MustCaptureErrnoImmediately flags missing captureCallState and delayed errno read`() {
        val issues =
            analyze(
                """
                import java.lang.foreign.FunctionDescriptor
                import java.lang.foreign.Linker
                import java.lang.foreign.MemorySegment
                import java.lang.invoke.MethodHandle

                fun badDowncall(linker: Linker, addr: MemorySegment, fd: FunctionDescriptor) {
                    linker.downcallHandle(addr, fd)
                }

                fun goodDowncall(linker: Linker, addr: MemorySegment, fd: FunctionDescriptor) {
                    linker.downcallHandle(addr, fd, Linker.Option.captureCallState("errno"))
                }

                fun badOrder(mh: MethodHandle, captureState: MemorySegment) {
                    mh.invokeExact(captureState)
                    mh.invokeExact(captureState)
                    captureState.get(java.lang.foreign.ValueLayout.JAVA_INT, 0L)
                }

                fun goodOrder(mh: MethodHandle, captureState: MemorySegment) {
                    mh.invokeExact(captureState)
                    val err = captureState.get(java.lang.foreign.ValueLayout.JAVA_INT, 0L)
                    mh.invokeExact(captureState)
                    err.hashCode()
                }
                """.trimIndent(),
                rule = "MustCaptureErrnoImmediately",
            )
        assertEquals(2, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    private fun analyze(
        source: String,
        rule: String,
    ): List<Issue> {
        val sourceFile = tempDir.resolve("Sample.kt")
        val configFile = tempDir.resolve("detekt.yml")
        Files.writeString(sourceFile, source)
        Files.writeString(
            configFile,
            """
            mazewall:
                active: true
                severity: warning
                $rule:
                    active: true
            """.trimIndent(),
        )
        val spec =
            ProcessingSpec {
                project {
                    basePath = tempDir
                    inputPaths = listOf(sourceFile)
                    analysisMode = AnalysisMode.Full
                }
                config {
                    useDefaultConfig = false
                    shouldValidateBeforeAnalysis = true
                    configPaths = listOf(configFile)
                }
                compiler {
                    jdkHome = Path.of(System.getProperty("java.home"))
                    classpath =
                        System
                            .getProperty("java.class.path")
                            .split(File.pathSeparator)
                            .filter(String::isNotBlank)
                            .map(Path::of)
                }
                rules {
                    autoCorrect = false
                    activateAllRules = false
                    failurePolicy = RulesSpec.FailurePolicy.FailOnSeverity(Severity.Error)
                }
            }
        val result = DetektProvider.load().get(spec).run()
        assertNull(result.error) { "Unexpected Detekt error: ${result.error}" }
        return result.container!!.issues.filter { it.ruleInstance.id == rule }
    }
}
