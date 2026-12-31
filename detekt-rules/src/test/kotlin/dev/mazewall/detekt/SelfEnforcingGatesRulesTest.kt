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

class SelfEnforcingGatesRulesTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `FatalErrorMustPropagate flags swallowed Throwable and Error`() {
        val issues =
            analyze(
                """
                fun swallowThrowable() {
                    try {
                        error("boom")
                    } catch (t: Throwable) {
                        println(t)
                    }
                }

                fun swallowError() {
                    try {
                        error("boom")
                    } catch (e: Error) {
                        println(e)
                    }
                }

                fun swallowOom() {
                    try {
                        error("boom")
                    } catch (e: OutOfMemoryError) {
                        println(e)
                    }
                }
                """.trimIndent(),
                rulesYaml =
                    """
                    FatalErrorMustPropagate:
                        active: true
                    """.trimIndent(),
                ruleId = "FatalErrorMustPropagate",
            )
        assertEquals(3, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `FatalErrorMustPropagate allows rethrow Nothing halt guard and Exception`() {
        val issues =
            analyze(
                """
                fun rethrowThrowable() {
                    try {
                        error("boom")
                    } catch (t: Throwable) {
                        throw t
                    }
                }

                fun haltOnError() {
                    try {
                        error("boom")
                    } catch (e: Error) {
                        Runtime.getRuntime().halt(1)
                    }
                }

                fun guardedThrowable(): Int =
                    try {
                        42
                    } catch (t: Throwable) {
                        if (t is Error) throw t
                        0
                    }

                fun catchException() {
                    try {
                        error("boom")
                    } catch (e: Exception) {
                        println(e)
                    }
                }
                """.trimIndent(),
                rulesYaml =
                    """
                    FatalErrorMustPropagate:
                        active: true
                    """.trimIndent(),
                ruleId = "FatalErrorMustPropagate",
            )
        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoBlockingOrNestedSynchronized detects 2-hop blocking and Synchronized callees`() {
        val source =
            """
            class TwoHopMonitor(
                private val lock: Any,
                private val worker: Thread,
            ) {
                fun badOuter() {
                    synchronized(lock) {
                        hopOne()
                    }
                }

                private fun hopOne() {
                    hopTwo()
                }

                private fun hopTwo() {
                    worker.join()
                }

                fun badSyncCallee() {
                    synchronized(lock) {
                        syncHelper()
                    }
                }

                @Synchronized
                private fun syncHelper() = Unit
            }
            """.trimIndent()

        val issuesOff =
            analyze(
                source,
                rulesYaml =
                    """
                    NoBlockingOrNestedSynchronized:
                        active: true
                        checkTwoHop: false
                    """.trimIndent(),
                ruleId = "NoBlockingOrNestedSynchronized",
            )
        assertEquals(emptyList<Issue>(), issuesOff, "Unexpected issues with checkTwoHop=false: ${issuesOff.map { it.message }}")

        val issuesOn =
            analyze(
                source,
                rulesYaml =
                    """
                    NoBlockingOrNestedSynchronized:
                        active: true
                        checkTwoHop: true
                    """.trimIndent(),
                ruleId = "NoBlockingOrNestedSynchronized",
            )
        assertEquals(2, issuesOn.size, "Unexpected issues with checkTwoHop=true: ${issuesOn.map { it.message }}")
        assertTrue(issuesOn.any { it.message.contains("Thread.join()") })
        assertTrue(issuesOn.any { it.message.contains("@Synchronized") })
    }

    @Test
    fun `NoSideEffectInAtomicUpdate detects direct and 2-hop addSuppressed and close`() {
        val source =
            """
            import java.io.Closeable
            import java.util.concurrent.atomic.AtomicReference

            class TwoHopAtomic(
                private val ref: AtomicReference<Throwable?>,
                private val res: Closeable,
            ) {
                fun badDirect(next: Throwable) {
                    ref.updateAndGet { prev ->
                        prev?.addSuppressed(next)
                        prev ?: next
                    }
                }

                fun badTwoHop(next: Throwable) {
                    ref.updateAndGet { prev ->
                        hopOne(prev)
                        next
                    }
                }

                private fun hopOne(prev: Throwable?) {
                    hopTwo(prev)
                }

                private fun hopTwo(prev: Throwable?) {
                    res.close()
                    prev?.hashCode()
                }
            }
            """.trimIndent()

        val issuesOff =
            analyze(
                source,
                rulesYaml =
                    """
                    NoSideEffectInAtomicUpdate:
                        active: true
                        checkTwoHop: false
                    """.trimIndent(),
                ruleId = "NoSideEffectInAtomicUpdate",
            )
        assertEquals(1, issuesOff.size, "Expected only direct addSuppressed when checkTwoHop=false: ${issuesOff.map { it.message }}")
        assertTrue(issuesOff.single().message.contains("Throwable.addSuppressed()"))

        val issuesOn =
            analyze(
                source,
                rulesYaml =
                    """
                    NoSideEffectInAtomicUpdate:
                        active: true
                        checkTwoHop: true
                    """.trimIndent(),
                ruleId = "NoSideEffectInAtomicUpdate",
            )
        assertEquals(2, issuesOn.size, "Expected direct addSuppressed + 2-hop close: ${issuesOn.map { it.message }}")
        assertTrue(issuesOn.any { it.message.contains("AutoCloseable.close()") })
    }

    @Test
    fun `PublicApiJavaInterop flags public data classes and value classes in generics or JvmName`() {
        val source =
            """
            @JvmInline
            value class Token(val raw: String)

            data class PublicRecord(val id: String)

            internal data class InternalRecord(val id: String)

            class ApiService {
                fun directOkWhenGenericsOnly(token: Token): Token = token
                fun genericBad(tokens: List<Token>): Map<String, Token> = emptyMap()

                @JvmName("renamedWithValue")
                fun jvmNameBad(token: Token): String = token.raw

                @JvmName("renamedWithExpose")
                @JvmExposeBoxed
                fun jvmNameOk(token: Token): String = token.raw
            }
            """.trimIndent()

        val issuesOff =
            analyze(
                source,
                rulesYaml =
                    """
                    PublicApiJavaInterop:
                        active: true
                        checkUnsignedTypes: true
                        checkValueClasses: false
                        checkMissingJvmOverloads: false
                        checkPublicDataClasses: false
                        checkValueClassGenerics: false
                    """.trimIndent(),
                ruleId = "PublicApiJavaInterop",
            )
        assertEquals(emptyList<Issue>(), issuesOff, "Unexpected issues when new toggles disabled: ${issuesOff.map { it.message }}")

        val issuesOn =
            analyze(
                source,
                rulesYaml =
                    """
                    PublicApiJavaInterop:
                        active: true
                        checkUnsignedTypes: true
                        checkValueClasses: false
                        checkMissingJvmOverloads: false
                        checkPublicDataClasses: true
                        checkValueClassGenerics: true
                    """.trimIndent(),
                ruleId = "PublicApiJavaInterop",
            )
        assertEquals(3, issuesOn.size, "Unexpected issues: ${issuesOn.map { it.message }}")
        assertTrue(issuesOn.any { it.message.contains("Public data class 'PublicRecord'") })
        assertEquals(2, issuesOn.count { it.message.contains("Token") })
    }

    private fun analyze(
        source: String,
        rulesYaml: String,
        ruleId: String,
    ): List<Issue> {
        val sourceFile = tempDir.resolve("Sample.kt")
        val configFile = tempDir.resolve("detekt.yml")
        Files.writeString(sourceFile, source)
        Files.writeString(
            configFile,
            "mazewall:\n    active: true\n    severity: warning\n" +
                rulesYaml.prependIndent("    ") + "\n",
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
        return result.container!!.issues.filter { it.ruleInstance.id == ruleId }
    }
}
