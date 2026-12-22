package io.mazewall.detekt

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

class MazewallDetektRulesTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `LongIfElseChain ignores three branches`() {
        val issues = analyzeSource(
            """
            fun classify(x: Int): String =
                if (x == 0) {
                    "zero"
                } else if (x == 1) {
                    "one"
                } else {
                    "other"
                }
            """.trimIndent(),
        )
        assertEquals(emptyList<Issue>(), issues.filter { it.ruleInstance.id == "LongIfElseChain" })
    }

    @Test
    fun `LongIfElseChain flags four branches with else`() {
        val issues = analyzeSource(
            """
            fun classify(x: Int): String =
                if (x == 0) {
                    "zero"
                } else if (x == 1) {
                    "one"
                } else if (x == 2) {
                    "two"
                } else {
                    "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "LongIfElseChain" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("4 branches"))
    }

    @Test
    fun `LongIfElseChain reports five-branch chain once without duplicates`() {
        val issues = analyzeSource(
            """
            fun classify(x: Int): String =
                if (x == 0) {
                    "zero"
                } else if (x == 1) {
                    "one"
                } else if (x == 2) {
                    "two"
                } else if (x == 3) {
                    "three"
                } else {
                    "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "LongIfElseChain" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("5 branches"))
    }

    @Test
    fun `LongIfElseChain flags four branches without trailing else`() {
        val issues = analyzeSource(
            """
            fun handle(x: Int) {
                if (x == 0) {
                    println("0")
                } else if (x == 1) {
                    println("1")
                } else if (x == 2) {
                    println("2")
                } else if (x == 3) {
                    println("3")
                }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "LongIfElseChain" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("4 branches"))
    }

    @Test
    fun `EnumStateWithNullablePayload flags constructor enum state beside nullable field`() {
        val issues = analyzeSource(
            """
            enum class WorkerState { NOT_STARTED, STARTED }

            data class WorkerLifecycle(
                val state: WorkerState,
                val pid: Long? = null,
            )
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("WorkerState"))
    }

    @Test
    fun `EnumStateWithNullablePayload flags inferred phase enum beside nullable body property`() {
        val issues = analyzeSource(
            """
            enum class StartupPhase { INIT, READY }

            class Tracker {
                private var phase = StartupPhase.INIT
                private var detail: String? = null
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("StartupPhase"))
    }

    @Test
    fun `EnumStateWithNullablePayload flags dataless sealed state interface beside nullable field`() {
        val issues = analyzeSource(
            """
            sealed interface SessionState {
                data object AwaitingRequest : SessionState
                data object Retired : SessionState
            }

            class SessionOwnership(
                var state: SessionState = SessionState.AwaitingRequest,
                var lease: String? = null,
            )
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("SessionState"))
    }

    @Test
    fun `EnumStateWithNullablePayload ignores payload-carrying sealed state interface beside nullable field`() {
        val issues = analyzeSource(
            """
            sealed interface SessionState {
                data object AwaitingRequest : SessionState
                data class Active(val lease: String) : SessionState
            }

            class SessionOwnership(
                var state: SessionState = SessionState.AwaitingRequest,
                var note: String? = null,
            )
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `EnumStateWithNullablePayload ignores enum state without nullable sibling`() {
        val issues = analyzeSource(
            """
            enum class ConnectionState { OPEN, CLOSED }

            data class ConnectionStatus(
                val state: ConnectionState,
                val code: Int,
            )
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `EnumStateWithNullablePayload ignores computed nullable property`() {
        val issues = analyzeSource(
            """
            enum class RunnerState { IDLE, RUNNING }

            class RunnerHolder(val state: RunnerState) {
                val diagnostic: String?
                    get() = null
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `EnumStateWithNullablePayload ignores non-lifecycle enum beside nullable property`() {
        val issues = analyzeSource(
            """
            enum class Color { RED, GREEN }

            data class Label(
                val color: Color,
                val note: String?,
            )
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `EnumStateWithNullablePayload ignores sealed class and enum class declarations`() {
        val issues = analyzeSource(
            """
            enum class LifecycleState(val note: String?) {
                INIT(null),
            }

            sealed class SealedHolder {
                abstract val state: LifecycleState
                abstract val note: String?
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "EnumStateWithNullablePayload" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `MaxFileLength allows files at or below threshold and flags longer files`() {
        val atThreshold = (1..5).joinToString("\n") { "val line$it = $it" } + "\n"
        assertEquals(
            emptyList<Issue>(),
            analyzeSource(atThreshold, maxFileLength = 5).filter { it.ruleInstance.id == "MaxFileLength" },
        )

        val aboveThreshold = (1..6).joinToString("\n") { "val line$it = $it" } + "\n"
        val issues = analyzeSource(aboveThreshold, maxFileLength = 5).filter { it.ruleInstance.id == "MaxFileLength" }
        assertEquals(1, issues.size)
        assertTrue(issues.single().message.contains("File has 6 lines (max 5)"))
    }

    @Test
    fun `MaxFileLength respects file-level Suppress when justified`() {
        val suppressed =
            "@file:Suppress(\"MaxFileLength\")\n" +
                (1..6).joinToString("\n") { "val line$it = $it" } + "\n"
        val issues = analyzeSource(suppressed, maxFileLength = 5).filter { it.ruleInstance.id == "MaxFileLength" }
        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `PublicApiJavaInterop flags unsigned types value classes and missing JvmOverloads`() {
        val issues = analyzeSource(
            """
            @JvmInline
            value class Token(val raw: String)

            class PublicService(val name: String, val retries: Int = 3) {
                val badge: UByte = 1u
                fun fetch(id: ULongArray): UInt = 0u
                fun wrap(token: Token): Token = token
                fun greet(who: String = "world"): String = who
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicApiJavaInterop" }

        assertEquals(5, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `PublicApiJavaInterop allows JvmOverloads internal private and exempt declarations`() {
        val issues = analyzeSource(
            """
            @JvmInline
            value class InternalToken(val raw: String)

            interface Contract {
                fun run(timeout: Long = 10L)
            }

            enum class Mode(val label: String = "default") {
                A,
            }

            sealed class Outcome(val code: Int = 0) {
                data object Ok : Outcome()
            }

            open class Base : Contract {
                override fun run(timeout: Long) = Unit
                open fun handle(value: Int = 1) = value
                @JvmOverloads
                fun ok(value: Int = 1): Int = value
                internal fun internalFn(token: InternalToken, x: UInt = 1u): UInt = x
                private fun privateFn(x: ULong = 1u): ULong = x
                suspend fun asyncFn(x: Int = 1): Int = x
                inline fun <reified T> typed(flag: Boolean = false): Boolean = flag
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicApiJavaInterop" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `PublicApiJavaInterop skips internal package declarations`() {
        val issues = analyzeSource(
            """
            package io.mazewall.example.internal

            fun helper(x: UInt = 1u): UInt = x
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicApiJavaInterop" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `PublicApiJavaInterop supports unsigned-only configuration`() {
        val issues = analyzeSource(
            """
            @JvmInline
            value class Token(val raw: String)

            class Service(val label: String = "a") {
                fun ok(token: Token, count: Int = 1): Token = token
                fun bad(id: UInt): ULong = id.toULong()
            }
            """.trimIndent(),
            checkValueClasses = false,
            checkMissingJvmOverloads = false,
        ).filter { it.ruleInstance.id == "PublicApiJavaInterop" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("kotlin.UInt"))
    }

    @Test
    fun `UnclosedLocalResource flags unclosed local AutoCloseable and Files stream`() {
        val issues = analyzeSource(
            """
            import java.io.FileInputStream
            import java.nio.file.Files
            import java.nio.file.Path

            fun leakLocal(path: Path): Int {
                val stream = FileInputStream(path.toFile())
                return stream.read()
            }

            fun leakChained(path: Path): ByteArray =
                Files.newInputStream(path).readAllBytes()

            fun leakDirStream(dir: Path): List<Path> =
                Files.list(dir).toList()
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "UnclosedLocalResource" }

        assertEquals(3, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `UnclosedLocalResource allows use, finally close, ownership transfer, and ignored memory streams`() {
        val issues = analyzeSource(
            """
            import java.io.BufferedInputStream
            import java.io.ByteArrayInputStream
            import java.io.ByteArrayOutputStream
            import java.io.FileInputStream
            import java.nio.file.Files
            import java.nio.file.Path

            class Holder {
                var owned: AutoCloseable? = null

                fun useClosed(path: Path): ByteArray =
                    Files.newInputStream(path).use { it.readAllBytes() }

                fun finallyClosed(path: Path): Int {
                    val stream = FileInputStream(path.toFile())
                    try {
                        return stream.read()
                    } finally {
                        stream.close()
                    }
                }

                fun transferredToField(path: Path) {
                    val stream = FileInputStream(path.toFile())
                    owned = stream
                }

                fun returnedStream(path: Path): AutoCloseable {
                    val stream = FileInputStream(path.toFile())
                    return stream
                }

                fun wrappedStream(path: Path): Int {
                    val raw = FileInputStream(path.toFile())
                    return BufferedInputStream(raw).use { it.read() }
                }

                fun memoryStreamsAndListStream(): Int {
                    val bytes = ByteArrayOutputStream()
                    bytes.write(1)
                    val input = ByteArrayInputStream(bytes.toByteArray())
                    return input.read() + listOf("a", "b").stream().toList().size
                }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "UnclosedLocalResource" }

        assertEquals(emptyList<Issue>(), issues)
    }

    private fun analyzeSource(
        source: String,
        maxFileLength: Int = 800,
        checkValueClasses: Boolean = true,
        checkMissingJvmOverloads: Boolean = true,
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
                LongIfElseChain:
                    active: true
                    threshold: 4
                EnumStateWithNullablePayload:
                    active: true
                MaxFileLength:
                    active: true
                    threshold: $maxFileLength
                PublicApiJavaInterop:
                    active: true
                    checkUnsignedTypes: true
                    checkValueClasses: $checkValueClasses
                    checkMissingJvmOverloads: $checkMissingJvmOverloads
                UnclosedLocalResource:
                    active: true
            """.trimIndent(),
        )

        val spec = ProcessingSpec {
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
                classpath = System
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
        return result.container!!.issues
    }
}
