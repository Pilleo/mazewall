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
            package dev.mazewall.example.internal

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
    fun `PublicSynchronizedThis flags Synchronized and synchronized(this) on public API types`() {
        val issues = analyzeSource(
            """
            object GlobalRegistry {
                @Synchronized
                fun register() = Unit

                private var value: Int = 0
                val current: Int
                    @Synchronized get() = value

                @Synchronized
                private fun internalHelper() = Unit
            }

            class PublicBox {
                fun lockSelf() {
                    synchronized(this) {}
                }

                private inner class Inner {
                    fun lockOuter() {
                        synchronized(this@PublicBox) {}
                    }
                }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicSynchronizedThis" }

        assertEquals(5, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `PublicSynchronizedThis allows private locks internal types and with(lock)`() {
        val issues = analyzeSource(
            """
            class SafePublic {
                private val lock = Any()
                private var value: Int = 0

                fun update(next: Int) {
                    synchronized(lock) { value = next }
                }

                fun updateWith() {
                    with(lock) {
                        synchronized(this) { value++ }
                    }
                }

                internal companion object {
                    @Synchronized
                    fun companionOnly() = Unit
                }
            }

            internal class InternalBox {
                @Synchronized
                fun ok() = Unit
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicSynchronizedThis" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `PublicSynchronizedThis skips internal packages`() {
        val issues = analyzeSource(
            """
            package dev.mazewall.example.internal

            class InternalPackageBox {
                @Synchronized
                fun ok() = Unit
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "PublicSynchronizedThis" }

        assertEquals(emptyList<Issue>(), issues)
    }

    @Test
    fun `ConcurrentMutableStateBudget ignores non-concurrent builder and sealed AtomicReference`() {
        val issues = analyzeSource(
            """
            import java.util.concurrent.atomic.AtomicReference

            class SequentialBuilder {
                var f1: Int = 0
                var f2: Int = 0
                var f3: Int = 0
                var f4: Int = 0
                var f5: Int = 0
                var f6: Int = 0
                var f7: Int = 0
                var f8: Int = 0
                var f9: Boolean = false
                var f10: Boolean = false
                var f11: String? = null
                var f12: String? = null
            }

            sealed interface Phase {
                data object Idle : Phase
                data class Active(val id: Long) : Phase
            }

            class CleanCoordinator {
                private val phase = AtomicReference<Phase>(Phase.Idle)
                fun current(): Phase = phase.get()
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "ConcurrentMutableStateBudget" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `ConcurrentMutableStateBudget flags concurrent class over mutable field or flag budget`() {
        val issues = analyzeSource(
            """
            class TooManySlots {
                private val lock = Any()
                private var a: Int = 0
                private var b: Int = 0
                private var c: Int = 0
                private var d: Int = 0
                private var e: Int = 0
                private var f: Int = 0
                private var g: Int = 0
                fun bump() = synchronized(lock) { a++ }
            }

            class TooManyFlags {
                @Volatile
                private var started: Boolean = false
                private var stopped: Boolean = false
                private var failed: Boolean = false
                private var cause: Throwable? = null
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "ConcurrentMutableStateBudget" }

        assertEquals(2, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.any { it.message.contains("TooManySlots") && it.message.contains("7 mutable state slots") })
        assertTrue(issues.any { it.message.contains("TooManyFlags") && it.message.contains("4 nullable/Boolean vars") })
    }

    @Test
    fun `ConcurrentMutableStateBudget counts passive mutable holder bag but skips independent concurrent child`() {
        val issues = analyzeSource(
            """
            class Bag {
                var a: Int = 0
                var b: Int = 0
                var c: Int = 0
                var d: Int = 0
                var e: Int = 0
                var f: Int = 0
                var g: Int = 0
            }

            class DisguisedCoordinator {
                private val lock = Any()
                private val bag = Bag()
                fun touch() = synchronized(lock) { bag.a++ }
            }

            class SeparateConcurrentChild {
                @Volatile
                private var a: Int = 0
                private var b: Int = 0
                private var c: Int = 0
                private var d: Int = 0
                private var e: Int = 0
                private var f: Int = 0
            }

            class ParentCoordinator {
                private val lock = Any()
                private val child = SeparateConcurrentChild()
                private var count: Int = 0
                fun touch() = synchronized(lock) { count++ }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "ConcurrentMutableStateBudget" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("DisguisedCoordinator"))
    }

    @Test
    fun `NoSideEffectInAtomicUpdate flags close synchronized executor and await inside atomic update`() {
        val issues = analyzeSource(
            """
            import java.io.Closeable
            import java.util.concurrent.ConcurrentHashMap
            import java.util.concurrent.CountDownLatch
            import java.util.concurrent.ExecutorService
            import java.util.concurrent.atomic.AtomicReference

            class Resource : Closeable {
                override fun close() = Unit
            }

            class Sample(
                private val ref: AtomicReference<Int>,
                private val map: ConcurrentHashMap<String, Runnable>,
                private val res: Resource,
                private val lock: Any,
                private val exec: ExecutorService,
                private val latch: CountDownLatch,
            ) {
                fun badAtomic() {
                    ref.updateAndGet {
                        res.close()
                        synchronized(lock) {}
                        exec.execute {}
                        latch.await()
                        it + 1
                    }
                }

                fun badMap() {
                    map.computeIfAbsent("k") {
                        res.close()
                        Runnable {}
                    }
                }

                fun good() {
                    ref.updateAndGet { it + 1 }
                    map.computeIfAbsent("ok") { Runnable { res.close() } }
                }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoSideEffectInAtomicUpdate" }

        assertEquals(5, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoBlockingOrNestedSynchronized flags nested monitors and blocking waits but allows getNow`() {
        val issues = analyzeSource(
            """
            import java.util.concurrent.CompletableFuture
            import java.util.concurrent.CountDownLatch
            import java.util.concurrent.ExecutorService

            class MonitorSample(
                private val lockA: Any,
                private val lockB: Any,
                private val latch: CountDownLatch,
                private val future: CompletableFuture<String>,
                private val exec: ExecutorService,
                private val worker: Thread,
            ) {
                fun badBlock() {
                    synchronized(lockA) {
                        synchronized(lockB) {}
                        latch.await()
                        future.get()
                        future.join()
                        worker.join()
                        exec.awaitTermination(1, java.util.concurrent.TimeUnit.SECONDS)
                        Thread.sleep(1)
                    }
                }

                @Synchronized
                fun badAnnotated() {
                    synchronized(lockB) {}
                }

                fun good(): String? =
                    synchronized(lockA) {
                        val deferred = Runnable { latch.await() }
                        deferred.hashCode()
                        future.getNow(null)
                    }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoBlockingOrNestedSynchronized" }

        assertEquals(8, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `FatalErrorMustPropagate rejects lambda conditional and local-function halt or guard bypasses`() {
        val issues = analyzeSource(
            """
            fun conditionalHalt(flag: Boolean) {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    if (flag) {
                        Runtime.getRuntime().halt(1)
                    }
                }
            }

            fun lambdaHalt() {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    val deferred = { Runtime.getRuntime().halt(1) }
                    deferred.hashCode()
                }
            }

            fun nestedGuard(flag: Boolean) {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    if (flag) {
                        if (t is Error) throw t
                    }
                }
            }

            fun lambdaGuard() {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    val f = { if (t is Error) throw t }
                    f.hashCode()
                }
            }

            fun localFnGuard() {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    fun check() {
                        if (t is Error) throw t
                    }
                    check()
                }
            }

            fun bothBranchesHalt(flag: Boolean) {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    if (flag) {
                        Runtime.getRuntime().halt(1)
                    } else {
                        Runtime.getRuntime().halt(2)
                    }
                }
            }

            fun topLevelGuardWithHalt() {
                try {
                    error("boom")
                } catch (t: Throwable) {
                    if (t is Error) {
                        Runtime.getRuntime().halt(1)
                    }
                }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "FatalErrorMustPropagate" }

        assertEquals(5, issues.size, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoBlockingOrNestedSynchronized flags locks conditions barriers phasers and sync inline HOF lambdas`() {
        val issues = analyzeSource(
            """
            import java.util.concurrent.CyclicBarrier
            import java.util.concurrent.Phaser
            import java.util.concurrent.TimeUnit
            import java.util.concurrent.locks.Condition
            import java.util.concurrent.locks.ReentrantLock
            import kotlin.concurrent.withLock

            class LockAndHofSample(
                private val monitor: Any,
                private val lock: ReentrantLock,
                private val condition: Condition,
                private val barrier: CyclicBarrier,
                private val phaser: Phaser,
            ) {
                fun badDirect() {
                    synchronized(monitor) {
                        condition.await()
                        condition.await(1, TimeUnit.SECONDS)
                        condition.awaitUninterruptibly()
                        barrier.await()
                        phaser.arriveAndAwaitAdvance()
                        lock.lockInterruptibly()
                        lock.tryLock(1, TimeUnit.SECONDS)
                        lock.withLock {}
                    }
                }

                fun badInlineHofs(items: List<String>) {
                    synchronized(monitor) {
                        items.forEach { _ -> barrier.await() }
                        monitor.let { phaser.arriveAndAwaitAdvance() }
                    }
                }

                fun goodNonBlockingTryLock(): Boolean =
                    synchronized(monitor) {
                        val deferred = Runnable { barrier.await() }
                        deferred.hashCode()
                        lock.tryLock()
                    }
            }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoBlockingOrNestedSynchronized" }

        assertEquals(10, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.any { it.message.contains("Condition.await()") })
        assertTrue(issues.any { it.message.contains("Condition.awaitUninterruptibly()") })
        assertTrue(issues.any { it.message.contains("CyclicBarrier.await()") })
        assertTrue(issues.any { it.message.contains("Phaser.arriveAndAwaitAdvance()") })
        assertTrue(issues.any { it.message.contains("Lock.lockInterruptibly()") })
        assertTrue(issues.any { it.message.contains("Lock.tryLock(timeout, unit)") })
        assertTrue(issues.any { it.message.contains("Lock.withLock()") })
    }

    @Test
    fun `NoElseOnSealedWhen flags else on sealed subject`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface Outcome {
                data object Ok : Outcome
                data object Failed : Outcome
            }

            fun describe(outcome: Outcome): String =
                when (outcome) {
                    Outcome.Ok -> "ok"
                    else -> "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("example.Outcome"))
    }

    @Test
    fun `NoElseOnSealedWhen flags else on nullable sealed subject`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface Outcome {
                data object Ok : Outcome
                data object Failed : Outcome
            }

            fun describe(outcome: Outcome?): String =
                when (outcome) {
                    Outcome.Ok -> "ok"
                    null -> "none"
                    else -> "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("example.Outcome"))
    }

    @Test
    fun `NoElseOnSealedWhen flags else on subjectless bare is check`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface Outcome {
                data class Ok(val value: Int) : Outcome
                data object Failed : Outcome
            }

            fun describe(x: Outcome): String =
                when {
                    x is Outcome.Ok -> "ok"
                    else -> "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("example.Outcome"))
    }

    @Test
    fun `NoElseOnSealedWhen flags else on subjectless multi-branch is checks`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface Outcome {
                data class Ok(val value: Int) : Outcome
                data class Failed(val code: Int) : Outcome
                data object Pending : Outcome
            }

            fun describe(x: Outcome, strict: Boolean): String =
                when {
                    x is Outcome.Ok && strict -> "ok"
                    x is Outcome.Failed && strict -> "failed"
                    else -> "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(1, issues.size, "Unexpected issues: ${issues.map { it.message }}")
        assertTrue(issues.single().message.contains("example.Outcome"))
    }

    @Test
    fun `NoElseOnSealedWhen ignores configured ignoredSubjectTypes`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface ExternalSealed {
                data object A : ExternalSealed
                data object B : ExternalSealed
            }

            fun describe(value: ExternalSealed): String =
                when (value) {
                    ExternalSealed.A -> "a"
                    else -> "other"
                }
            """.trimIndent(),
            ignoredSealedSubjectTypes = listOf("example.ExternalSealed"),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoElseOnSealedWhen ignores exhaustive sealed when without else`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface Outcome {
                data object Ok : Outcome
                data object Failed : Outcome
            }

            fun describe(outcome: Outcome): String =
                when (outcome) {
                    Outcome.Ok -> "ok"
                    Outcome.Failed -> "failed"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoElseOnSealedWhen ignores non-sealed Throwable subject with else`() {
        val issues = analyzeSource(
            """
            package example

            fun describe(error: Throwable): String =
                when (error) {
                    is IllegalArgumentException -> "arg"
                    else -> "other"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    @Test
    fun `NoElseOnSealedWhen ignores negated compound guard in subjectless when`() {
        val issues = analyzeSource(
            """
            package example

            sealed interface State {
                data object Ready : State
                data object Stopped : State
            }

            fun describe(x: State, flag: Boolean): String =
                when {
                    x !is State.Ready || flag -> "not ready"
                    else -> "ready"
                }
            """.trimIndent(),
        ).filter { it.ruleInstance.id == "NoElseOnSealedWhen" }

        assertEquals(emptyList<Issue>(), issues, "Unexpected issues: ${issues.map { it.message }}")
    }

    private fun analyzeSource(
        source: String,
        maxFileLength: Int = 800,
        checkValueClasses: Boolean = true,
        checkMissingJvmOverloads: Boolean = true,
        ignoredSealedSubjectTypes: List<String> = emptyList(),
    ): List<Issue> {
        val sourceFile = tempDir.resolve("Sample.kt")
        val configFile = tempDir.resolve("detekt.yml")
        val ignoredSealedYaml =
            if (ignoredSealedSubjectTypes.isEmpty()) {
                "[]"
            } else {
                ignoredSealedSubjectTypes.joinToString(prefix = "[", postfix = "]") { "\"$it\"" }
            }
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
                PublicSynchronizedThis:
                    active: true
                ConcurrentMutableStateBudget:
                    active: true
                    maxMutableFields: 6
                    maxNullableOrBooleanVars: 3
                NoSideEffectInAtomicUpdate:
                    active: true
                NoBlockingOrNestedSynchronized:
                    active: true
                NoElseOnSealedWhen:
                    active: true
                    ignoredSubjectTypes: $ignoredSealedYaml
                FatalErrorMustPropagate:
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
