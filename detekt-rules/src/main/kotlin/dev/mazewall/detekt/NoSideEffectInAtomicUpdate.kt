package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction

/**
 * Flags non-idempotent I/O, locking, thread/executor, or blocking calls executed directly inside
 * retryable atomic update lambdas (`updateAndGet`, `getAndUpdate`, etc.) or `ConcurrentHashMap`
 * compute lambdas (`compute`, `computeIfAbsent`, `computeIfPresent`, `merge`).
 */
class NoSideEffectInAtomicUpdate(
    config: Config,
) : Rule(
        config,
        "Avoid non-idempotent I/O, locking, or lifecycle side effects inside retryable atomic update or ConcurrentHashMap compute lambdas.",
    ),
    RequiresAnalysisApi {
    @Configuration("Walk up to 2 hops into intra-module callees for side effects and Throwable.addSuppressed mutations.")
    private val checkTwoHop: Boolean by config(false)

    @OptIn(KaExperimentalApi::class)
    override fun visitCallExpression(expression: KtCallExpression) {
        super.visitCallExpression(expression)
        val calleeName = expression.calleeExpression?.text ?: return
        if (calleeName !in ATOMIC_UPDATE_METHODS) return

        val lambdaBodies = directLambdaBodies(expression)
        if (lambdaBodies.isEmpty()) return

        val offenders = analyze(expression) {
            val outerCall = expression.resolveSuccessfulCall() ?: return@analyze emptyList()
            val ownerFqName = outerCall.symbol.callableId
                ?.classId
                ?.asFqNameString()
                ?: return@analyze emptyList()
            if (ownerFqName !in ATOMIC_OWNER_TYPES) return@analyze emptyList()

            walkDirectCalls(
                bodies = lambdaBodies,
                checkTwoHop = checkTwoHop,
                maxDepth = MAX_CALLEE_DEPTH,
                synchronizedLabel = "synchronized(...)",
                classifyCall = { resolved, declaredClass, method ->
                    when {
                        method == "close" && receiverMatches(resolved, AUTO_CLOSEABLE_TYPES) ->
                            "AutoCloseable.close()"
                        method == "addSuppressed" && receiverMatches(resolved, THROWABLE_TYPES) ->
                            "Throwable.addSuppressed()"
                        declaredClass in NATIVE_EFFECT_TYPES ->
                            "$declaredClass.$method()"
                        method in EXECUTOR_EFFECT_METHODS && receiverMatches(resolved, EXECUTOR_TYPES) ->
                            "Executor.$method()"
                        declaredClass == "java.lang.Thread" && method in THREAD_EFFECT_METHODS ->
                            "Thread.$method()"
                        method == "await" && receiverMatches(resolved, LATCH_TYPES) ->
                            "CountDownLatch.await()"
                        method in FUTURE_WAIT_METHODS && receiverMatches(resolved, FUTURE_TYPES) ->
                            "Future.$method()"
                        else -> null
                    }
                },
            )
        }

        for ((call, reason) in offenders) {
            report(
                Finding(
                    Entity.from(call),
                    "Side effect '$reason' inside '$calleeName' lambda may execute multiple times on CAS retry or block under ConcurrentHashMap bin lock. Execute it outside the update lambda.",
                ),
            )
        }
    }

    private fun directLambdaBodies(expression: KtCallExpression): Set<KtElement> {
        val bodies = linkedSetOf<KtElement>()
        for (lambdaArg in expression.lambdaArguments) {
            lambdaArg.getLambdaExpression()?.bodyExpression?.let(bodies::add)
        }
        for (valueArg in expression.valueArguments) {
            when (val expr = valueArg.getArgumentExpression()) {
                is KtLambdaExpression -> expr.bodyExpression?.let(bodies::add)
                is KtNamedFunction -> expr.bodyExpression?.let(bodies::add)
            }
        }
        return bodies
    }

    private companion object {
        const val MAX_CALLEE_DEPTH = 2
        val THROWABLE_TYPES = setOf("kotlin.Throwable", "java.lang.Throwable")
        val ATOMIC_UPDATE_METHODS =
            setOf(
                "updateAndGet",
                "getAndUpdate",
                "accumulateAndGet",
                "getAndAccumulate",
                "compute",
                "computeIfAbsent",
                "computeIfPresent",
                "merge",
            )

        val ATOMIC_OWNER_TYPES =
            setOf(
                "java.util.concurrent.atomic.AtomicReference",
                "java.util.concurrent.atomic.AtomicInteger",
                "java.util.concurrent.atomic.AtomicLong",
                "java.util.concurrent.ConcurrentHashMap",
            )

        val AUTO_CLOSEABLE_TYPES = setOf("java.lang.AutoCloseable")

        val NATIVE_EFFECT_TYPES =
            setOf(
                "dev.mazewall.platform.engine.NativeEngine",
                "dev.mazewall.platform.engine.RawSyscallOperations",
                "dev.mazewall.platform.engine.NativeFileSystem",
                "dev.mazewall.platform.socket.SocketManager",
            )

        val EXECUTOR_TYPES = setOf("java.util.concurrent.Executor", "java.util.concurrent.ExecutorService")
        val EXECUTOR_EFFECT_METHODS = setOf("execute", "submit", "shutdown", "shutdownNow")
        val THREAD_EFFECT_METHODS = setOf("start", "sleep", "join")
        val LATCH_TYPES = setOf("java.util.concurrent.CountDownLatch")
        val FUTURE_TYPES = setOf("java.util.concurrent.Future", "java.util.concurrent.CompletableFuture")
        val FUTURE_WAIT_METHODS = setOf("get", "join")
    }
}
