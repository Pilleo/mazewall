package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtPropertyAccessor

/**
 * Flags nested `synchronized` monitor acquisition and blocking wait calls directly inside
 * `synchronized(...)` blocks or `@Synchronized` methods/accessors.
 */
class NoBlockingOrNestedSynchronized(
    config: Config,
) : Rule(
        config,
        "Avoid nested synchronized monitors and blocking wait calls inside synchronized blocks or @Synchronized members.",
    ),
    RequiresAnalysisApi {
    @Configuration("Walk up to 2 hops into intra-module callees for @Synchronized or blocking calls.")
    private val checkTwoHop: Boolean by config(false)

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!hasJvmSynchronized(function)) return
        val body = function.bodyExpression ?: return
        inspectMonitorBody(body, contextLabel = "@Synchronized function '${function.name}'")
    }

    override fun visitPropertyAccessor(accessor: KtPropertyAccessor) {
        super.visitPropertyAccessor(accessor)
        if (!hasJvmSynchronized(accessor)) return
        val body = accessor.bodyExpression ?: return
        inspectMonitorBody(body, contextLabel = "@Synchronized accessor")
    }

    override fun visitCallExpression(expression: KtCallExpression) {
        super.visitCallExpression(expression)
        if (expression.calleeExpression?.text != "synchronized") return
        val body = expression.lambdaArguments
            .firstOrNull()
            ?.getLambdaExpression()
            ?.bodyExpression
            ?: expression.valueArguments
                .getOrNull(1)
                ?.getArgumentExpression()
                ?.let { it as? KtLambdaExpression }
                ?.bodyExpression
            ?: return
        inspectMonitorBody(body, contextLabel = "synchronized block")
    }

    @OptIn(KaExperimentalApi::class)
    private fun inspectMonitorBody(
        body: KtElement,
        contextLabel: String,
    ) {
        val offenders = analyze(body) {
            walkDirectCalls(
                bodies = listOf(body),
                checkTwoHop = checkTwoHop,
                maxDepth = MAX_CALLEE_DEPTH,
                synchronizedLabel = "nested synchronized(...)",
                classifyCall = { resolved, declaredClass, method ->
                    when {
                        method == "await" && receiverMatches(resolved, LATCH_TYPES) ->
                            "CountDownLatch.await()"
                        method.startsWith("await") && receiverMatches(resolved, CONDITION_TYPES) ->
                            "Condition.$method()"
                        method == "await" && receiverMatches(resolved, CYCLIC_BARRIER_TYPES) ->
                            "CyclicBarrier.await()"
                        method == "arriveAndAwaitAdvance" && receiverMatches(resolved, PHASER_TYPES) ->
                            "Phaser.arriveAndAwaitAdvance()"
                        method == "lockInterruptibly" && receiverMatches(resolved, LOCK_TYPES) ->
                            "Lock.lockInterruptibly()"
                        method == "tryLock" && resolved.valueArgumentMapping.size == 2 && receiverMatches(resolved, LOCK_TYPES) ->
                            "Lock.tryLock(timeout, unit)"
                        method == "withLock" &&
                            resolved.symbol.callableId
                                ?.packageName
                                ?.asString() == "kotlin.concurrent" ->
                            "Lock.withLock()"
                        method == "awaitTermination" && receiverMatches(resolved, EXECUTOR_SERVICE_TYPES) ->
                            "ExecutorService.awaitTermination()"
                        method in FUTURE_WAIT_METHODS && receiverMatches(resolved, FUTURE_TYPES) ->
                            "Future.$method()"
                        declaredClass == "java.lang.Thread" && method in THREAD_WAIT_METHODS ->
                            "Thread.$method()"
                        method in SEMAPHORE_WAIT_METHODS && receiverMatches(resolved, SEMAPHORE_TYPES) ->
                            "Semaphore.$method()"
                        method in BLOCKING_QUEUE_WAIT_METHODS && receiverMatches(resolved, BLOCKING_QUEUE_TYPES) ->
                            "BlockingQueue.$method()"
                        method == "wait" && declaredClass == "java.lang.Object" ->
                            "Object.wait()"
                        else -> null
                    }
                },
                classifyCallee = { callee, nextTrail ->
                    if (hasJvmSynchronized(callee)) "$nextTrail (@Synchronized)" else null
                },
            )
        }

        for ((call, reason) in offenders) {
            report(
                Finding(
                    Entity.from(call),
                    "Avoid '$reason' inside $contextLabel to prevent lock-ordering deadlocks and prolonged monitor retention.",
                ),
            )
        }
    }

    private fun hasJvmSynchronized(annotated: KtAnnotated): Boolean = annotated.annotationEntries.any { it.shortName?.asString() == "Synchronized" }

    private companion object {
        const val MAX_CALLEE_DEPTH = 2
        val LATCH_TYPES = setOf("java.util.concurrent.CountDownLatch")
        val CONDITION_TYPES = setOf("java.util.concurrent.locks.Condition")
        val CYCLIC_BARRIER_TYPES = setOf("java.util.concurrent.CyclicBarrier")
        val PHASER_TYPES = setOf("java.util.concurrent.Phaser")
        val LOCK_TYPES = setOf("java.util.concurrent.locks.Lock", "java.util.concurrent.locks.ReentrantLock")
        val EXECUTOR_SERVICE_TYPES = setOf("java.util.concurrent.ExecutorService")
        val FUTURE_TYPES = setOf("java.util.concurrent.Future", "java.util.concurrent.CompletableFuture")
        val FUTURE_WAIT_METHODS = setOf("get", "join")
        val THREAD_WAIT_METHODS = setOf("join", "sleep")
        val SEMAPHORE_TYPES = setOf("java.util.concurrent.Semaphore")
        val SEMAPHORE_WAIT_METHODS = setOf("acquire", "acquireUninterruptibly")
        val BLOCKING_QUEUE_TYPES = setOf("java.util.concurrent.BlockingQueue")
        val BLOCKING_QUEUE_WAIT_METHODS = setOf("take", "put")
    }
}
