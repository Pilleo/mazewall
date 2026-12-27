package io.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.allSupertypes
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid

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
            val found = mutableListOf<Pair<KtCallExpression, String>>()
            val visitedCallees = mutableSetOf<KtNamedFunction>()

            fun walkBody(
                currentBody: KtElement,
                depth: Int,
                reportAnchor: KtCallExpression?,
                callTrail: String,
            ) {
                currentBody.accept(
                    object : KtTreeVisitorVoid() {
                        override fun visitLambdaExpression(lambdaExpression: KtLambdaExpression) {
                            // Do not descend into deferred lambdas created inside the monitor.
                        }

                        override fun visitNamedFunction(function: KtNamedFunction) {
                            // Do not descend into nested local functions.
                        }

                        override fun visitClass(klass: KtClass) {
                            // Do not descend into nested classes.
                        }

                        override fun visitObjectDeclaration(declaration: KtObjectDeclaration) {
                            // Do not descend into anonymous object callbacks.
                        }

                        override fun visitCallExpression(inner: KtCallExpression) {
                            val anchor = reportAnchor ?: inner
                            val innerName = inner.calleeExpression?.text
                            if (innerName == "synchronized") {
                                found += anchor to "$callTrail${if (callTrail.isEmpty()) "" else " -> "}nested synchronized(...)"
                                return
                            }
                            val resolved = inner.resolveSuccessfulCall()
                            val sym = resolved?.symbol
                            val callableId = sym?.callableId
                            val method = callableId?.callableName?.asString()
                            val declaredClass = callableId?.classId?.asFqNameString()
                            if (method != null) {
                                val reason =
                                    when {
                                        method == "await" && receiverMatches(resolved, LATCH_TYPES) ->
                                            "CountDownLatch.await()"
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
                                if (reason != null) {
                                    found += anchor to if (callTrail.isEmpty()) reason else "$callTrail -> $reason"
                                }
                            }
                            if (checkTwoHop && depth < MAX_CALLEE_DEPTH) {
                                val callee = sym?.psi as? KtNamedFunction
                                if (callee != null && visitedCallees.add(callee)) {
                                    val calleeLabel = callee.name ?: innerName ?: "<fn>"
                                    val nextTrail = if (callTrail.isEmpty()) calleeLabel else "$callTrail -> $calleeLabel"
                                    if (hasJvmSynchronized(callee)) {
                                        found += anchor to "$nextTrail (@Synchronized)"
                                    }
                                    callee.bodyExpression?.let { calleeBody ->
                                        walkBody(calleeBody, depth + 1, anchor, nextTrail)
                                    }
                                }
                            }
                            super.visitCallExpression(inner)
                        }

                        private fun receiverMatches(
                            call: KaFunctionCall<*>,
                            targets: Set<String>,
                        ): Boolean {
                            val declared = call.symbol.callableId
                                ?.classId
                                ?.asFqNameString()
                            if (declared != null && declared in targets) return true
                            val receiver = call.dispatchReceiver?.type
                                ?: call.extensionReceiver?.type
                                ?: return false
                            return typeMatchesAny(receiver, targets)
                        }

                        private fun typeMatchesAny(
                            type: KaType,
                            targets: Set<String>,
                        ): Boolean {
                            val directFq = (type.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString()
                            if (directFq != null && directFq in targets) return true
                            return type.allSupertypes.any { supertype ->
                                val superFq = (supertype.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString()
                                superFq != null && superFq in targets
                            }
                        }
                    },
                )
            }
            walkBody(body, depth = 0, reportAnchor = null, callTrail = "")
            found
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
