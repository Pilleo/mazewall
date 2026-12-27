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
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid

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
                            // Do not descend into nested deferred lambdas.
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
                                found += anchor to if (callTrail.isEmpty()) "synchronized(...)" else "$callTrail -> synchronized(...)"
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
                                if (reason != null) {
                                    found += anchor to if (callTrail.isEmpty()) reason else "$callTrail -> $reason"
                                }
                            }
                            if (checkTwoHop && depth < MAX_CALLEE_DEPTH) {
                                val callee = sym?.psi as? KtNamedFunction
                                if (callee != null && visitedCallees.add(callee)) {
                                    val calleeLabel = callee.name ?: innerName ?: "<fn>"
                                    val nextTrail = if (callTrail.isEmpty()) calleeLabel else "$callTrail -> $calleeLabel"
                                    callee.bodyExpression?.let { calleeBody ->
                                        walkBody(calleeBody, depth + 1, anchor, nextTrail)
                                    }
                                }
                            }
                            super.visitCallExpression(inner)
                        }

                        private fun receiverMatches(
                            resolved: KaFunctionCall<*>?,
                            targets: Set<String>,
                        ): Boolean {
                            if (resolved == null) return false
                            val declared = resolved.symbol.callableId
                                ?.classId
                                ?.asFqNameString()
                            if (declared != null && declared in targets) return true
                            val receiver = resolved.dispatchReceiver?.type
                                ?: resolved.extensionReceiver?.type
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
            for (body in lambdaBodies) {
                walkBody(body, depth = 0, reportAnchor = null, callTrail = "")
            }
            found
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
                "io.mazewall.platform.engine.NativeEngine",
                "io.mazewall.platform.engine.RawSyscallOperations",
                "io.mazewall.platform.engine.NativeFileSystem",
                "io.mazewall.platform.socket.SocketManager",
            )

        val EXECUTOR_TYPES = setOf("java.util.concurrent.Executor", "java.util.concurrent.ExecutorService")
        val EXECUTOR_EFFECT_METHODS = setOf("execute", "submit", "shutdown", "shutdownNow")
        val THREAD_EFFECT_METHODS = setOf("start", "sleep", "join")
        val LATCH_TYPES = setOf("java.util.concurrent.CountDownLatch")
        val FUTURE_TYPES = setOf("java.util.concurrent.Future", "java.util.concurrent.CompletableFuture")
        val FUTURE_WAIT_METHODS = setOf("get", "join")
    }
}
