package dev.mazewall.detekt

import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.resolution.KaFunctionCall
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.allSupertypes
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtLambdaArgument
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtValueArgument
import org.jetbrains.kotlin.psi.KtValueArgumentList

/**
 * Walks direct calls within [bodies], optionally descending up to [maxDepth] hops into intra-module
 * [KtNamedFunction] callees while skipping deferred lambdas, local functions, and nested types.
 */
@OptIn(KaExperimentalApi::class)
context(_: KaSession)
internal fun walkDirectCalls(
    bodies: Collection<KtElement>,
    checkTwoHop: Boolean,
    maxDepth: Int,
    synchronizedLabel: String,
    classifyCall: (resolved: KaFunctionCall<*>, declaredClass: String?, method: String) -> String?,
    classifyCallee: (callee: KtNamedFunction, nextTrail: String) -> String? = { _, _ -> null },
): List<Pair<KtCallExpression, String>> {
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
                    if (isSynchronousInlineHofLambda(lambdaExpression)) {
                        super.visitLambdaExpression(lambdaExpression)
                    }
                    // Otherwise skip deferred/escaping lambdas created inside the guarded region.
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
                        found += anchor to if (callTrail.isEmpty()) synchronizedLabel else "$callTrail -> $synchronizedLabel"
                        return
                    }
                    val resolved = inner.resolveSuccessfulCall()
                    val sym = resolved?.symbol
                    val callableId = sym?.callableId
                    val method = callableId?.callableName?.asString()
                    val declaredClass = callableId?.classId?.asFqNameString()
                    if (resolved != null && method != null) {
                        val reason = classifyCall(resolved, declaredClass, method)
                        if (reason != null) {
                            found += anchor to if (callTrail.isEmpty()) reason else "$callTrail -> $reason"
                        }
                    }
                    if (checkTwoHop && depth < maxDepth) {
                        val callee = sym?.psi as? KtNamedFunction
                        if (callee != null && visitedCallees.add(callee)) {
                            val calleeLabel = callee.name ?: innerName ?: "<fn>"
                            val nextTrail = if (callTrail.isEmpty()) calleeLabel else "$callTrail -> $calleeLabel"
                            classifyCallee(callee, nextTrail)?.let { found += anchor to it }
                            callee.bodyExpression?.let { calleeBody ->
                                walkBody(calleeBody, depth + 1, anchor, nextTrail)
                            }
                        }
                    }
                    super.visitCallExpression(inner)
                }
            },
        )
    }

    for (body in bodies) {
        walkBody(body, depth = 0, reportAnchor = null, callTrail = "")
    }
    return found
}

@OptIn(KaExperimentalApi::class)
context(_: KaSession)
internal fun receiverMatches(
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

private val SYNC_INLINE_HOF_NAMES =
    setOf("let", "also", "apply", "run", "with", "use", "forEach", "map", "withLock")

private val SYNC_INLINE_HOF_PACKAGES =
    setOf("kotlin", "kotlin.io", "kotlin.collections", "kotlin.concurrent")

@OptIn(KaExperimentalApi::class)
context(_: KaSession)
private fun isSynchronousInlineHofLambda(lambdaExpression: KtLambdaExpression): Boolean {
    val call =
        when (val parent = lambdaExpression.parent) {
            is KtLambdaArgument -> parent.parent as? KtCallExpression
            is KtValueArgument -> (parent.parent as? KtValueArgumentList)?.parent as? KtCallExpression
            else -> null
        } ?: return false
    val calleeName = call.calleeExpression?.text ?: return false
    if (calleeName !in SYNC_INLINE_HOF_NAMES) return false
    val declaredPkg =
        call
            .resolveSuccessfulCall()
            ?.symbol
            ?.callableId
            ?.packageName
            ?.asString()
    return declaredPkg == null || declaredPkg in SYNC_INLINE_HOF_PACKAGES
}

@OptIn(KaExperimentalApi::class)
context(_: KaSession)
internal fun typeMatchesAny(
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
