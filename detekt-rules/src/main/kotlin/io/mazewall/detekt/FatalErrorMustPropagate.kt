package io.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.KaSession
import org.jetbrains.kotlin.analysis.api.expressions.expressionType
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.allSupertypes
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtIsExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.KtTryExpression

/**
 * Flags `catch` clauses matching `Throwable` or `Error` (including `Error` subtypes) that do not
 * unconditionally terminate via a `Nothing`-typed body (`throw`, `error(...)`, `exitProcess(...)`)
 * or `Runtime.halt(...)`, and do not explicitly guard and rethrow `Error` before recovering.
 */
class FatalErrorMustPropagate(
    config: Config,
) : Rule(
        config,
        "Fatal Error and Throwable catches must rethrow, terminate with Nothing, call Runtime.halt, or explicitly rethrow Error before recovering.",
    ),
    RequiresAnalysisApi {
    @Configuration("Specific non-VM Error subtypes allowed at optional native/SPI loading boundaries.")
    private val ignoredErrorTypes: List<String> by config(emptyList())

    override fun visitTryExpression(expression: KtTryExpression) {
        super.visitTryExpression(expression)
        for (clause in expression.catchClauses) {
            inspectCatchClause(clause)
        }
    }

    @OptIn(KaExperimentalApi::class)
    private fun inspectCatchClause(clause: KtCatchClause) {
        val param = clause.catchParameter ?: return
        val paramName = param.name ?: return
        val body = clause.catchBody ?: return

        val caughtTypeName = analyze(clause) {
            val type = param.returnType
            val directFq = (type.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString()
            if (directFq != null && directFq in ignoredErrorTypes) return@analyze null
            val isFatalCatch =
                directFq in FATAL_ROOT_TYPES ||
                    type.allSupertypes.any { supertype ->
                        (supertype.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString() in ERROR_ROOT_TYPES
                    }
            if (!isFatalCatch) return@analyze null

            if (isNothing(body.expressionType)) return@analyze null
            if (containsRuntimeHalt(body)) return@analyze null
            if (containsErrorRethrowGuard(body, paramName)) return@analyze null

            directFq ?: type.toString()
        } ?: return

        report(
            Finding(
                Entity.from(clause),
                "Catch of '$caughtTypeName' may swallow a fatal java.lang.Error. Rethrow/terminate with Nothing, call Runtime.halt(), or add an explicit 'if ($paramName is Error) throw $paramName' guard.",
            ),
        )
    }

    @OptIn(KaExperimentalApi::class)
    context(_: KaSession)
    private fun containsRuntimeHalt(body: KtElement): Boolean {
        var found = false
        body.accept(
            object : KtTreeVisitorVoid() {
                override fun visitCallExpression(expression: KtCallExpression) {
                    if (found) return
                    val callableId = expression.resolveSuccessfulCall()?.symbol?.callableId
                    if (callableId?.callableName?.asString() == "halt" &&
                        callableId.classId?.asFqNameString() == "java.lang.Runtime"
                    ) {
                        found = true
                        return
                    }
                    super.visitCallExpression(expression)
                }
            },
        )
        return found
    }

    context(_: KaSession)
    private fun containsErrorRethrowGuard(
        body: KtElement,
        paramName: String,
    ): Boolean {
        var found = false
        body.accept(
            object : KtTreeVisitorVoid() {
                override fun visitIfExpression(expression: KtIfExpression) {
                    if (found) return
                    val cond = expression.condition
                    val thenBranch = expression.then
                    if (cond is KtIsExpression &&
                        !cond.isNegated &&
                        (cond.leftHandSide as? KtNameReferenceExpression)?.getReferencedName() == paramName &&
                        cond.typeReference?.text in FATAL_ROOT_GUARD_NAMES &&
                        thenBranch != null &&
                        (isNothing(thenBranch.expressionType) || containsRuntimeHalt(thenBranch))
                    ) {
                        found = true
                        return
                    }
                    super.visitIfExpression(expression)
                }
            },
        )
        return found
    }

    private fun isNothing(type: KaType?): Boolean = (type?.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString() == "kotlin.Nothing"

    private companion object {
        val ERROR_ROOT_TYPES = setOf("kotlin.Error", "java.lang.Error")
        val FATAL_ROOT_TYPES = setOf("kotlin.Throwable", "java.lang.Throwable", "kotlin.Error", "java.lang.Error")
        val FATAL_ROOT_GUARD_NAMES = setOf("Error", "Throwable", "java.lang.Error", "java.lang.Throwable", "kotlin.Error", "kotlin.Throwable")
    }
}
