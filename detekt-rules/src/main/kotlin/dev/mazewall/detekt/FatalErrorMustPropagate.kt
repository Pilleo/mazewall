package dev.mazewall.detekt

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
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtCatchClause
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtElement
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression
import org.jetbrains.kotlin.psi.KtIsExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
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
            if (unconditionallyHalts(body)) return@analyze null
            if (containsTopLevelErrorRethrowGuard(body, paramName)) return@analyze null

            directFq ?: type.toString()
        } ?: return

        report(
            Finding(
                Entity.from(clause),
                "Catch of '$caughtTypeName' may swallow a fatal java.lang.Error. Rethrow/terminate with Nothing, call Runtime.halt(), or add an explicit 'if ($paramName is Error) throw $paramName' guard.",
            ),
        )
    }

    /**
     * Checks whether [element] unconditionally terminates via `Runtime.halt(...)` or a
     * `Nothing`-typed expression without descending into lambdas, local declarations, or
     * single-branch conditionals.
     */
    @OptIn(KaExperimentalApi::class)
    context(_: KaSession)
    private fun unconditionallyHalts(element: KtElement): Boolean =
        when (element) {
            is KtBlockExpression -> element.statements.any { unconditionallyHalts(it) }
            is KtDotQualifiedExpression -> element.selectorExpression?.let { unconditionallyHalts(it) } == true
            is KtCallExpression -> isRuntimeHaltCall(element)
            is KtIfExpression -> {
                val thenBranch = element.then
                val elseBranch = element.`else`
                thenBranch != null &&
                    elseBranch != null &&
                    (isNothing(thenBranch.expressionType) || unconditionallyHalts(thenBranch)) &&
                    (isNothing(elseBranch.expressionType) || unconditionallyHalts(elseBranch))
            }
            is KtExpression -> isNothing(element.expressionType)
            else -> false
        }

    @OptIn(KaExperimentalApi::class)
    context(_: KaSession)
    private fun isRuntimeHaltCall(expression: KtCallExpression): Boolean {
        val callableId = expression.resolveSuccessfulCall()?.symbol?.callableId ?: return false
        return callableId.callableName.asString() == "halt" &&
            callableId.classId?.asFqNameString() == "java.lang.Runtime"
    }

    /**
     * Requires an unconditional top-level `if (<paramName> is Error) <rethrow/halt>` guard
     * dominating exit paths of [body]. Does not descend into lambdas, nested functions/classes/
     * objects, or conditional branches.
     */
    context(_: KaSession)
    private fun containsTopLevelErrorRethrowGuard(
        body: KtElement,
        paramName: String,
    ): Boolean {
        val topLevelStatements =
            when (body) {
                is KtBlockExpression -> body.statements
                else -> listOf(body)
            }
        return topLevelStatements.any { stmt ->
            val ifExpr = stmt as? KtIfExpression ?: return@any false
            val cond = ifExpr.condition as? KtIsExpression ?: return@any false
            val thenBranch = ifExpr.then ?: return@any false
            !cond.isNegated &&
                (cond.leftHandSide as? KtNameReferenceExpression)?.getReferencedName() == paramName &&
                cond.typeReference?.text in FATAL_ROOT_GUARD_NAMES &&
                (isNothing(thenBranch.expressionType) || unconditionallyHalts(thenBranch))
        }
    }

    private fun isNothing(type: KaType?): Boolean = (type?.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString() == "kotlin.Nothing"

    private companion object {
        val ERROR_ROOT_TYPES = setOf("kotlin.Error", "java.lang.Error")
        val FATAL_ROOT_TYPES = setOf("kotlin.Throwable", "java.lang.Throwable", "kotlin.Error", "java.lang.Error")
        val FATAL_ROOT_GUARD_NAMES = setOf("Error", "Throwable", "java.lang.Error", "java.lang.Throwable", "kotlin.Error", "kotlin.Throwable")
    }
}
