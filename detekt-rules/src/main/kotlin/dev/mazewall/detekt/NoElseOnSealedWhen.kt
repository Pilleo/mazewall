package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.expressions.expressionType
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.symbols.KaSymbolModality
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIsExpression
import org.jetbrains.kotlin.psi.KtParenthesizedExpression
import org.jetbrains.kotlin.psi.KtWhenConditionWithExpression
import org.jetbrains.kotlin.psi.KtWhenEntry
import org.jetbrains.kotlin.psi.KtWhenExpression

/**
 * Flags `else ->` branches on `when` expressions whose subject (or subjectless `is`-dispatch
 * target) is a non-ignored `sealed` type, enforcing ADR-006 exhaustive handling.
 */
class NoElseOnSealedWhen(
    config: Config,
) : Rule(
        config,
        "Do not use an else branch when branching on a sealed type; handle every subtype explicitly (ADR-006).",
    ),
    RequiresAnalysisApi {
    @Configuration("Fully qualified sealed type names allowed to use an else branch.")
    private val ignoredSubjectTypes: List<String> by config(emptyList())

    override fun visitWhenExpression(expression: KtWhenExpression) {
        super.visitWhenExpression(expression)
        val elseEntry = expression.entries.firstOrNull { it.isElse } ?: return
        val ignored = ignoredSubjectTypes.toSet()

        val flaggedType =
            if (expression.subjectVariable != null || expression.subjectExpression != null) {
                findSealedSubjectFqName(expression, ignored)
            } else {
                findSealedSubjectlessFqName(expression, ignored)
            } ?: return

        report(
            Finding(
                Entity.from(elseEntry),
                "Remove the else branch on sealed type '$flaggedType' and handle all subtypes explicitly (ADR-006).",
            ),
        )
    }

    private fun findSealedSubjectFqName(
        expression: KtWhenExpression,
        ignored: Set<String>,
    ): String? =
        analyze(expression) {
            val type =
                expression.subjectVariable?.returnType
                    ?: expression.subjectExpression?.expressionType
                    ?: return@analyze null
            sealedFqNameIfNotIgnored(type, ignored)
        }

    private fun findSealedSubjectlessFqName(
        expression: KtWhenExpression,
        ignored: Set<String>,
    ): String? {
        val entries = expression.entries.filterNot { it.isElse }
        val bareIsTargets = mutableListOf<KtExpression>()
        val branchesByTargetText = linkedMapOf<String, MutableList<Pair<KtWhenEntry, KtExpression>>>()

        for (entry in entries) {
            if (entry.conditions.size == 1) {
                val singleExpr = (entry.conditions[0] as? KtWhenConditionWithExpression)?.expression
                val deparen = singleExpr?.let(::deparenthesize)
                if (deparen is KtIsExpression && !deparen.isNegated) {
                    bareIsTargets += deparen.leftHandSide
                }
            }

            val seenInEntry = mutableSetOf<String>()
            for (condition in entry.conditions) {
                val expr = (condition as? KtWhenConditionWithExpression)?.expression ?: continue
                for (isExpr in collectPositiveConjunctionIs(expr)) {
                    val key = isExpr.leftHandSide.text
                    if (seenInEntry.add(key)) {
                        branchesByTargetText.getOrPut(key) { mutableListOf() } += entry to isExpr.leftHandSide
                    }
                }
            }
        }

        val multiBranchTargets =
            branchesByTargetText.values
                .filter { it.size >= 2 }
                .map { it.first().second }

        val candidates = bareIsTargets + multiBranchTargets
        if (candidates.isEmpty()) return null

        return analyze(expression) {
            candidates.firstNotNullOfOrNull { target ->
                target.expressionType?.let { type -> sealedFqNameIfNotIgnored(type, ignored) }
            }
        }
    }

    private fun collectPositiveConjunctionIs(expression: KtExpression): List<KtIsExpression> {
        val deparen = deparenthesize(expression)
        return when {
            deparen is KtIsExpression && !deparen.isNegated -> listOf(deparen)
            deparen is KtBinaryExpression && deparen.operationToken == KtTokens.ANDAND -> {
                val left = deparen.left?.let(::collectPositiveConjunctionIs).orEmpty()
                val right = deparen.right?.let(::collectPositiveConjunctionIs).orEmpty()
                left + right
            }
            else -> emptyList()
        }
    }

    private fun deparenthesize(expression: KtExpression): KtExpression {
        var current = expression
        while (current is KtParenthesizedExpression) {
            current = current.expression ?: return current
        }
        return current
    }

    private fun sealedFqNameIfNotIgnored(
        type: KaType,
        ignored: Set<String>,
    ): String? {
        val symbol = type.symbol as? KaNamedClassSymbol ?: return null
        if (symbol.modality != KaSymbolModality.SEALED) return null
        val fqName = symbol.classId?.asFqNameString() ?: return null
        if (fqName in ignored) return null
        return fqName
    }
}
