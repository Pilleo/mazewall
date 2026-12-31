package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtIfExpression

/** A long if/else chain hides a missing case. `when` keeps a closed subject exhaustive. */
class LongIfElseChain(
    config: Config,
) : Rule(
    config,
    "An if/else chain of this length should be a when so a closed subject cannot grow a silent case.",
) {
    @Configuration("Minimum number of branches in an if/else chain before reporting.")
    private val threshold: Int by config(DEFAULT_THRESHOLD)

    override fun visitIfExpression(expression: KtIfExpression) {
        super.visitIfExpression(expression)
        if (!isChainHead(expression)) return
        val branches = branchCount(expression)
        if (branches >= threshold) {
            report(
                Finding(
                    Entity.from(expression),
                    "If/else chain has $branches branches. Use when so a closed subject stays exhaustive.",
                ),
            )
        }
    }

    private fun isChainHead(expression: KtIfExpression): Boolean {
        val owner = expression.parent?.parent
        return owner !is KtIfExpression || owner.`else` != expression
    }

    private fun branchCount(expression: KtIfExpression): Int {
        var count = 1
        var remaining: KtExpression? = expression.`else`
        while (remaining is KtIfExpression) {
            count++
            remaining = remaining.`else`
        }
        if (remaining != null) count++
        return count
    }

    private companion object {
        const val DEFAULT_THRESHOLD = 4
    }
}
