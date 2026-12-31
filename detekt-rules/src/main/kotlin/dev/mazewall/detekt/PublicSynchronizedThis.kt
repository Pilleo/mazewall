package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import org.jetbrains.kotlin.analysis.api.expressions.expressionType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.analysis.api.types.type
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtPropertyAccessor
import org.jetbrains.kotlin.psi.KtThisExpression
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Prevents public API classes and objects from acquiring the monitor on `this`,
 * which allows external callers to deadlock or interfere with internal synchronization.
 */
class PublicSynchronizedThis(
    config: Config,
) : Rule(
        config,
        "Public API classes and objects must not lock on 'this' via @Synchronized or synchronized(this); use a private lock object instead.",
    ),
    RequiresAnalysisApi {
    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        checkSynchronizedAnnotation(function, function.containingClassOrObject, Entity.atName(function))
    }

    override fun visitPropertyAccessor(accessor: KtPropertyAccessor) {
        super.visitPropertyAccessor(accessor)
        val owner = accessor.property.containingClassOrObject
        checkSynchronizedAnnotation(accessor, owner, Entity.from(accessor))
    }

    override fun visitCallExpression(expression: KtCallExpression) {
        super.visitCallExpression(expression)
        if (expression.calleeExpression?.text != "synchronized") return
        val firstArg = expression.valueArguments.firstOrNull()?.getArgumentExpression() as? KtThisExpression ?: return

        val targetOwner = analyze(expression) {
            val type = firstArg.expressionType ?: return@analyze null
            val symbol = type.symbol as? KaNamedClassSymbol ?: return@analyze null
            symbol.psi as? KtClassOrObject
        } ?: return

        if (!PublicApiVisibility.isPublicApi(targetOwner)) return
        val ownerName = targetOwner.name ?: "<anonymous>"
        report(
            Finding(
                Entity.from(expression),
                "Avoid synchronized(this) on public API type '$ownerName'. Use a private lock object instead.",
            ),
        )
    }

    private fun checkSynchronizedAnnotation(
        annotated: KtAnnotated,
        owner: KtClassOrObject?,
        entity: Entity,
    ) {
        if (owner == null) return
        if (!hasJvmSynchronized(annotated)) return
        if (!PublicApiVisibility.isPublicApi(owner)) return
        val ownerName = owner.name ?: "<anonymous>"
        report(
            Finding(
                entity,
                "Avoid @Synchronized on public API type '$ownerName'. Use a private lock object with synchronized(lock) instead.",
            ),
        )
    }

    private fun hasJvmSynchronized(annotated: KtAnnotated): Boolean {
        val candidates = annotated.annotationEntries.filter { it.shortName?.asString() == "Synchronized" }
        if (candidates.isEmpty()) return false
        return analyze(annotated) {
            candidates.any { entry ->
                val fqName = entry.typeReference
                    ?.type
                    ?.symbol
                    ?.classId
                    ?.asFqNameString()
                fqName == null || fqName == "kotlin.jvm.Synchronized"
            }
        }
    }
}
