package dev.mazewall.detekt

import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Shared public-API visibility predicate for Mazewall Detekt rules.
 * Excludes `*.internal` packages, `@MazewallInternal` files/declarations/owners,
 * `private`/`internal` declarations, local declarations, and anonymous object literals.
 */
internal object PublicApiVisibility {
    fun isPublicApi(declaration: KtDeclaration): Boolean {
        val packageName = declaration.containingKtFile.packageFqName.asString()
        if (packageName == "internal" || packageName.endsWith(".internal") || packageName.contains(".internal.")) {
            return false
        }
        if (declaration.containingKtFile.annotationEntries.any { it.shortName?.asString() == "MazewallInternal" }) {
            return false
        }
        if (isLocalDeclaration(declaration)) return false
        if (isHidden(declaration)) return false

        var enclosing: KtClassOrObject? = declaration.containingClassOrObject
        while (enclosing != null) {
            if (enclosing is KtObjectDeclaration && enclosing.isObjectLiteral()) return false
            if (isHidden(enclosing)) return false
            enclosing = enclosing.containingClassOrObject
        }
        return true
    }

    fun hasAnnotation(
        annotated: KtAnnotated,
        simpleName: String,
    ): Boolean =
        annotated.annotationEntries.any { entry ->
            entry.shortName?.asString() == simpleName
        }

    private fun isLocalDeclaration(declaration: KtDeclaration): Boolean {
        var parent = declaration.parent
        while (parent != null) {
            if (parent is KtBlockExpression) return true
            parent = parent.parent
        }
        return false
    }

    private fun isHidden(declaration: KtDeclaration): Boolean {
        if (declaration.hasModifier(KtTokens.PRIVATE_KEYWORD) || declaration.hasModifier(KtTokens.INTERNAL_KEYWORD)) {
            return true
        }
        return hasAnnotation(declaration, "MazewallInternal")
    }
}
