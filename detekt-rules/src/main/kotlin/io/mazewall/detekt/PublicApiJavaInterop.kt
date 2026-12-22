package io.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.KaTypeArgumentWithVariance
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtAnnotated
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtDeclaration
import org.jetbrains.kotlin.psi.KtFunction
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.KtPrimaryConstructor
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtSecondaryConstructor
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Flags public/protected Kotlin APIs that hurt Java interoperability:
 * 1. Exposing Kotlin-only unsigned types or `@JvmInline value class` types in public signatures.
 * 2. Declaring public functions or constructors with default parameter values without `@JvmOverloads`.
 */
class PublicApiJavaInterop(
    config: Config,
) : Rule(
        config,
        "Public API declarations should avoid Kotlin-only unsigned/value-class types and annotate default parameters with @JvmOverloads.",
    ),
    RequiresAnalysisApi {
    @Configuration("Flag Kotlin unsigned types in public API signatures.")
    private val checkUnsignedTypes: Boolean by config(true)

    @Configuration("Flag @JvmInline value class types in public API signatures.")
    private val checkValueClasses: Boolean by config(false)

    @Configuration("Flag public functions and constructors with default parameter values missing @JvmOverloads.")
    private val checkMissingJvmOverloads: Boolean by config(false)

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!isPublicApi(function)) return
        checkDefaultParameters(function, isConstructor = false)
        checkSignatureTypes(function)
    }

    override fun visitPrimaryConstructor(constructor: KtPrimaryConstructor) {
        super.visitPrimaryConstructor(constructor)
        val owner = constructor.getContainingClassOrObject()
        if (!isPublicApi(constructor) || isNonOverloadableClass(owner)) return
        checkDefaultParameters(constructor, isConstructor = true)
        checkParameterTypes(constructor)
    }

    override fun visitSecondaryConstructor(constructor: KtSecondaryConstructor) {
        super.visitSecondaryConstructor(constructor)
        val owner = constructor.getContainingClassOrObject()
        if (!isPublicApi(constructor) || isNonOverloadableClass(owner)) return
        checkDefaultParameters(constructor, isConstructor = true)
        checkParameterTypes(constructor)
    }

    override fun visitProperty(property: KtProperty) {
        super.visitProperty(property)
        if ((!checkUnsignedTypes && !checkValueClasses) || property.isLocal || !isPublicApi(property)) return
        val offender = analyze(property) {
            findKotlinOnlyType(property.returnType) { it.symbol }
        }
        if (offender != null) {
            report(
                Finding(
                    Entity.atName(property),
                    "Public property exposes Kotlin-only type '$offender', which harms Java interoperability.",
                ),
            )
        }
    }

    private fun checkSignatureTypes(function: KtNamedFunction) {
        if (!checkUnsignedTypes && !checkValueClasses) return
        val offender = analyze(function) {
            function.valueParameters
                .firstNotNullOfOrNull { param -> findKotlinOnlyType(param.returnType) { it.symbol } }
                ?: findKotlinOnlyType(function.returnType) { it.symbol }
        }
        if (offender != null) {
            report(
                Finding(
                    Entity.atName(function),
                    "Public function exposes Kotlin-only type '$offender', which harms Java interoperability.",
                ),
            )
        }
    }

    private fun checkParameterTypes(constructor: KtFunction) {
        if (!checkUnsignedTypes && !checkValueClasses) return
        val offender = analyze(constructor) {
            constructor.valueParameters.firstNotNullOfOrNull { param -> findKotlinOnlyType(param.returnType) { it.symbol } }
        }
        if (offender != null) {
            report(
                Finding(
                    Entity.from(constructor),
                    "Public constructor exposes Kotlin-only type '$offender', which harms Java interoperability.",
                ),
            )
        }
    }

    private fun checkDefaultParameters(
        function: KtFunction,
        isConstructor: Boolean,
    ) {
        if (!checkMissingJvmOverloads) return
        if (function.valueParameters.none { it.hasDefaultValue() }) return
        if (hasAnnotation(function, "JvmOverloads")) return
        if (function.hasModifier(KtTokens.EXPECT_KEYWORD) || function.hasModifier(KtTokens.ACTUAL_KEYWORD)) return
        if (!isConstructor) {
            if (function.hasModifier(KtTokens.OVERRIDE_KEYWORD) ||
                function.hasModifier(KtTokens.OPEN_KEYWORD) ||
                function.hasModifier(KtTokens.ABSTRACT_KEYWORD) ||
                function.hasModifier(KtTokens.SUSPEND_KEYWORD)
            ) {
                return
            }
            val owner = function.containingClassOrObject as? KtClass
            if (owner != null && owner.isInterface()) return
            if (function.hasModifier(KtTokens.INLINE_KEYWORD) &&
                function.typeParameters.any { it.hasModifier(KtTokens.REIFIED_KEYWORD) }
            ) {
                return
            }
        }
        val entity = if (function is KtNamedFunction) Entity.atName(function) else Entity.from(function)
        report(
            Finding(
                entity,
                "Public API declaration with default parameter values should be annotated with @JvmOverloads for Java interoperability.",
            ),
        )
    }

    private fun isPublicApi(declaration: KtDeclaration): Boolean {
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

    private fun isNonOverloadableClass(owner: KtClassOrObject): Boolean {
        if (owner.hasModifier(KtTokens.EXPECT_KEYWORD) || owner.hasModifier(KtTokens.ACTUAL_KEYWORD)) return true
        val klass = owner as? KtClass ?: return true
        return klass.isInterface() || klass.isEnum() || klass.isSealed() || klass.isAnnotation()
    }

    private fun hasAnnotation(
        annotated: KtAnnotated,
        simpleName: String,
    ): Boolean =
        annotated.annotationEntries.any { entry ->
            entry.shortName?.asString() == simpleName
        }

    private fun findKotlinOnlyType(
        type: KaType,
        visited: MutableSet<KaType> = mutableSetOf(),
        resolveSymbol: (KaType) -> Any?,
    ): String? {
        if (!visited.add(type)) return null
        val symbol = resolveSymbol(type) as? KaNamedClassSymbol
        if (symbol != null) {
            val fqName = symbol.classId?.asFqNameString()
            if (checkUnsignedTypes && fqName != null && fqName in KOTLIN_UNSIGNED_TYPES) {
                return fqName
            }
            if (checkValueClasses && symbol.isInline) {
                return fqName ?: symbol.name.asString()
            }
        }
        if (type is KaClassType) {
            for (arg in type.typeArguments) {
                if (arg is KaTypeArgumentWithVariance) {
                    findKotlinOnlyType(arg.type, visited, resolveSymbol)?.let { return it }
                }
            }
        }
        return null
    }

    private companion object {
        val KOTLIN_UNSIGNED_TYPES =
            setOf(
                "kotlin.UByte",
                "kotlin.UShort",
                "kotlin.UInt",
                "kotlin.ULong",
                "kotlin.UByteArray",
                "kotlin.UShortArray",
                "kotlin.UIntArray",
                "kotlin.ULongArray",
            )
    }
}
