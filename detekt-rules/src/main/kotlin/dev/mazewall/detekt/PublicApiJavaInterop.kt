package dev.mazewall.detekt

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
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtFunction
import org.jetbrains.kotlin.psi.KtNamedFunction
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

    @Configuration("Flag public data classes on supported public APIs to preserve binary evolution freedom.")
    private val checkPublicDataClasses: Boolean by config(false)

    @Configuration("Flag @JvmInline value class inside generic type arguments (depth > 0) or on @JvmName declarations without @JvmExposeBoxed.")
    private val checkValueClassGenerics: Boolean by config(false)

    override fun visitClass(klass: KtClass) {
        super.visitClass(klass)
        if (!checkPublicDataClasses) return
        if (!klass.isData()) return
        if (!PublicApiVisibility.isPublicApi(klass)) return
        report(
            Finding(
                Entity.atName(klass),
                "Public data class '${klass.name}' freezes constructor/componentN/copy ABI. Use a regular class with explicit equals/hashCode/toString and a builder or factory instead.",
            ),
        )
    }

    override fun visitNamedFunction(function: KtNamedFunction) {
        super.visitNamedFunction(function)
        if (!PublicApiVisibility.isPublicApi(function)) return
        checkDefaultParameters(function, isConstructor = false)
        checkSignatureTypes(function)
    }

    override fun visitPrimaryConstructor(constructor: KtPrimaryConstructor) {
        super.visitPrimaryConstructor(constructor)
        val owner = constructor.getContainingClassOrObject()
        if (!PublicApiVisibility.isPublicApi(constructor) || isNonOverloadableClass(owner)) return
        checkDefaultParameters(constructor, isConstructor = true)
        checkParameterTypes(constructor)
    }

    override fun visitSecondaryConstructor(constructor: KtSecondaryConstructor) {
        super.visitSecondaryConstructor(constructor)
        val owner = constructor.getContainingClassOrObject()
        if (!PublicApiVisibility.isPublicApi(constructor) || isNonOverloadableClass(owner)) return
        checkDefaultParameters(constructor, isConstructor = true)
        checkParameterTypes(constructor)
    }

    override fun visitProperty(property: KtProperty) {
        super.visitProperty(property)
        if ((!checkUnsignedTypes && !checkValueClasses && !checkValueClassGenerics) || property.isLocal || !PublicApiVisibility.isPublicApi(property)) return
        val flagDirectValueClass =
            checkValueClasses || (checkValueClassGenerics && hasJvmNameWithoutExposeBoxed(property))
        val offender = analyze(property) {
            findKotlinOnlyType(property.returnType, flagDirectValueClass = flagDirectValueClass) { it.symbol }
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
        if (!checkUnsignedTypes && !checkValueClasses && !checkValueClassGenerics) return
        val flagDirectValueClass =
            checkValueClasses || (checkValueClassGenerics && hasJvmNameWithoutExposeBoxed(function))
        val offender = analyze(function) {
            function.valueParameters
                .firstNotNullOfOrNull { param ->
                    findKotlinOnlyType(param.returnType, flagDirectValueClass = flagDirectValueClass) { it.symbol }
                }
                ?: findKotlinOnlyType(function.returnType, flagDirectValueClass = flagDirectValueClass) { it.symbol }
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
        if (!checkUnsignedTypes && !checkValueClasses && !checkValueClassGenerics) return
        val flagDirectValueClass = checkValueClasses
        val offender = analyze(constructor) {
            constructor.valueParameters.firstNotNullOfOrNull { param ->
                findKotlinOnlyType(param.returnType, flagDirectValueClass = flagDirectValueClass) { it.symbol }
            }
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

    private fun hasJvmNameWithoutExposeBoxed(declaration: org.jetbrains.kotlin.psi.KtAnnotated): Boolean =
        PublicApiVisibility.hasAnnotation(declaration, "JvmName") &&
            !PublicApiVisibility.hasAnnotation(declaration, "JvmExposeBoxed")

    private fun checkDefaultParameters(
        function: KtFunction,
        isConstructor: Boolean,
    ) {
        if (!checkMissingJvmOverloads) return
        if (function.valueParameters.none { it.hasDefaultValue() }) return
        if (PublicApiVisibility.hasAnnotation(function, "JvmOverloads")) return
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

    private fun isNonOverloadableClass(owner: KtClassOrObject): Boolean {
        if (owner.hasModifier(KtTokens.EXPECT_KEYWORD) || owner.hasModifier(KtTokens.ACTUAL_KEYWORD)) return true
        val klass = owner as? KtClass ?: return true
        return klass.isInterface() || klass.isEnum() || klass.isSealed() || klass.isAnnotation()
    }

    private fun findKotlinOnlyType(
        type: KaType,
        depth: Int = 0,
        flagDirectValueClass: Boolean = checkValueClasses,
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
            val banValueClass = flagDirectValueClass || (checkValueClassGenerics && depth > 0)
            if (banValueClass && symbol.isInline) {
                return fqName ?: symbol.name.asString()
            }
        }
        if (type is KaClassType) {
            for (arg in type.typeArguments) {
                if (arg is KaTypeArgumentWithVariance) {
                    findKotlinOnlyType(arg.type, depth + 1, flagDirectValueClass, visited, resolveSymbol)?.let { return it }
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
