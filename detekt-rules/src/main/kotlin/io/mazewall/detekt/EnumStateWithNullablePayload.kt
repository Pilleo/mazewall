package io.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import org.jetbrains.kotlin.analysis.api.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaClassKind
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtDeclarationWithReturnType
import org.jetbrains.kotlin.psi.KtProperty

/**
 * An enum phase plus a nullable field can be started-without-a-pid.
 * A sealed type makes that combination unrepresentable. A bare enum is fine when variants carry no data.
 */
class EnumStateWithNullablePayload(
    config: Config,
) : Rule(
        config,
        "A lifecycle enum stored beside a nullable payload should be a sealed type.",
    ),
    RequiresAnalysisApi {
    override fun visitClass(klass: KtClass) {
        super.visitClass(klass)
        if (klass.isEnum() || klass.isInterface() || klass.isAnnotation() || klass.hasModifier(KtTokens.SEALED_KEYWORD)) {
            return
        }
        val declarations = storedDeclarations(klass)
        if (declarations.size < 2) return
        if (declarations.all { it.typeReference != null } &&
            declarations.none { it.typeReference?.typeElement is org.jetbrains.kotlin.psi.KtNullableType }
        ) {
            return
        }

        val stateName = analyze(klass) {
            val typed = declarations.map { declaration -> declaration to declaration.returnType }
            val stateMatch = typed.firstNotNullOfOrNull { (declaration, type) ->
                val symbol = type.symbol as? KaNamedClassSymbol ?: return@firstNotNullOfOrNull null
                if (symbol.classKind != KaClassKind.ENUM_CLASS) return@firstNotNullOfOrNull null
                val pkg = symbol.classId?.packageFqName?.asString()
                if (pkg != null && pkg.startsWith("java.")) return@firstNotNullOfOrNull null
                val name = symbol.name.asString()
                if (!isLifecycleEnumName(name)) return@firstNotNullOfOrNull null
                declaration to name
            } ?: return@analyze null

            val hasNullableSibling = typed.any { (declaration, type) ->
                declaration != stateMatch.first && type.isMarkedNullable
            }
            if (hasNullableSibling) stateMatch.second else null
        } ?: return

        report(
            Finding(
                Entity.atName(klass),
                "Enum $stateName is stored beside a nullable field. Use a sealed type so each phase carries only its own data.",
            ),
        )
    }

    private fun storedDeclarations(klass: KtClass): List<KtDeclarationWithReturnType> {
        val body = klass.declarations
            .filterIsInstance<KtProperty>()
            .filter { it.initializer != null || it.delegate != null || it.getter == null }
        val constructor = klass.primaryConstructor
            ?.valueParameters
            .orEmpty()
            .filter { it.hasValOrVar() }
        return body + constructor
    }

    private fun isLifecycleEnumName(name: String): Boolean = name.endsWith("State") || name.endsWith("Phase")
}
