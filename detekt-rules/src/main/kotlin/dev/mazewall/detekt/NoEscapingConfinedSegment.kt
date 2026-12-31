package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import org.jetbrains.kotlin.analysis.api.expressions.expressionType
import org.jetbrains.kotlin.analysis.api.expressions.returnType
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.analysis.api.symbols.KaNamedClassSymbol
import org.jetbrains.kotlin.analysis.api.types.KaClassType
import org.jetbrains.kotlin.analysis.api.types.KaType
import org.jetbrains.kotlin.analysis.api.types.KaTypeArgumentWithVariance
import org.jetbrains.kotlin.analysis.api.types.symbol
import org.jetbrains.kotlin.lexer.KtTokens
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClass
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNameReferenceExpression
import org.jetbrains.kotlin.psi.KtProperty
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid
import org.jetbrains.kotlin.psi.psiUtil.containingClassOrObject

/**
 * Flags confined FFM segment escapes:
 * 1. Returning a confined/managed/raw `MemorySegment` (or wrapper) out of `ofConfined().use { ... }`.
 * 2. Capturing the confined arena or a confined-arena-derived segment in a thread/async launch lambda.
 * 3. Storing a `ConfinedSegment` as a backing-field property on a non-`@JvmInline` class.
 */
class NoEscapingConfinedSegment(
    config: Config,
) : Rule(
        config,
        "Confined native segments must not escape their NativeArena.ofConfined().use scope, cross threads, or live in heap fields.",
    ),
    RequiresAnalysisApi {
    override fun visitProperty(property: KtProperty) {
        super.visitProperty(property)
        if (property.isLocal) return
        if (property.getter?.hasBody() == true && property.initializer == null) return
        if (property.hasModifier(KtTokens.ABSTRACT_KEYWORD)) return
        val owner = property.containingClassOrObject as? KtClass ?: return
        if (owner.isValue() || owner.hasModifier(KtTokens.VALUE_KEYWORD)) return
        val isConfinedField =
            analyze(property) {
                val type = property.returnType
                (type.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString() == CONFINED_SEGMENT_FQ
            }
        if (isConfinedField) {
            report(
                Finding(
                    Entity.atName(property),
                    "Storing ConfinedSegment in a heap field risks cross-thread access or use-after-free.",
                ),
            )
        }
    }

    override fun visitParameter(parameter: org.jetbrains.kotlin.psi.KtParameter) {
        super.visitParameter(parameter)
        if (!parameter.hasValOrVar()) return
        val owner = parameter.containingClassOrObject as? KtClass ?: return
        if (owner.isValue() || owner.hasModifier(KtTokens.VALUE_KEYWORD)) return
        val isConfinedField =
            analyze(parameter) {
                val type = parameter.returnType
                (type.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString() == CONFINED_SEGMENT_FQ
            }
        if (isConfinedField) {
            report(
                Finding(
                    Entity.atName(parameter),
                    "Storing ConfinedSegment in a heap field risks cross-thread access or use-after-free.",
                ),
            )
        }
    }

    override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
        super.visitDotQualifiedExpression(expression)
        val useCall = expression.selectorExpression as? KtCallExpression ?: return
        if (useCall.calleeExpression?.text != "use") return
        val receiverCall = expression.receiverExpression as? KtDotQualifiedExpression ?: return
        if (receiverCall.selectorExpression
            ?.text
            ?.substringBefore('(')
            ?.trim() != "ofConfined"
        ) {
                return
            }
        val ownerText = receiverCall.receiverExpression.text.substringAfterLast('.')
        if (ownerText != "NativeArena" && ownerText != "Arena") return

        checkEscapingReturn(expression)
        val lambda = useCall.lambdaArguments.firstOrNull()?.getLambdaExpression() ?: return
        checkCrossThreadCapture(lambda)
    }

    private fun checkEscapingReturn(expression: KtDotQualifiedExpression) {
        val escapingType =
            analyze(expression) {
                val retType = expression.expressionType ?: return@analyze null
                findEscapingSegmentType(retType) { it.symbol }
            }
        if (escapingType != null) {
            report(
                Finding(
                    Entity.from(expression),
                    "Confined native segment '$escapingType' escapes NativeArena.ofConfined().use scope.",
                ),
            )
        }
    }

    private fun checkCrossThreadCapture(lambda: KtLambdaExpression) {
        val arenaName = lambda.valueParameters.firstOrNull()?.name ?: "it"
        val body = lambda.bodyExpression ?: return
        val tracked = mutableSetOf(arenaName)
        body.accept(
            object : KtTreeVisitorVoid() {
                override fun visitProperty(property: KtProperty) {
                    val name = property.name
                    val init = property.initializer
                    if (name != null && init != null && referencesAny(init, tracked)) {
                        tracked.add(name)
                    }
                    super.visitProperty(property)
                }

                override fun visitCallExpression(call: KtCallExpression) {
                    val callee = call.calleeExpression?.text
                    if (callee in THREAD_LAUNCH_CALLEES) {
                        val innerLambda =
                            call.lambdaArguments.firstOrNull()?.getLambdaExpression()
                                ?: call.valueArguments.firstOrNull()?.getArgumentExpression() as? KtLambdaExpression
                        if (innerLambda != null && referencesAny(innerLambda, tracked)) {
                            report(
                                Finding(
                                    Entity.from(call),
                                    "Confined arena or segment captured across thread boundary inside '$callee'.",
                                ),
                            )
                        }
                    }
                    super.visitCallExpression(call)
                }
            },
        )
    }

    private fun referencesAny(
        element: org.jetbrains.kotlin.psi.KtElement,
        names: Set<String>,
    ): Boolean {
        var found = false
        element.accept(
            object : KtTreeVisitorVoid() {
                override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
                    if (expression is KtNameReferenceExpression && expression.getReferencedName() in names) {
                        found = true
                    }
                }
            },
        )
        return found
    }

    private fun findEscapingSegmentType(
        type: KaType,
        visited: MutableSet<KaType> = mutableSetOf(),
        resolveSymbol: (KaType) -> Any?,
    ): String? {
        if (!visited.add(type)) return null
        val symbol = resolveSymbol(type) as? KaNamedClassSymbol
        val fqName = symbol?.classId?.asFqNameString()
        if (fqName != null && fqName in SEGMENT_TYPES) return fqName
        if (type is KaClassType) {
            for (arg in type.typeArguments) {
                if (arg is KaTypeArgumentWithVariance) {
                    findEscapingSegmentType(arg.type, visited, resolveSymbol)?.let { return it }
                }
            }
        }
        return null
    }

    private companion object {
        const val CONFINED_SEGMENT_FQ = "dev.mazewall.ffi.memory.ConfinedSegment"
        val SEGMENT_TYPES =
            setOf(
                CONFINED_SEGMENT_FQ,
                "dev.mazewall.ffi.memory.ManagedSegment",
                "java.lang.foreign.MemorySegment",
                "dev.mazewall.ffi.memory.PollFdSegment",
                "dev.mazewall.ffi.memory.IovecSegment",
                "dev.mazewall.ffi.memory.MsghdrSegment",
                "dev.mazewall.ffi.memory.SockFilterSegment",
                "dev.mazewall.ffi.memory.SiginfoSegment",
                "dev.mazewall.ffi.memory.EpollEventSegment",
            )
        val THREAD_LAUNCH_CALLEES =
            setOf(
                "Thread",
                "Runnable",
                "execute",
                "submit",
                "supplyAsync",
                "runAsync",
                "start",
                "unstarted",
            )
    }
}
