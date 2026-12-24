package io.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.psi.KtBlockExpression
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid

/**
 * Enforces FFM errno-capture invariants:
 * 1. `Linker.downcallHandle(...)` calls outside approved helpers must pass `captureCallState("errno")`.
 * 2. When a `MethodHandle.invoke*` passes a `captureState`/`errnoState` segment, no second
 *    `MethodHandle.invoke*` call may occur before reading errno from that segment.
 */
class MustCaptureErrnoImmediately(
    config: Config,
) : Rule(
        config,
        "FFM downcalls must capture errno via captureCallState(\"errno\") and read it immediately before the next native call.",
    ),
    RequiresAnalysisApi {
    @OptIn(KaExperimentalApi::class)
    override fun visitCallExpression(expression: KtCallExpression) {
        super.visitCallExpression(expression)
        if (expression.calleeExpression?.text != "downcallHandle") return
        val fileName = expression.containingKtFile.name
        if (fileName in APPROVED_DOWNCALL_FILES) return
        val isLinkerDowncall =
            analyze(expression) {
                val callableId = expression.resolveSuccessfulCall()?.symbol?.callableId
                callableId?.classId?.asFqNameString() == "java.lang.foreign.Linker" &&
                    callableId.callableName.asString() == "downcallHandle"
            }
        if (!isLinkerDowncall) return
        val hasErrnoCapture =
            expression.valueArguments.any { arg ->
                val text = arg.getArgumentExpression()?.text ?: ""
                text.contains("captureCallState") && text.contains("\"errno\"")
            }
        if (!hasErrnoCapture) {
            report(
                Finding(
                    Entity.from(expression),
                    "Linker.downcallHandle must include Linker.Option.captureCallState(\"errno\") or delegate to RealNativeHelper.downcall.",
                ),
            )
        }
    }

    override fun visitBlockExpression(expression: KtBlockExpression) {
        super.visitBlockExpression(expression)
        var pendingStateVar: String? = null
        var pendingCall: KtExpression? = null
        for (statement in expression.statements) {
            val invokeCall = findMethodHandleInvoke(statement)
            if (invokeCall != null) {
                val capturedState = findCaptureStateArgName(invokeCall)
                if (pendingStateVar != null && !readsVar(statement, pendingStateVar)) {
                    report(
                        Finding(
                            Entity.from(pendingCall ?: statement),
                            "Read captured errno from '$pendingStateVar' immediately after the FFM downcall before issuing another native call.",
                        ),
                    )
                    pendingStateVar = null
                    pendingCall = null
                }
                if (capturedState != null) {
                    pendingStateVar = capturedState
                    pendingCall = invokeCall
                }
            } else if (pendingStateVar != null && readsVar(statement, pendingStateVar)) {
                pendingStateVar = null
                pendingCall = null
            }
        }
    }

    private fun findMethodHandleInvoke(statement: KtExpression): KtCallExpression? {
        var found: KtCallExpression? = null
        statement.accept(
            object : KtTreeVisitorVoid() {
                override fun visitCallExpression(call: KtCallExpression) {
                    if (found != null) return
                    val name = call.calleeExpression?.text
                    if (name == "invoke" || name == "invokeExact") {
                        val parentDot = call.parent as? KtDotQualifiedExpression
                        if (parentDot != null && parentDot.selectorExpression === call) {
                            found = call
                            return
                        }
                    }
                    super.visitCallExpression(call)
                }
            },
        )
        return found
    }

    private fun findCaptureStateArgName(call: KtCallExpression): String? =
        call.valueArguments
            .mapNotNull { it.getArgumentExpression()?.text?.trim() }
            .firstOrNull { arg -> arg == "captureState" || arg == "errnoState" || arg.endsWith("CaptureState") || arg.endsWith("ErrnoState") }

    private fun readsVar(
        element: KtExpression,
        varName: String,
    ): Boolean = Regex("""\b${Regex.escape(varName)}\s*\.\s*(get|read)""").containsMatchIn(element.text)

    private companion object {
        val APPROVED_DOWNCALL_FILES =
            setOf(
                "RealNativeMemory.kt",
                "RealNativeSubprocess.kt",
                "RealNativeStackContexts.kt",
                "MemoryWrappers.kt",
            )
    }
}
