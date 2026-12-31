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
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtObjectDeclaration
import org.jetbrains.kotlin.psi.psiUtil.getParentOfType

/**
 * Flags ambient `LinuxNative.<capability>` accesses outside `LinuxNative` itself so production
 * code threads an explicit [dev.mazewall.platform.engine.NativeEngine] capability or calls
 * `LinuxNative.snapshot()` at the process boundary.
 */
class ForbiddenAmbientNativeAccess(
    config: Config,
) : Rule(
        config,
        "Avoid ambient LinuxNative capability access; accept an explicit NativeEngine or call LinuxNative.snapshot() at the boundary.",
    ),
    RequiresAnalysisApi {
    override fun visitDotQualifiedExpression(expression: KtDotQualifiedExpression) {
        super.visitDotQualifiedExpression(expression)
        val selectorText =
            expression.selectorExpression
                ?.text
                ?.substringBefore('(')
                ?.trim()
                ?: return
        if (selectorText !in FORBIDDEN_MEMBERS) return
        if (isInsideLinuxNativeObject(expression)) return
        val isAmbientLinuxNative =
            analyze(expression) {
                val receiverExpr = expression.receiverExpression
                val type = receiverExpr.expressionType
                val fqName = (type?.symbol as? KaNamedClassSymbol)?.classId?.asFqNameString()
                fqName == LINUX_NATIVE_FQ
            }
        if (isAmbientLinuxNative) {
            report(
                Finding(
                    Entity.from(expression),
                    "Ambient 'LinuxNative.$selectorText' access bypasses explicit NativeEngine capability threading; " +
                        "accept a NativeEngine parameter or call LinuxNative.snapshot() at the process boundary.",
                ),
            )
        }
    }

    private fun isInsideLinuxNativeObject(expression: KtDotQualifiedExpression): Boolean {
        if (expression.containingKtFile.packageFqName.asString() != "dev.mazewall.platform.engine") return false
        var obj = expression.getParentOfType<KtObjectDeclaration>(strict = true)
        while (obj != null) {
            if (obj.name == "LinuxNative") return true
            obj = obj.getParentOfType(strict = true)
        }
        return false
    }

    private companion object {
        const val LINUX_NATIVE_FQ = "dev.mazewall.platform.engine.LinuxNative"
        val FORBIDDEN_MEMBERS =
            setOf(
                "fileSystem",
                "networking",
                "process",
                "memory",
                "subprocess",
                "raw",
                "bpf",
                "isDescriptorLive",
            )
    }
}
