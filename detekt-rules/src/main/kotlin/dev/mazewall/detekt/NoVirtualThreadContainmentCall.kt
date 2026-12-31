package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.RequiresAnalysisApi
import dev.detekt.api.Rule
import org.jetbrains.kotlin.analysis.api.KaExperimentalApi
import org.jetbrains.kotlin.analysis.api.resolution.resolveSuccessfulCall
import org.jetbrains.kotlin.analysis.api.resolution.symbol
import org.jetbrains.kotlin.analysis.api.session.analyze
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtDotQualifiedExpression
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtTreeVisitorVoid

/**
 * Flags calling seccomp/landlock containment installation routines inside virtual-thread launch
 * lambdas (`Thread.ofVirtual().start/unstarted { ... }`, `Thread.startVirtualThread { ... }`).
 * Installing seccomp from a virtual thread permanently contaminates its carrier OS thread.
 */
class NoVirtualThreadContainmentCall(
    config: Config,
) : Rule(
        config,
        "Never install Seccomp/Landlock containment from a virtual thread; it permanently contaminates the carrier OS thread.",
    ),
    RequiresAnalysisApi {
    @OptIn(KaExperimentalApi::class)
    override fun visitCallExpression(expression: KtCallExpression) {
        super.visitCallExpression(expression)
        val lambda = extractVirtualThreadLambda(expression) ?: return
        val body = lambda.bodyExpression ?: return
        val offenders =
            analyze(body) {
                val found = mutableListOf<Pair<KtCallExpression, String>>()
                body.accept(
                    object : KtTreeVisitorVoid() {
                        override fun visitCallExpression(inner: KtCallExpression) {
                            if (isPlatformThreadLaunch(inner)) return
                            val resolved = inner.resolveSuccessfulCall()
                            val sym = resolved?.symbol
                            val callableId = sym?.callableId
                            val fqOwner = callableId?.classId?.asFqNameString()
                            val name = callableId?.callableName?.asString()
                            val hasAnnotation =
                                sym?.annotations?.any {
                                    val ann = it.classId?.shortClassName?.asString()
                                    ann == "PlatformThreadOnly" || ann == "RequiresPlatformThread"
                                } == true
                            val isTopLevelInstall =
                                callableId?.classId == null &&
                                    callableId?.packageName?.asString() == "dev.mazewall.enforcer.api" &&
                                    name == "installOnSignalIsolatedDedicatedProcess"
                            if (hasAnnotation || isTopLevelInstall || (fqOwner != null && name != null && isContainmentCall(fqOwner, name))) {
                                found += inner to "${fqOwner ?: "dev.mazewall.enforcer.api"}.${name ?: inner.calleeExpression?.text}"
                            }
                            super.visitCallExpression(inner)
                        }
                    },
                )
                found
            }
        for ((call, label) in offenders) {
            report(
                Finding(
                    Entity.from(call),
                    "Containment installation '$label' must not run inside a virtual thread; it permanently contaminates the carrier thread.",
                ),
            )
        }
    }

    private fun extractVirtualThreadLambda(expression: KtCallExpression): KtLambdaExpression? {
        val callee = expression.calleeExpression?.text ?: return null
        val parentDot = expression.parent as? KtDotQualifiedExpression ?: return null
        if (parentDot.selectorExpression !== expression) return null
        val receiverText = parentDot.receiverExpression.text
        val isDirectVirtual =
            (callee == "startVirtualThread" && receiverText.endsWith("Thread")) ||
                ((callee == "start" || callee == "unstarted") && receiverText.contains("ofVirtual()")) ||
                ((callee == "execute" || callee == "submit") && receiverText.contains("newVirtualThreadPerTaskExecutor()"))
        if (!isDirectVirtual) return null
        return expression.lambdaArguments.firstOrNull()?.getLambdaExpression()
            ?: expression.valueArguments.firstOrNull()?.getArgumentExpression() as? KtLambdaExpression
    }

    private fun isPlatformThreadLaunch(call: KtCallExpression): Boolean {
        val callee = call.calleeExpression?.text ?: return false
        if (callee != "start" && callee != "unstarted") return false
        val parentDot = call.parent as? KtDotQualifiedExpression ?: return false
        return parentDot.receiverExpression.text.contains("ofPlatform()")
    }

    private fun isContainmentCall(
        ownerFq: String,
        method: String,
    ): Boolean {
        val prefixes = CONTAINMENT_OWNERS[ownerFq] ?: return false
        return prefixes.any { prefix -> method.startsWith(prefix) }
    }

    private companion object {
        val CONTAINMENT_OWNERS: Map<String, Set<String>> =
            mapOf(
                "dev.mazewall.enforcer.api.ContainedExecutors" to setOf("install"),
                "dev.mazewall.enforcer.api.ProcessLockdown" to setOf("install"),
                "dev.mazewall.enforcer.api.PortalWorkerContainment" to setOf("install"),
                "dev.mazewall.enforcer.api.execution.ManagedRuntime" to setOf("install"),
                "dev.mazewall.landlock.Landlock" to setOf("apply", "enforce"),
                "dev.mazewall.landlock.LandlockState" to setOf("applyRuleset"),
                "dev.mazewall.landlock.LandlockState.Built" to setOf("restrictSelf"),
                "dev.mazewall.landlock.PreparedLandlock" to setOf("apply"),
                "dev.mazewall.landlock.LandlockWriteAllowlist" to setOf("install"),
                "dev.mazewall.landlock.SubprocessLandlockComposer.Prepared" to setOf("enforce"),
                "dev.mazewall.seccomp.PureJavaBpfEngine" to setOf("install", "lockNoNewPrivileges"),
                "dev.mazewall.seccomp.SeccompEngine" to setOf("install"),
                "dev.mazewall.seccomp.SeccompInstallationState.NoNewPrivsLocked" to setOf("applyFilter"),
                "dev.mazewall.seccomp.ProcessFilterInstaller" to setOf("install"),
                "dev.mazewall.seccomp.DaemonSecurityAttestation" to setOf("lockAndInstall", "installReadOnlyLandlock"),
                "dev.mazewall.seccomp.SubprocessSeccompComposer" to setOf("install"),
            )
    }
}
