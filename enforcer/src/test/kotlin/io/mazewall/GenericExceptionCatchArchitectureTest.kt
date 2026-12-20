package io.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaMethod
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.lang.ArchCondition
import com.tngtech.archunit.lang.ConditionEvents
import com.tngtech.archunit.lang.SimpleConditionEvent
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

@AnalyzeClasses(
    locations = [MazewallProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, DoNotIncludeCompiledTestOutputs::class],
)
class GenericExceptionCatchArchitectureTest {
    private class UnrelatedCarrierCatch {
        fun unrelated() {
            try {
                error("negative control")
            } catch (failure: Throwable) {
                check(failure.message == "negative control")
            }
        }
    }

    @Test
    fun `carrier helper exception does not exempt unrelated generic catches`() {
        val classes = NEGATIVE_CONTROL_IMPORTER.importClasses(UnrelatedCarrierCatch::class.java)
        assertThrows<AssertionError> { noGenericExceptionCatchingInEnforcer(classes) }
    }

    @ArchTest
    fun noGenericExceptionCatchingInEnforcer(allClasses: JavaClasses) {
        var rule =
            methods()
                .that()
                .areDeclaredInClassesThat()
                .resideInAPackage("io.mazewall..")
        for (fqn in EXEMPT_EXACT_CLASS_NAMES) {
            rule = rule.and().areDeclaredInClassesThat().doNotHaveFullyQualifiedName(fqn)
        }
        rule
            .and()
            .areDeclaredInClassesThat()
            .resideOutsideOfPackages(*EXEMPT_PACKAGES)
            .should(noGenericCatchCondition())
            .because(
                "Catching generic exceptions in a security boundary module can silently swallow critical JVM errors " +
                    "or obscure containment violations. Catch specific expected native faults instead.",
            ).check(allClasses)
    }

    private fun noGenericCatchCondition(): ArchCondition<JavaMethod> =
        object : ArchCondition<JavaMethod>("not catch generic exceptions") {
            override fun check(
                item: JavaMethod,
                events: ConditionEvents,
            ) {
                if (isAllowedGenericCatchSite(item)) return
                val genericNames = setOf(Exception::class.java.name, Throwable::class.java.name, RuntimeException::class.java.name)
                for (tryCatchBlock in item.tryCatchBlocks) {
                    for (caughtException in tryCatchBlock.caughtThrowables) {
                        val name = caughtException.name
                        if (name in genericNames) {
                            val message = "Method ${item.fullName} catches generic exception $name at ${tryCatchBlock.sourceCodeLocation}"
                            events.add(SimpleConditionEvent.violated(item, message))
                        }
                    }
                }
            }
        }

    private fun isAllowedGenericCatchSite(item: JavaMethod): Boolean =
        isBootstrapOrCaptureCatchSite(item) ||
            isManagedRuntimeCatchSite(item) ||
            isAcquisitionOrWaitCatchSite(item) ||
            isCoreOrNetworkingBoundaryCatchSite(item)

    private fun isCoreOrNetworkingBoundaryCatchSite(item: JavaMethod): Boolean = ALLOWED_BOUNDARY_METHODS[item.owner.name]?.contains(item.name) == true

    private fun isBootstrapOrCaptureCatchSite(item: JavaMethod): Boolean {
        val params = item.rawParameterTypes.map { it.name }
        val ret = item.rawReturnType.name
        return when {
            item.owner.name == "io.mazewall.ffi.enforcer.internal.PreparedPath\$TrackedOPathSlot" &&
                item.name == "closeOwned" &&
                params.isEmpty() &&
                ret == "io.mazewall.ffi.enforcer.internal.PreparedPath\$SlotCloseFailure" -> true
            item.owner.name == "io.mazewall.enforcer.internal.execution.DirectResolutionCapture" -> matchesCaptureMethod(item.name, ret, params)
            else -> false
        }
    }

    private fun matchesCaptureMethod(
        name: String,
        ret: String,
        params: List<String>,
    ): Boolean =
        when (name) {
            "retire" -> ret == "io.mazewall.enforcer.internal.execution.DirectResolutionCapture\$Retirement" && params.isEmpty()
            "finalizeRetireFailure" ->
                ret == "io.mazewall.enforcer.internal.execution.DirectResolutionCapture\$Retirement\$Unknown" &&
                    params == listOf("java.lang.Throwable")
            else -> false
        }

    private fun isManagedRuntimeCatchSite(item: JavaMethod): Boolean {
        val params = item.rawParameterTypes.map { it.name }
        val ret = item.rawReturnType.name
        val prep = "io.mazewall.enforcer.internal.execution.ScopingPreparation"
        return when (item.owner.name) {
            "io.mazewall.enforcer.api.execution.ManagedRuntimeKt" ->
                item.name == "releaseCarrierHelper" && params == listOf("$prep\$Retained") && ret == "kotlin.Pair"
            "io.mazewall.enforcer.internal.execution.CheckedOperationsImpl" -> matchesCheckedOpMethod(item.name, ret, params, prep)
            "io.mazewall.enforcer.internal.execution.CanonicalAcquisition" -> matchesCanonicalMethod(item.name, ret, params)
            "io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeOperations" ->
                item.name == "canonicalSubmit\$lambda\$0" && ret == "kotlin.Unit" && params == listOf(
                    "io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeOperations",
                    "io.mazewall.enforcer.internal.execution.RuntimeOperationsPermit",
                    "io.mazewall.enforcer.internal.execution.CanonicalAcquisition",
                )
            "io.mazewall.enforcer.api.execution.ManagedRuntime\$ScopingFailureBoundary" ->
                matchesFailureBoundaryMethod(item.name, ret, params, prep)
            else -> false
        }
    }

    private fun matchesCheckedOpMethod(
        name: String,
        ret: String,
        params: List<String>,
        prep: String,
    ): Boolean =
        when (name) {
            "reserveCheckedOwner-Hr5KOCc" ->
                ret == "io.mazewall.platform.engine.LiveSetup" &&
                params == listOf(prep, "io.mazewall.platform.engine.NativeStackContexts", "int")
            "abandon" -> ret == "void" && params == listOf(prep, "java.lang.Throwable", "kotlin.jvm.functions.Function0")
            else -> false
        }

    private fun matchesCanonicalMethod(
        name: String,
        ret: String,
        params: List<String>,
    ): Boolean =
        when (name) {
            "start" ->
                ret == "io.mazewall.enforcer.api.execution.ManagedRuntime" &&
                params == listOf("java.time.Duration", "java.time.Duration")
            "retire" ->
                ret == "io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus" &&
                params == listOf("java.time.Duration")
            "startHelper" ->
                ret == "io.mazewall.enforcer.internal.supervisor.SupervisorContext" &&
                params == listOf("io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager")
            "retireStartedHelper", "mergeHistory" -> ret == "void" && params.isEmpty()
            else -> false
        }

    private fun matchesFailureBoundaryMethod(
        name: String,
        ret: String,
        params: List<String>,
        prep: String,
    ): Boolean {
        val throwable = "java.lang.Throwable"
        return when (name) {
            "executeScopingClaim" -> ret == "io.mazewall.enforcer.api.execution.InProcessDomain" && params == listOf(
                prep,
                "$prep\$ClaimProgress",
                "io.mazewall.enforcer.api.PolicyDefinition",
                "io.mazewall.enforcer.api.execution.DomainLimits",
                "io.mazewall.enforcer.internal.execution.ScopingTestEffects",
            )
            "finishFailedScopingClaim" ->
                ret == throwable &&
                params == listOf(prep, "io.mazewall.enforcer.internal.execution.OwnedDomain", throwable)
            "recordScopingWaitFailure" -> ret == throwable && params == listOf(prep, throwable, "kotlin.jvm.functions.Function0")
            "invokeWaitFailureObserver" -> ret == throwable && params == listOf("kotlin.jvm.functions.Function0", throwable)
            else -> false
        }
    }

    private fun isAcquisitionOrWaitCatchSite(item: JavaMethod): Boolean {
        val params = item.rawParameterTypes.map { it.name }
        val ret = item.rawReturnType.name
        return when (item.owner.name) {
            "io.mazewall.enforcer.internal.execution.LegacyAcquisition" ->
                (item.name == "runCleanupStage" && ret == "java.lang.Error" && params == listOf("boolean")) ||
                    (params.isEmpty() && item.name == "acquireAndCommit" && ret == "io.mazewall.enforcer.internal.execution.OwnedDomain")
            "io.mazewall.enforcer.internal.execution.OwnedResultAwait" ->
                item.name == "await" && params == listOf("kotlin.coroutines.Continuation")
            "io.mazewall.enforcer.internal.ContainmentFailureKt" ->
                item.name == "containmentFailureForCaller" && params == listOf("java.lang.Throwable")
            else -> false
        }
    }

    companion object {
        private val NEGATIVE_CONTROL_IMPORTER = ClassFileImporter()

        private val ALLOWED_BOUNDARY_METHODS =
            mapOf(
                "io.mazewall.landlock.LandlockSession" to setOf("tryApplyRuleset"),
                "io.mazewall.enforcer.api.ContainedExecutors" to setOf("installInternal"),
                "io.mazewall.enforcer.internal.ContainedExecutorWrapper" to setOf("runTask"),
                "io.mazewall.enforcer.diagnostics.MazewallEvents" to setOf("emit"),
                "io.mazewall.ffi.enforcer.networking.ConfinedDeadline\$Companion" to setOf("now"),
                "io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller\$CoordinatorCleanup" to setOf("attempt"),
                "io.mazewall.ffi.enforcer.networking.SeccompInstallHandshake" to setOf("publishApplied"),
                "io.mazewall.platform.fd.FileDescriptor" to setOf("dispatchClose"),
                "io.mazewall.platform.process.ChildStartupTransaction" to setOf("closeAfterFailedRegistration"),
                "io.mazewall.platform.process.ChildStartupTransaction\$ConfinedHookState" to setOf("remove", "fold"),
                "io.mazewall.ffi.internal.RealNativeStackContexts" to setOf("matchArguments", "invokeMatchArguments", "setup", "completion"),
                "io.mazewall.ffi.internal.RealNativeStackContexts\$Companion" to setOf("runBootstrap"),
                "io.mazewall.ffi.internal.LiveStackBootstrap" to setOf("checkManagedLayout", "deploymentInputs"),
                "io.mazewall.ffi.internal.ProductionDeploymentVerifier" to setOf("observe", "observeChecked", "observeV2", "measureClasspath"),
                "io.mazewall.ffi.networking.SeccompConnection" to setOf("closeDescriptor"),
                "io.mazewall.ffi.networking.SupervisorSocketUtils" to setOf("connectDescriptorWithRetry"),
                "io.mazewall.platform.subprocess.ElfInterpreterParser" to setOf("parse"),
                "io.mazewall.platform.subprocess.SubprocessEpollPoller" to setOf("runLoop"),
                "io.mazewall.platform.subprocess.SubprocessFdPlanKt" to setOf("connectOnceViaProcFd"),
                "io.mazewall.platform.subprocess.SubprocessReaper" to setOf("tryReapLocked"),
                "io.mazewall.platform.subprocess.SubprocessSpawnHelper" to setOf("spawnWithCloseSink"),
            )

        private val EXEMPT_EXACT_CLASS_NAMES =
            listOf(
                "io.mazewall.platform.fd.ResourceRetirement",
                "io.mazewall.platform.fd.ResourceRetirement\$Companion",
                "io.mazewall.enforcer.api.execution.ManagedRuntime",
                "io.mazewall.enforcer.internal.execution.OwnedDomain",
                "io.mazewall.enforcer.internal.execution.OwnedInvocation",
                "io.mazewall.enforcer.internal.execution.PreparedRetirement",
            )

        private val EXEMPT_PACKAGES =
            arrayOf(
                "io.mazewall.enforcer.internal.supervisor..",
                "io.mazewall.platform.seccomp.daemon..",
            )
    }
}
