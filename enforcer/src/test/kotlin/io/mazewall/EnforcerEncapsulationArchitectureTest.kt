package io.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaModifier
import com.tngtech.archunit.junit.ArchTest
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.seccomp.BpfProgram
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue

/** Static encapsulation contracts enforced via ArchUnit instead of per-test reflection. */
class EnforcerEncapsulationArchitectureTest {
    @ArchTest
    fun `OwnedStackScopingBootstrap captureAdmitted stays private without NativeStackContexts leaks`(allClasses: JavaClasses) {
        val companion = allClasses.get("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap\$Companion")
        val expectedParams =
            listOf(
                "io.mazewall.enforcer.api.execution.ManagedRuntime",
                "io.mazewall.enforcer.internal.execution.ScopingPreparation",
                "io.mazewall.ffi.enforcer.internal.CaptureInputs",
                "io.mazewall.platform.engine.NativeStackContexts",
                "kotlin.jvm.functions.Function1",
                "kotlin.jvm.functions.Function1",
            )
        val captureAdmitted =
            companion.methods.single { method ->
                method.name == "captureAdmitted" && method.rawParameterTypes.map { it.name } == expectedParams
            }
        assertTrue(JavaModifier.PRIVATE in captureAdmitted.modifiers, "captureAdmitted must stay private")
        val leaked =
            companion.methods.filter { method ->
                JavaModifier.PRIVATE !in method.modifiers &&
                    method.rawParameterTypes.any { it.name == "io.mazewall.platform.engine.NativeStackContexts" }
            }
        assertEquals(emptyList<String>(), leaked.map { it.fullName }, "Non-private Companion method accepts NativeStackContexts")
    }

    @ArchTest
    fun `ContainmentStateRegistry sanitizeThreadState compiles to Void`(allClasses: JavaClasses) {
        val registry = allClasses.get("io.mazewall.enforcer.state.ContainmentStateRegistry")
        val method = registry.methods.single { it.name == "sanitizeThreadState" && it.rawParameterTypes.isEmpty() }
        assertEquals(Void::class.java.name, method.rawReturnType.name)
    }

    @ArchTest
    fun `OwnedDomain and OwnedInvocation do not leak raw phase pending or cancellation permits`(allClasses: JavaClasses) {
        val domain = allClasses.get("io.mazewall.enforcer.internal.execution.OwnedDomain")
        val domainMethods = domain.methods.map { it.name }
        assertTrue("access\$setPhase\$p" !in domainMethods, "OwnedDomain leaked access\$setPhase\$p")
        assertTrue("access\$getPending\$p" !in domainMethods, "OwnedDomain leaked access\$getPending\$p")
        assertTrue(
            domainMethods.none { it.contains("liveCancellationPermit") },
            "OwnedDomain leaked liveCancellationPermit accessor: $domainMethods",
        )
        val invocation = allClasses.get("io.mazewall.enforcer.internal.execution.OwnedInvocation")
        val invocationMethods = invocation.methods.map { it.name }
        assertTrue(
            invocationMethods.none { it.contains("cancellationPermit") },
            "OwnedInvocation leaked cancellationPermit accessor: $invocationMethods",
        )
    }

    @ArchTest
    fun `ManagedRuntime and RuntimeOperations keep state domains and permits private`(allClasses: JavaClasses) {
        val runtime = allClasses.get("io.mazewall.enforcer.api.execution.ManagedRuntime")
        val ops = allClasses.get("io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeOperations")
        val stateName = "io.mazewall.enforcer.api.execution.ManagedRuntime\$RuntimeState"
        val badDomainGetters =
            runtime.methods.filter { method ->
                JavaModifier.PUBLIC in method.modifiers &&
                    method.rawParameterTypes.isEmpty() &&
                    (method.name == "access\$getDomains\$p" || method.rawReturnType.name == "java.util.Map")
            }
        assertTrue(badDomainGetters.isEmpty(), "ManagedRuntime leaked domains map: $badDomainGetters")
        assertTrue(JavaModifier.PRIVATE in runtime.getField("shared").modifiers, "ManagedRuntime.shared must be private")
        assertTrue(JavaModifier.PRIVATE in runtime.getField("operations").modifiers, "ManagedRuntime.operations must be private")
        assertTrue(JavaModifier.PRIVATE in ops.getField("shared").modifiers, "RuntimeOperations.shared must be private")
        assertTrue(JavaModifier.PRIVATE in ops.getField("permit").modifiers, "RuntimeOperations.permit must be private")
        val leakedState =
            (runtime.methods + ops.methods).filter { method ->
                JavaModifier.PRIVATE !in method.modifiers && method.rawReturnType.name == stateName
            }
        assertTrue(leakedState.isEmpty(), "Non-private method returned RuntimeState: $leakedState")
    }

    @ArchTest
    fun `ManagedRuntimeAcquisitionOwner keeps protocol private`(allClasses: JavaClasses) {
        val owner = allClasses.get("io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner")
        assertTrue(JavaModifier.PRIVATE in owner.getField("protocol").modifiers, "protocol must remain private")
        val leaked =
            owner.methods.filter { method ->
                JavaModifier.PRIVATE !in method.modifiers &&
                    method.rawReturnType.name == "io.mazewall.enforcer.internal.execution.CanonicalAcquisition"
            }
        assertTrue(leaked.isEmpty(), "Non-private method returned CanonicalAcquisition: $leaked")
    }

    @ArchTest
    fun `LegacyPreparationTask fields remain private`(allClasses: JavaClasses) {
        val task = allClasses.get("io.mazewall.enforcer.internal.execution.LegacyPreparationTask")
        for (name in listOf("shared", "jobControl", "gate", "physicalManager", "entered")) {
            assertTrue(JavaModifier.PRIVATE in task.getField(name).modifiers, "LegacyPreparationTask.$name must be private")
        }
    }

    @ArchTest
    fun `LiveInstallationLifetime exposes no public Thread-returning methods`(allClasses: JavaClasses) {
        val lifetime = allClasses.get("io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime")
        val leaked =
            lifetime.methods.filter { method ->
                JavaModifier.PUBLIC in method.modifiers && method.rawReturnType.name == Thread::class.java.name
            }
        assertTrue(leaked.isEmpty(), "LiveInstallationLifetime exposed public Thread getter: $leaked")
    }

    @ArchTest
    fun `SupervisorInstaller accepts an explicit NativeEngine`(allClasses: JavaClasses) {
        val installer = allClasses.get("io.mazewall.enforcer.internal.supervisor.SupervisorInstaller")
        val hasExplicitNative =
            installer.methods.any { method ->
                method.name == "installSupervisedFilterForThread" &&
                    method.rawParameterTypes.any { it.name == io.mazewall.platform.engine.NativeEngine::class.java.name }
            }
        assertTrue(
            hasExplicitNative,
            "Supervisor installation must not resolve native authority from a mutable global",
        )
    }

    @ArchTest
    fun `native installation helpers retain their original method descriptors`(allClasses: JavaClasses) {
        val socketUtils = allClasses.get(SupervisorSocketUtils::class.java)
        assertTrue(
            socketUtils.tryGetMethod("sendDescriptor", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType).isPresent,
            "SupervisorSocketUtils.sendDescriptor(int, int) must remain present",
        )
        val installer = allClasses.get(SupervisorSeccompNotifInstaller::class.java)
        assertTrue(
            installer
                .tryGetMethod(
                    "installOwned",
                    String::class.java,
                    BpfProgram::class.java,
                    Boolean::class.javaPrimitiveType,
                    Function1::class.java,
                    Function2::class.java,
                    Function0::class.java,
                    Function2::class.java,
                ).isPresent,
            "SupervisorSeccompNotifInstaller.installOwned (7-arg) must remain present",
        )
        assertTrue(
            installer
                .tryGetMethod(
                    "installOwned",
                    NativeEngine::class.java,
                    Boolean::class.javaPrimitiveType,
                    String::class.java,
                    BpfProgram::class.java,
                    Boolean::class.javaPrimitiveType,
                    Function1::class.java,
                    Function2::class.java,
                    Function0::class.java,
                    Function2::class.java,
                ).isPresent,
            "SupervisorSeccompNotifInstaller.installOwned (9-arg) must remain present",
        )
    }
}
