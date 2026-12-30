package io.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.CacheMode
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices

@AnalyzeClasses(
    locations = [AllProductionModuleLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, RepositoryCompiledTestOutputs::class],
    cacheMode = CacheMode.FOREVER,
)
class PackageCycleArchitectureTest {
    @ArchTest
    fun portalSubpackagesAreFreeOfCycles(allClasses: JavaClasses) {
        slices()
            .matching("io.mazewall.portal.(*)..")
            .should()
            .beFreeOfCycles()
            .check(allClasses)
    }

    @ArchTest
    fun sbobSubpackagesAreFreeOfCycles(allClasses: JavaClasses) {
        slices()
            .matching("io.mazewall.sbob.(*)..")
            .should()
            .beFreeOfCycles()
            .check(allClasses)
    }

    @ArchTest
    fun crossSubsystemBoundariesStayIsolated(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.profiler..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.portal..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("io.mazewall.portal..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.profiler..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("io.mazewall.profiler..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.testing..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("io.mazewall.testing..")
            // Sole intentional compileOnly / requires static bridge into :portals:runtime and :portals:testing.
            .and()
            .doNotHaveFullyQualifiedName("io.mazewall.testing.api.PortalTestProfiler")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.portal..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("io.mazewall.portal..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.testing..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAnyPackage(
                "io.mazewall.enforcer..",
                "io.mazewall.seccomp..",
                "io.mazewall.landlock..",
                "io.mazewall.sbob..",
                "io.mazewall.ffi.enforcer..",
            ).should()
            .dependOnClassesThat()
            .resideInAnyPackage("io.mazewall.profiler..", "io.mazewall.testing..", "io.mazewall.portal..")
            .check(allClasses)
    }

    @ArchTest
    fun platformLifecycleRemainsALeafPackage(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.platform.lifecycle..")
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage(
                "io.mazewall.platform.engine..",
                "io.mazewall.platform.fd..",
                "io.mazewall.platform.process..",
                "io.mazewall.platform.seccomp..",
                "io.mazewall.platform.socket..",
                "io.mazewall.platform.syscall..",
                "io.mazewall.ffi..",
            ).check(allClasses)
    }

    @ArchTest
    fun platformFdDoesNotDependOnSyscall(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.platform.fd..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.platform.syscall..")
            .check(allClasses)
    }

    @ArchTest
    fun ffiEnforcerNetworkingDoesNotDependOnEnforcerApi(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.ffi.enforcer.networking..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.enforcer.api..")
            .check(allClasses)
    }

    @ArchTest
    fun ffiEnforcerMemoryDoesNotDependOnEnforcerApi(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall.ffi.enforcer.memory..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("io.mazewall.enforcer.api..")
            .check(allClasses)
    }
}
