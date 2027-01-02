package dev.mazewall.enforcer.api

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
            .matching("dev.mazewall.portal.(*)..")
            .should()
            .beFreeOfCycles()
            .check(allClasses)
    }

    @ArchTest
    fun sbobSubpackagesAreFreeOfCycles(allClasses: JavaClasses) {
        slices()
            .matching("dev.mazewall.sbob.(*)..")
            .should()
            .beFreeOfCycles()
            .check(allClasses)
    }

    @ArchTest
    fun crossSubsystemBoundariesStayIsolated(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.profiler..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.portal..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.portal..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.profiler..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.profiler..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.kernelhound..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.kernelhound..")
            .and()
            .resideOutsideOfPackage("dev.mazewall.kernelhound.portals..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.portal..")
            .because("Core :kernelhound must not depend on :portals; only :kernelhound-portals bridges them.")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.kernelhound..")
            .and()
            .resideOutsideOfPackage("dev.mazewall.kernelhound.sbob..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.sbob..")
            .because("Core :kernelhound must not depend on :sbob; only :kernelhound-sbob bridges them.")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.portal..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.kernelhound..")
            .check(allClasses)

        noClasses()
            .that()
            .resideInAnyPackage(
                "dev.mazewall.enforcer..",
                "dev.mazewall.seccomp..",
                "dev.mazewall.landlock..",
                "dev.mazewall.sbob..",
                "dev.mazewall.ffi.enforcer..",
            ).should()
            .dependOnClassesThat()
            .resideInAnyPackage("dev.mazewall.profiler..", "dev.mazewall.kernelhound..", "dev.mazewall.portal..")
            .check(allClasses)
    }

    @ArchTest
    fun platformLifecycleRemainsALeafPackage(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.platform.lifecycle..")
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage(
                "dev.mazewall.platform.engine..",
                "dev.mazewall.platform.fd..",
                "dev.mazewall.platform.process..",
                "dev.mazewall.platform.seccomp..",
                "dev.mazewall.platform.socket..",
                "dev.mazewall.platform.syscall..",
                "dev.mazewall.ffi..",
            ).check(allClasses)
    }

    @ArchTest
    fun platformFdDoesNotDependOnSyscall(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.platform.fd..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.platform.syscall..")
            .check(allClasses)
    }

    @ArchTest
    fun ffiEnforcerNetworkingDoesNotDependOnEnforcerApi(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.ffi.enforcer.networking..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.enforcer.api..")
            .check(allClasses)
    }

    @ArchTest
    fun ffiEnforcerMemoryDoesNotDependOnEnforcerApi(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("dev.mazewall.ffi.enforcer.memory..")
            .should()
            .dependOnClassesThat()
            .resideInAPackage("dev.mazewall.enforcer.api..")
            .check(allClasses)
    }
}
