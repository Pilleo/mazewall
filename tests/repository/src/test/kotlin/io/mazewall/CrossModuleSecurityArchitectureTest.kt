package io.mazewall.enforcer.api

import com.tngtech.archunit.base.DescribedPredicate
import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.domain.JavaMethodCall
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import java.lang.foreign.Arena
import java.util.concurrent.Executors

@AnalyzeClasses(
    locations = [AllProductionModuleLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, RepositoryCompiledTestOutputs::class],
)
class CrossModuleSecurityArchitectureTest {
    @ArchTest
    fun arenaOfAutoIsBannedAcrossAllModules(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAPackage("io.mazewall..")
            .should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("calls to Arena.ofAuto") {
                    override fun test(input: JavaMethodCall): Boolean =
                        input.target.owner.isAssignableTo(Arena::class.java) &&
                            input.target.name == "ofAuto"
                },
            ).because("GC-managed auto arenas can be cleaned up while kernel structures still reference them.")
            .check(allClasses)
    }

    @ArchTest
    fun virtualThreadsAreBannedInContainmentModules(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideInAnyPackage(
                "io.mazewall.platform..",
                "io.mazewall.ffi..",
                "io.mazewall.enforcer..",
                "io.mazewall.landlock..",
                "io.mazewall.seccomp..",
                "io.mazewall.profiler..",
                "io.mazewall.portal.worker..",
                "io.mazewall.sbob.runtime..",
                "io.mazewall.sbob.agent..",
                "io.mazewall.sbob.spring..",
            ).should()
            .callMethodWhere(
                object : DescribedPredicate<JavaMethodCall>("calls to virtual thread creation APIs") {
                    override fun test(input: JavaMethodCall): Boolean {
                        val owner = input.target.owner
                        val name = input.target.name
                        return (owner.isAssignableTo(Executors::class.java) && name == "newVirtualThreadPerTaskExecutor") ||
                            (owner.isAssignableTo(Thread::class.java) && (name == "ofVirtual" || name == "startVirtualThread"))
                    }
                },
            ).because("Virtual threads pin/contaminate carrier threads inside containment modules.")
            .check(allClasses)
    }
}
