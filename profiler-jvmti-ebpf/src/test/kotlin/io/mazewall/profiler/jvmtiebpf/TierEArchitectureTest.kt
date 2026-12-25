package io.mazewall.profiler.jvmtiebpf

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.LocationProvider
import com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses
import io.mazewall.profiler.jvmtiebpf.engine.TierEbpfEngine
import org.junit.jupiter.api.Assertions.assertEquals

class TierECompiledTestOutputs : ImportOption {
    override fun includes(location: Location): Boolean =
        listOf("/classes/kotlin/test/", "/classes/java/test/", "/test-classes/")
            .none(location::contains)
}

class TierEProductionLocations : LocationProvider {
    override fun get(type: Class<*>): Set<Location> = setOf(Location.of(TierEbpfEngine::class.java.protectionDomain.codeSource.location))
}

@AnalyzeClasses(
    locations = [TierEProductionLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, TierECompiledTestOutputs::class],
)
class TierEArchitectureTest {
    @ArchTest
    fun `raw FFM stays in Tier E engine or ringbuf packages`(allClasses: JavaClasses) {
        noClasses()
            .that()
            .resideOutsideOfPackages(
                "io.mazewall.profiler.jvmtiebpf.engine..",
                "io.mazewall.profiler.jvmtiebpf.ringbuf..",
            ).should()
            .dependOnClassesThat()
            .resideInAPackage("java.lang.foreign..")
            .because("Tier E FFM handling stays confined to tierE.engine and tierE.ringbuf")
            .check(allClasses)
    }

    @ArchTest
    fun `ControlCommand has a closed subclass set`(allClasses: JavaClasses) {
        val parent = "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand"
        val expected = setOf(
            "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand\$Attach",
            "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand\$Detach",
            "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand\$Status",
            "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand\$Shutdown",
            "io.mazewall.profiler.jvmtiebpf.daemon.ControlCommand\$Unknown",
        )
        val actual = allClasses
            .filter { it.isAssignableTo(parent) && it.name != parent }
            .filter { "\$\$" !in it.name && !it.name.contains("DefaultImpls") }
            .map { it.name }
            .toSet()
        assertEquals(expected, actual, "Closed subclass set for $parent changed.")
    }
}
