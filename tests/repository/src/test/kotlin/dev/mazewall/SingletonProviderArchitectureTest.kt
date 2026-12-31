package dev.mazewall.enforcer.api

import com.tngtech.archunit.core.domain.JavaClasses
import com.tngtech.archunit.core.importer.ClassFileImporter
import com.tngtech.archunit.core.importer.ImportOption
import com.tngtech.archunit.core.importer.Location
import com.tngtech.archunit.junit.AnalyzeClasses
import com.tngtech.archunit.junit.ArchTest
import com.tngtech.archunit.junit.CacheMode
import com.tngtech.archunit.junit.LocationProvider
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class RepositoryCompiledTestOutputs : ImportOption {
    override fun includes(location: Location): Boolean =
        listOf("/classes/kotlin/test/", "/classes/java/test/", "/test-classes/")
            .none(location::contains)
}

class AllProductionModuleLocations : LocationProvider {
    override fun get(type: Class<*>): Set<Location> {
        val representatives =
            listOf(
                "dev.mazewall.enforcer.api.ContainedExecutors",
                "dev.mazewall.platform.engine.LinuxNative",
                "dev.mazewall.profiler.api.MazewallProfiler",
                "dev.mazewall.kernelhound.api.KernelHound",
                "dev.mazewall.portal.ProcessBroker",
                "dev.mazewall.portal.worker.PortalWorkerMain",
                "dev.mazewall.portal.codegen.PortalStubGenerator",
                "dev.mazewall.sbob.annotations.SbobScope",
                "dev.mazewall.sbob.schema.SbobJvmProfile",
                "dev.mazewall.sbob.core.SbobGenerator",
                "dev.mazewall.sbob.graalvm.BenchmarkReport",
                "dev.mazewall.sbob.cli.SbobCli",
                "dev.mazewall.sbob.gradle.internal.TaskOptionsMapper",
                "dev.mazewall.sbob.maven.internal.SbobArchiveExtractor",
                "dev.mazewall.sbob.runtime.SbobKernelLockdown",
                "dev.mazewall.sbob.agent.SbobAgent",
                "dev.mazewall.sbob.spring.SbobRuntimeContext",
                "dev.mazewall.sbob.adapters.QuarkusFastJarFrameworkAdapter",
                "dev.mazewall.sbob.micronaut.SbobMicronautRuntimeContext",
            )
        return representatives.mapTo(mutableSetOf()) { name ->
            val domain = Class.forName(name, false, AllProductionModuleLocations::class.java.classLoader).protectionDomain
            val codeSource = domain.codeSource
            Location.of(codeSource.location)
        }
    }
}

@AnalyzeClasses(
    locations = [AllProductionModuleLocations::class],
    importOptions = [ImportOption.DoNotIncludeTests::class, RepositoryCompiledTestOutputs::class],
    cacheMode = CacheMode.FOREVER,
)
class SingletonProviderArchitectureTest {
    @ArchTest
    fun singletonProvidersMustBeImmutable(allClasses: JavaClasses) {
        singletonProviderRule().check(allClasses)
    }

    @ArchTest
    fun singletonScanIncludesEveryProductionModule(allClasses: JavaClasses) {
        val representatives = mapOf(
            "enforcer" to "dev.mazewall.enforcer.api.ContainedExecutors",
            "platform" to "dev.mazewall.platform.engine.LinuxNative",
            "profiler" to "dev.mazewall.profiler.api.MazewallProfiler",
            "kernelhound" to "dev.mazewall.kernelhound.api.KernelHound",
            "portal" to "dev.mazewall.portal.ProcessBroker",
            "portal-worker" to "dev.mazewall.portal.worker.PortalWorkerMain",
            "portal-codegen" to "dev.mazewall.portal.codegen.PortalStubGenerator",
            "sbob-annotations" to "dev.mazewall.sbob.annotations.SbobScope",
            "sbob-schema" to "dev.mazewall.sbob.schema.SbobJvmProfile",
            "sbob-core" to "dev.mazewall.sbob.core.SbobGenerator",
            "sbob-graalvm-feature" to "dev.mazewall.sbob.graalvm.BenchmarkReport",
            "sbob-cli" to "dev.mazewall.sbob.cli.SbobCli",
            "sbob-gradle-plugin" to "dev.mazewall.sbob.gradle.internal.TaskOptionsMapper",
            "sbob-maven-plugin" to "dev.mazewall.sbob.maven.internal.SbobArchiveExtractor",
            "sbob-runtime" to "dev.mazewall.sbob.runtime.SbobKernelLockdown",
            "sbob-agent" to "dev.mazewall.sbob.agent.SbobAgent",
            "sbob-spring-boot" to "dev.mazewall.sbob.spring.SbobRuntimeContext",
            "sbob-adapters" to "dev.mazewall.sbob.adapters.QuarkusFastJarFrameworkAdapter",
            "sbob-micronaut" to "dev.mazewall.sbob.micronaut.SbobMicronautRuntimeContext",
        )
        representatives.forEach { (module, representative) ->
            assertTrue(
                allClasses.any { it.name == representative },
                "Singleton provider scan must include $module production classes ($representative)",
            )
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "dev.mazewall.profiler.api.MutableProfilerProviderFixture",
            "dev.mazewall.portal.MutablePortalProviderFixture",
            "dev.mazewall.portal.worker.MutableWorkerProviderFixture",
        ],
    )
    fun `module gate rejects a new mutable singleton provider`(fixtureName: String) {
        val fixtures = ClassFileImporter().importClasses(Class.forName(fixtureName))
        val failure = assertThrows(AssertionError::class.java) {
            singletonProvidersMustBeImmutable(fixtures)
        }
        assertTrue(failure.message.orEmpty().contains("$fixtureName.provider"), "Violation must identify the module's mutable provider")
    }
}
