package io.mazewall.enforcer.api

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
                "io.mazewall.enforcer.api.ContainedExecutors",
                "io.mazewall.platform.engine.LinuxNative",
                "io.mazewall.profiler.api.MazewallProfiler",
                "io.mazewall.testing.api.TestProfiler",
                "io.mazewall.portal.ProcessBroker",
                "io.mazewall.portal.worker.PortalWorkerMain",
                "io.mazewall.portal.codegen.PortalStubGenerator",
                "io.mazewall.sbob.annotations.SbobScope",
                "io.mazewall.sbob.schema.SbobJvmProfile",
                "io.mazewall.sbob.core.SbobGenerator",
                "io.mazewall.sbob.graalvm.BenchmarkReport",
                "io.mazewall.sbob.cli.SbobCli",
                "io.mazewall.sbob.gradle.internal.TaskOptionsMapper",
                "io.mazewall.sbob.maven.internal.SbobArchiveExtractor",
                "io.mazewall.sbob.runtime.SbobKernelLockdown",
                "io.mazewall.sbob.agent.SbobAgent",
                "io.mazewall.sbob.spring.SbobRuntimeContext",
                "io.mazewall.sbob.adapters.QuarkusFastJarFrameworkAdapter",
                "io.mazewall.sbob.micronaut.SbobMicronautRuntimeContext",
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
            "enforcer" to "io.mazewall.enforcer.api.ContainedExecutors",
            "platform" to "io.mazewall.platform.engine.LinuxNative",
            "profiler" to "io.mazewall.profiler.api.MazewallProfiler",
            "testing" to "io.mazewall.testing.api.TestProfiler",
            "portal" to "io.mazewall.portal.ProcessBroker",
            "portal-worker" to "io.mazewall.portal.worker.PortalWorkerMain",
            "portal-codegen" to "io.mazewall.portal.codegen.PortalStubGenerator",
            "sbob-annotations" to "io.mazewall.sbob.annotations.SbobScope",
            "sbob-schema" to "io.mazewall.sbob.schema.SbobJvmProfile",
            "sbob-core" to "io.mazewall.sbob.core.SbobGenerator",
            "sbob-graalvm-feature" to "io.mazewall.sbob.graalvm.BenchmarkReport",
            "sbob-cli" to "io.mazewall.sbob.cli.SbobCli",
            "sbob-gradle-plugin" to "io.mazewall.sbob.gradle.internal.TaskOptionsMapper",
            "sbob-maven-plugin" to "io.mazewall.sbob.maven.internal.SbobArchiveExtractor",
            "sbob-runtime" to "io.mazewall.sbob.runtime.SbobKernelLockdown",
            "sbob-agent" to "io.mazewall.sbob.agent.SbobAgent",
            "sbob-spring-boot" to "io.mazewall.sbob.spring.SbobRuntimeContext",
            "sbob-adapters" to "io.mazewall.sbob.adapters.QuarkusFastJarFrameworkAdapter",
            "sbob-micronaut" to "io.mazewall.sbob.micronaut.SbobMicronautRuntimeContext",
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
            "io.mazewall.profiler.api.MutableProfilerProviderFixture",
            "io.mazewall.portal.MutablePortalProviderFixture",
            "io.mazewall.portal.worker.MutableWorkerProviderFixture",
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
