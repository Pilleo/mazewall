package io.mazewall.build

import org.gradle.api.model.ObjectFactory
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.PathSensitive
import org.gradle.process.CommandLineArgumentProvider
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.reflect.Method
import java.nio.file.Files
import java.nio.file.Path

class CommandLineArgumentProvidersTest {
    private val objects: ObjectFactory by lazy {
        ProjectBuilder.builder().build().objects
    }

    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `confined fixture classpath provider resolves ordered classpath and fails closed on missing or duplicate deps`() {
        val cpDir = Files.createDirectories(tempDir.resolve("confined-deps"))
        val platformJar = touch(tempDir.resolve("platform.jar"))
        val enforcerJar = touch(tempDir.resolve("enforcer.jar"))
        val childEffectsJar = touch(tempDir.resolve("child-effects.jar"))
        val operationJar = touch(tempDir.resolve("operation.jar"))
        val stdlib = touch(cpDir.resolve("kotlin-stdlib-2.4.21.jar"))
        val serCore = touch(cpDir.resolve("kotlinx-serialization-core-jvm-1.13.0.jar"))
        val serJson = touch(cpDir.resolve("kotlinx-serialization-json-jvm-1.13.0.jar"))
        val coroutines = touch(cpDir.resolve("kotlinx-coroutines-core-jvm-1.11.0.jar"))
        val slf4j = touch(cpDir.resolve("slf4j-api-2.0.20.jar"))
        val unrelated = touch(cpDir.resolve("unrelated-1.0.jar"))

        val provider =
            objects.newInstance(ConfinedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.childEffectsFixtureJar.set(childEffectsJar.toFile())
                this.operationFixtureJar.set(operationJar.toFile())
                this.runtimeFiles.from(unrelated.toFile(), slf4j.toFile(), coroutines.toFile(), serJson.toFile(), serCore.toFile(), stdlib.toFile())
            }

        val args = provider.asArguments().toList()
        val expectedCp =
            listOf(platformJar, enforcerJar, stdlib, serCore, serJson, coroutines, slf4j)
                .joinToString(File.pathSeparator) { it.toRealPath().toString() }
        assertEquals(
            listOf(
                "-Dmazewall.confined.helper.classpath=$expectedCp",
                "-Dmazewall.confined.helper.childEffectsJar=${childEffectsJar.toRealPath()}",
                "-Dmazewall.confined.operation.jar=${operationJar.toRealPath()}",
            ),
            args,
        )

        // Missing slf4j fails closed.
        val missingProvider =
            objects.newInstance(ConfinedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.childEffectsFixtureJar.set(childEffectsJar.toFile())
                this.operationFixtureJar.set(operationJar.toFile())
                this.runtimeFiles.from(stdlib.toFile(), serCore.toFile(), serJson.toFile(), coroutines.toFile())
            }
        assertThrows(IllegalStateException::class.java) { missingProvider.asArguments() }

        // Duplicate slf4j fails closed.
        val dupSlf4j = touch(cpDir.resolve("slf4j-api-2.0.21.jar"))
        val duplicateProvider =
            objects.newInstance(ConfinedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.childEffectsFixtureJar.set(childEffectsJar.toFile())
                this.operationFixtureJar.set(operationJar.toFile())
                this.runtimeFiles.from(stdlib.toFile(), serCore.toFile(), serJson.toFile(), coroutines.toFile(), slf4j.toFile(), dupSlf4j.toFile())
            }
        assertThrows(IllegalStateException::class.java) { duplicateProvider.asArguments() }
    }

    @Test
    fun `managed fixture classpath provider resolves ordered classpath and fails closed on missing or duplicate deps`() {
        val cpDir = Files.createDirectories(tempDir.resolve("managed-deps"))
        val platformJar = touch(tempDir.resolve("platform.jar"))
        val enforcerJar = touch(tempDir.resolve("enforcer.jar"))
        val fixtureJar = touch(tempDir.resolve("fixture.jar"))
        val stdlib = touch(cpDir.resolve("kotlin-stdlib-2.4.21.jar"))
        val serCore = touch(cpDir.resolve("kotlinx-serialization-core-jvm-1.13.0.jar"))
        val serJson = touch(cpDir.resolve("kotlinx-serialization-json-jvm-1.13.0.jar"))
        val annotations = touch(cpDir.resolve("annotations-23.0.0.jar"))

        val provider =
            objects.newInstance(ManagedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.fixtureJar.set(fixtureJar.toFile())
                this.runtimeFiles.from(annotations.toFile(), serJson.toFile(), serCore.toFile(), stdlib.toFile())
            }

        val expectedCp =
            listOf(platformJar, enforcerJar, stdlib, serCore, serJson, annotations, fixtureJar)
                .joinToString(File.pathSeparator) { it.toRealPath().toString() }
        assertEquals(
            listOf("-Dmazewall.managed.fixture.classpath=$expectedCp"),
            provider.asArguments().toList(),
        )

        val missingAnnotations =
            objects.newInstance(ManagedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.fixtureJar.set(fixtureJar.toFile())
                this.runtimeFiles.from(stdlib.toFile(), serCore.toFile(), serJson.toFile())
            }
        assertThrows(IllegalStateException::class.java) { missingAnnotations.asArguments() }

        val dupAnnotations = touch(cpDir.resolve("annotations-24.0.0.jar"))
        val duplicateProvider =
            objects.newInstance(ManagedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.fixtureJar.set(fixtureJar.toFile())
                this.runtimeFiles.from(stdlib.toFile(), serCore.toFile(), serJson.toFile(), annotations.toFile(), dupAnnotations.toFile())
            }
        assertThrows(IllegalStateException::class.java) { duplicateProvider.asArguments() }
    }

    @Test
    fun `consumer portal probe public and testkit argument providers emit exact jvm properties`() {
        val workspace = Files.createDirectories(tempDir.resolve("ws"))
        val offlineRepo = Files.createDirectories(tempDir.resolve("offline-m2"))
        val manifest = touch(tempDir.resolve("manifest.txt"))

        val minimalConsumer =
            objects.newInstance(ConsumerCheckArgumentProvider::class.java).apply {
                consumerWorkspace.set(workspace.toFile())
            }
        assertEquals(
            listOf("-DconsumerWorkspace=${workspace.toAbsolutePath()}"),
            minimalConsumer.asArguments().toList(),
        )

        val fullConsumer =
            objects.newInstance(ConsumerCheckArgumentProvider::class.java).apply {
                consumerWorkspace.set(workspace.toFile())
                consumerRepositoryPath.set("/tmp/repo")
                consumerOfflineRepo.set(offlineRepo.toFile())
                offlineMavenManifest.set(manifest.toFile())
                consumerVersion.set("0.1.0-ci")
                consumerKotlinVersion.set("2.4.21")
                consumerSpringBootVersion.set("4.2.0")
                consumerJdk.set("25")
                consumerWriteLocks.set("true")
                verificationLock.set("/tmp/lock")
                includeProfilerApi.set("true")
            }
        assertEquals(
            listOf(
                "-DconsumerWorkspace=${workspace.toAbsolutePath()}",
                "-DconsumerRepository=/tmp/repo",
                "-DconsumerOfflineRepo=${offlineRepo.toAbsolutePath()}",
                "-DconsumerVersion=0.1.0-ci",
                "-DconsumerKotlinVersion=2.4.21",
                "-DconsumerSpringBootVersion=4.2.0",
                "-DconsumerJdk=25",
                "-DconsumerWriteLocks=true",
                "-DverificationLock=/tmp/lock",
                "-DincludeProfilerApi=true",
            ),
            fullConsumer.asArguments().toList(),
        )

        val expectedT4 = touch(tempDir.resolve("t4-expected.json"))
        val agentT4 = touch(tempDir.resolve("t4-agent.so"))
        val vmArgsT4 = touch(tempDir.resolve("t4-vmargs.txt"))
        val supportT4 = touch(tempDir.resolve("t4-support.json"))
        val appRootT4 = Files.createDirectories(tempDir.resolve("t4-app-root"))
        val t4Dir = Files.createDirectories(tempDir.resolve("t4-deps"))
        val t4FixtureJar = touch(tempDir.resolve("t4-fixture.jar"))
        val t4EnforcerJar = touch(tempDir.resolve("t4-enforcer.jar"))
        val t4LayoutJar = touch(tempDir.resolve("t4-layout.jar"))
        val t4Stdlib = touch(t4Dir.resolve("kotlin-stdlib-2.4.21.jar"))
        val t4SerCore = touch(t4Dir.resolve("kotlinx-serialization-core-jvm-1.13.0.jar"))
        val t4SerJson = touch(t4Dir.resolve("kotlinx-serialization-json-jvm-1.13.0.jar"))
        val t4Annotations = touch(t4Dir.resolve("annotations-23.0.0.jar"))
        val t4Provider =
            objects.newInstance(ManagedT4FixtureArgumentProvider::class.java).apply {
                fixtureFiles.from(t4FixtureJar.toFile())
                enforcerJar.set(t4EnforcerJar.toFile())
                managedLayoutFixtureJar.set(t4LayoutJar.toFile())
                runtimeFiles.from(t4Stdlib.toFile(), t4SerCore.toFile(), t4SerJson.toFile(), t4Annotations.toFile())
                expectedPath.set(expectedT4.toRealPath().toString())
                agentPath.set(agentT4.toRealPath().toString())
                vmArgumentsPath.set(vmArgsT4.toRealPath().toString())
                supportManifestPath.set(supportT4.toRealPath().toString())
                applicationRootPath.set(appRootT4.toRealPath().toString())
            }
        val expectedT4Cp =
            listOf(t4FixtureJar, t4EnforcerJar, t4Stdlib, t4SerCore, t4SerJson, t4Annotations, t4LayoutJar)
                .joinToString(File.pathSeparator) { it.toRealPath().toString() }
        assertEquals(
            listOf(
                "-Dmazewall.managed.t4.fixture.classpath=$expectedT4Cp",
                "-Dmazewall.managed.t4.fixture.expected=${expectedT4.toRealPath()}",
                "-Dmazewall.managed.t4.fixture.agent=${agentT4.toRealPath()}",
                "-Dmazewall.managed.t4.fixture.vmArguments=${vmArgsT4.toRealPath()}",
                "-Dmazewall.managed.t4.fixture.supportManifest=${supportT4.toRealPath()}",
                "-Dmazewall.managed.t4.fixture.applicationRoot=${appRootT4.toRealPath()}",
            ),
            t4Provider.asArguments().toList(),
        )
        val missingT4Expected =
            objects.newInstance(ManagedT4FixtureArgumentProvider::class.java).apply {
                fixtureFiles.from(t4FixtureJar.toFile())
                enforcerJar.set(t4EnforcerJar.toFile())
                managedLayoutFixtureJar.set(t4LayoutJar.toFile())
                runtimeFiles.from(t4Stdlib.toFile(), t4SerCore.toFile(), t4SerJson.toFile(), t4Annotations.toFile())
            }
        assertThrows(IllegalStateException::class.java) { missingT4Expected.asArguments() }

        val portalJar = touch(tempDir.resolve("portal.jar"))
        val platformJar = touch(tempDir.resolve("platform2.jar"))
        val enforcerJar = touch(tempDir.resolve("enforcer2.jar"))
        val codegenArgs =
            objects.newInstance(PortalCodegenFixtureArguments::class.java).apply {
                this.portalJar.from(portalJar.toFile())
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.from(enforcerJar.toFile())
                this.offlineMavenManifest.set(manifest.toFile())
                this.offlineMavenRepo.set(offlineRepo.toFile())
            }
        assertEquals(
            listOf(
                "-Dportal.codegen.portalJar=${portalJar.toAbsolutePath()}",
                "-Dportal.codegen.platformJar=${platformJar.toAbsolutePath()}",
                "-Dportal.codegen.enforcerJar=${enforcerJar.toAbsolutePath()}",
                "-Dportal.codegen.offlineRepo=${offlineRepo.toAbsolutePath()}",
            ),
            codegenArgs.asArguments().toList(),
        )

        val workerProvider =
            objects.newInstance(PortalWorkerClasspathArgProvider::class.java).apply {
                workerCp.from(portalJar.toFile(), platformJar.toFile())
            }
        assertEquals(
            listOf("-Dio.mazewall.portal.worker.classpath=${portalJar.toAbsolutePath()}${File.pathSeparator}${platformJar.toAbsolutePath()}"),
            workerProvider.asArguments().toList(),
        )

        val probeProvider =
            objects.newInstance(ProbeParallelismArgumentProvider::class.java).apply {
                parallelism.set(4)
            }
        assertEquals(
            listOf("-Djunit.jupiter.execution.parallel.config.fixed.parallelism=4"),
            probeProvider.asArguments().toList(),
        )

        val publicProvider =
            objects.newInstance(PublicCompileClasspathArguments::class.java).apply {
                classpath.from(platformJar.toFile(), enforcerJar.toFile())
            }
        assertEquals(
            listOf("-Dmazewall.spring.publicCompileClasspath=${platformJar.toAbsolutePath()}${File.pathSeparator}${enforcerJar.toAbsolutePath()}"),
            publicProvider.asArguments().toList(),
        )

        val testKitProvider = TestKitCacheArguments(tempDir.toFile())
        assertEquals(
            listOf(
                "-Dorg.gradle.testkit.dir=${tempDir.resolve("caches/mazewall-test-kit").toAbsolutePath()}",
                "-Dmazewall.test.gradleUserHome=${tempDir.toAbsolutePath()}",
            ),
            testKitProvider.asArguments().toList(),
        )
    }

    @Test
    fun `every CommandLineArgumentProvider getter declares explicit Gradle cache sensitivity`() {
        val providerClasses: List<Class<out CommandLineArgumentProvider>> =
            listOf(
                ConfinedFixtureClasspathArgumentProvider::class.java,
                ManagedFixtureClasspathArgumentProvider::class.java,
                ManagedT4FixtureArgumentProvider::class.java,
                ConsumerCheckArgumentProvider::class.java,
                PortalCodegenFixtureArguments::class.java,
                PortalWorkerClasspathArgProvider::class.java,
                ProbeParallelismArgumentProvider::class.java,
                PublicCompileClasspathArguments::class.java,
                TestKitCacheArguments::class.java,
            )

        for (clazz in providerClasses) {
            val getters: List<Method> =
                clazz.declaredMethods.filter { m ->
                    !m.isSynthetic && !m.isBridge && m.name.startsWith("get") && m.parameterCount == 0
                }
            assertTrue(getters.isNotEmpty(), "${clazz.simpleName} must expose getter properties")
            for (getter in getters) {
                val hasInputRole =
                    getter.isAnnotationPresent(Input::class.java) ||
                        getter.isAnnotationPresent(InputFile::class.java) ||
                        getter.isAnnotationPresent(InputFiles::class.java) ||
                        getter.isAnnotationPresent(Classpath::class.java) ||
                        getter.isAnnotationPresent(Internal::class.java)
                assertTrue(
                    hasInputRole,
                    "${clazz.simpleName}.${getter.name} missing Gradle input/internal annotation",
                )
                if (getter.isAnnotationPresent(InputFile::class.java) || getter.isAnnotationPresent(InputFiles::class.java)) {
                    assertTrue(
                        getter.isAnnotationPresent(PathSensitive::class.java),
                        "${clazz.simpleName}.${getter.name} must declare @PathSensitive",
                    )
                }
            }
        }
    }

    private fun touch(path: Path): Path {
        Files.createDirectories(path.parent)
        Files.writeString(path, "stub")
        return path
    }
}
