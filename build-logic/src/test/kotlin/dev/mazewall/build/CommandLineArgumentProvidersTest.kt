package dev.mazewall.build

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
        val coroutines = touch(cpDir.resolve("kotlinx-coroutines-core-jvm-1.11.0.jar"))
        val slf4j = touch(cpDir.resolve("slf4j-api-2.0.20.jar"))
        val unrelated = touch(cpDir.resolve("unrelated-1.0.jar"))

        val provider =
            objects.newInstance(ConfinedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.childEffectsFixtureJar.set(childEffectsJar.toFile())
                this.operationFixtureJar.set(operationJar.toFile())
                this.runtimeFiles.from(unrelated.toFile(), slf4j.toFile(), coroutines.toFile(), stdlib.toFile())
            }

        val args = provider.asArguments().toList()
        val expectedCp =
            listOf(platformJar, enforcerJar, stdlib, coroutines, slf4j)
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
                this.runtimeFiles.from(stdlib.toFile(), coroutines.toFile())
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
                this.runtimeFiles.from(stdlib.toFile(), coroutines.toFile(), slf4j.toFile(), dupSlf4j.toFile())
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
        val annotations = touch(cpDir.resolve("annotations-23.0.0.jar"))

        val provider =
            objects.newInstance(ManagedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.fixtureJar.set(fixtureJar.toFile())
                this.runtimeFiles.from(annotations.toFile(), stdlib.toFile())
            }

        val expectedCp =
            listOf(platformJar, enforcerJar, stdlib, annotations, fixtureJar)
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
                this.runtimeFiles.from(stdlib.toFile())
            }
        assertThrows(IllegalStateException::class.java) { missingAnnotations.asArguments() }

        val dupAnnotations = touch(cpDir.resolve("annotations-24.0.0.jar"))
        val duplicateProvider =
            objects.newInstance(ManagedFixtureClasspathArgumentProvider::class.java).apply {
                this.platformJar.from(platformJar.toFile())
                this.enforcerJar.set(enforcerJar.toFile())
                this.fixtureJar.set(fixtureJar.toFile())
                this.runtimeFiles.from(stdlib.toFile(), annotations.toFile(), dupAnnotations.toFile())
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
                includePortalApi.set("true")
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
                "-DincludePortalApi=true",
            ),
            fullConsumer.asArguments().toList(),
        )

        val portalJar = touch(tempDir.resolve("portal.jar"))
        val platformJar = touch(tempDir.resolve("platform2.jar"))
        val enforcerJar = touch(tempDir.resolve("enforcer2.jar"))
        val workerJar = touch(tempDir.resolve("worker2.jar"))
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
        codegenArgs.workerJar.from(workerJar.toFile())
        assertEquals(
            listOf(
                "-Dportal.codegen.portalJar=${portalJar.toAbsolutePath()}",
                "-Dportal.codegen.platformJar=${platformJar.toAbsolutePath()}",
                "-Dportal.codegen.enforcerJar=${enforcerJar.toAbsolutePath()}",
                "-Dportal.codegen.workerJar=${workerJar.toAbsolutePath()}",
                "-Dportal.codegen.offlineRepo=${offlineRepo.toAbsolutePath()}",
            ),
            codegenArgs.asArguments().toList(),
        )

        val workerProvider =
            objects.newInstance(PortalWorkerClasspathArgProvider::class.java).apply {
                workerCp.from(portalJar.toFile(), platformJar.toFile())
            }
        assertEquals(
            listOf("-Ddev.mazewall.portal.worker.classpath=${portalJar.toAbsolutePath()}${File.pathSeparator}${platformJar.toAbsolutePath()}"),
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
        val agentSo = touch(tempDir.resolve("libmazewall_live_stack.so"))
        val probeSo = touch(tempDir.resolve("libmazewall_manifest_probe.so"))
        val liveNativeProvider =
            objects.newInstance(ConfinedLiveStackNativeArgumentProvider::class.java).apply {
                liveAgent.set(agentSo.toFile())
                manifestProbe.set(probeSo.toFile())
            }
        assertEquals(
            listOf(
                "-Dmazewall.confined.live.agent=${agentSo.toRealPath()}",
                "-Dmazewall.confined.live.probe=${probeSo.toRealPath()}",
            ),
            liveNativeProvider.asArguments().toList(),
        )
        val stackSlotSo = touch(tempDir.resolve("libmazewall_stack_slot.so"))
        val stackSlotProvider =
            objects.newInstance(StackSlotNativeArgumentProvider::class.java).apply {
                stackSlotAgent.set(stackSlotSo.toFile())
            }
        assertEquals(
            listOf(
                "-Dtier.e.stackSlotAgent=${stackSlotSo.toFile().absolutePath}",
                "-Dtier.e.stackSlotAgentRequired=true",
            ),
            stackSlotProvider.asArguments().toList(),
        )
        val workloadJar = touch(tempDir.resolve("conformance-workload.jar"))
        val retransformAgentJar = touch(tempDir.resolve("conformance-retransform-agent.jar"))
        val minimalConformance =
            objects.newInstance(ConformanceFixturesArgumentProvider::class.java).apply {
                this.workloadJar.from(workloadJar.toFile())
                this.retransformAgentJar.from(retransformAgentJar.toFile())
                this.requiredFlavours.set("   ")
                this.matrixOut.set("")
            }
        assertEquals(
            listOf(
                "-Dmazewall.conformance.workloadJar=${workloadJar.toFile().absolutePath}",
                "-Dmazewall.conformance.retransformAgentJar=${retransformAgentJar.toFile().absolutePath}",
            ),
            minimalConformance.asArguments().toList(),
        )
        val fullConformance =
            objects.newInstance(ConformanceFixturesArgumentProvider::class.java).apply {
                this.workloadJar.from(workloadJar.toFile())
                this.retransformAgentJar.from(retransformAgentJar.toFile())
                this.requiredFlavours.set("user_notif_in_process,arch_b_stack_slot")
                this.matrixOut.set(tempDir.resolve("matrix.jsonl").toFile().absolutePath)
            }
        assertEquals(
            listOf(
                "-Dmazewall.conformance.workloadJar=${workloadJar.toFile().absolutePath}",
                "-Dmazewall.conformance.retransformAgentJar=${retransformAgentJar.toFile().absolutePath}",
                "-Dmazewall.conformance.requiredFlavours=user_notif_in_process,arch_b_stack_slot",
                "-Dmazewall.conformance.matrixOut=${tempDir.resolve("matrix.jsonl").toFile().absolutePath}",
            ),
            fullConformance.asArguments().toList(),
        )
        val expectedTestKitDir =
            System.getenv("XDG_CACHE_HOME")?.takeIf(String::isNotBlank)?.let { Path.of(it, "mazewall/test-kit") }
                ?: System.getenv("HOME")?.takeIf(String::isNotBlank)?.let { Path.of(it, ".cache/mazewall/test-kit") }
                ?: tempDir.parent.resolve(".cache/mazewall/test-kit")
        assertEquals(
            listOf(
                "-Dorg.gradle.testkit.dir=${expectedTestKitDir.toAbsolutePath()}",
                "-Dmazewall.test.gradleUserHome=${tempDir.toAbsolutePath()}",
            ),
            testKitProvider.asArguments().toList(),
        )
        val initScript = expectedTestKitDir.resolve("init.d/mazewall-ci-cache-retention.init.gradle.kts")
        assertTrue(Files.isRegularFile(initScript), "Expected TestKit retention init script at $initScript")
        assertTrue(Files.readString(initScript).contains("cleanup.set(Cleanup.ALWAYS)"))
    }

    @Test
    fun `every CommandLineArgumentProvider getter declares explicit Gradle cache sensitivity`() {
        val providerClasses: List<Class<out CommandLineArgumentProvider>> =
            listOf(
                ConfinedFixtureClasspathArgumentProvider::class.java,
                ConfinedLiveStackNativeArgumentProvider::class.java,
                ConformanceFixturesArgumentProvider::class.java,
                ManagedFixtureClasspathArgumentProvider::class.java,
                ConsumerCheckArgumentProvider::class.java,
                PortalCodegenFixtureArguments::class.java,
                PortalNativeWorkerBinaryArgProvider::class.java,
                PortalWorkerClasspathArgProvider::class.java,
                ProbeParallelismArgumentProvider::class.java,
                PublicCompileClasspathArguments::class.java,
                StackSlotNativeArgumentProvider::class.java,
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

    @Test
    fun `cpd check task is cacheable and emits relocatable cli args`() {
        assertTrue(CpdCheckTask::class.java.isAnnotationPresent(org.gradle.api.tasks.CacheableTask::class.java))
        val repoRoot = Files.createDirectories(tempDir.resolve("repo"))
        val report = repoRoot.resolve("build/reports/cpd/kotlin-cpd.txt")
        val args =
            CpdCheckTask.buildArguments(
                minimumTokens = 154,
                reportFile = report.toFile(),
                repositoryRoot = repoRoot.toFile(),
                relativeSourceDirs = listOf("platform/src/main/kotlin", "enforcer/src/main/kotlin"),
            )
        assertEquals(
            listOf(
                "cpd",
                "--minimum-tokens",
                "154",
                "--language",
                "kotlin",
                "--format",
                "text",
                "--report-file",
                report.toFile().absolutePath,
                "--dir",
                repoRoot.resolve("platform/src/main/kotlin").toFile().absolutePath,
                "--dir",
                repoRoot.resolve("enforcer/src/main/kotlin").toFile().absolutePath,
            ),
            args,
        )
    }

    @Test
    fun `portal native worker binary provider emits both paths with or without files`() {
        val workerBin = tempDir.resolve("build/native/portal-native-worker")
        val workerTestBin = tempDir.resolve("build/native/portal-native-worker-test")
        val absentProvider =
            objects.newInstance(PortalNativeWorkerBinaryArgProvider::class.java).apply {
                workerBinary.set(workerBin.toFile())
                workerTestBinary.set(workerTestBin.toFile())
            }
        assertEquals(
            listOf(
                "-Ddev.mazewall.portal.native.worker.binary=${workerBin.toFile().absolutePath}",
                "-Ddev.mazewall.portal.native.worker.test.binary=${workerTestBin.toFile().absolutePath}",
            ),
            absentProvider.asArguments().toList(),
        )

        touch(workerBin)
        touch(workerTestBin)
        val presentProvider =
            objects.newInstance(PortalNativeWorkerBinaryArgProvider::class.java).apply {
                workerBinary.set(workerBin.toFile())
                workerTestBinary.set(workerTestBin.toFile())
                existingBinaries.from(workerBin.toFile(), workerTestBin.toFile())
            }
        assertEquals(absentProvider.asArguments().toList(), presentProvider.asArguments().toList())
    }

    private fun touch(path: Path): Path {
        Files.createDirectories(path.parent)
        Files.writeString(path, "stub")
        return path
    }
}
