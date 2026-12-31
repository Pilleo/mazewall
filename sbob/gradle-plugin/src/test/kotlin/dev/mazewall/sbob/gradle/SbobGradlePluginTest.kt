package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.gradle.internal.TaskOptionsMapper
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.tasks.bundling.Jar
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipFile

class StubSpringBootPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.tasks.register("bootJar", Jar::class.java) { jarTask ->
            jarTask.archiveFileName.set("boot-auto-wired.jar")
            jarTask.destinationDirectory.convention(target.layout.buildDirectory.dir("libs"))
        }
    }
}

class SbobGradlePluginTest {
    @Test
    fun `auto-wires bootJar archive to inputJar when org_springframework_boot plugin is applied`(
        @TempDir tmp: Path,
    ) {
        val project = ProjectBuilder.builder().withProjectDir(tmp.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        assertFalse(ext.inputJar.isPresent)
        assertFalse(ext.strictLibraryClassLoading.get())

        project.pluginManager.apply("org.springframework.boot")
        val bootJarTask = project.tasks.getByName("bootJar") as Jar
        val expectedBootJar =
            bootJarTask.archiveFile
                .get()
                .asFile
                .toPath()
        assertEquals(
            expectedBootJar,
            ext.inputJar
                .get()
                .asFile
                .toPath(),
        )

        val genTask = project.tasks.getByName("generateSbob") as GenerateSbobTask
        val sealTask = project.tasks.getByName("sealSbob") as SealSbobTask
        assertEquals(
            expectedBootJar,
            genTask.inputJar
                .get()
                .asFile
                .toPath(),
        )
        assertEquals(
            expectedBootJar,
            sealTask.inputJar
                .get()
                .asFile
                .toPath(),
        )
        assertFalse(genTask.strictLibraryClassLoading.get())
        assertFalse(sealTask.strictLibraryClassLoading.get())

        ext.strictLibraryClassLoading.set(true)
        assertTrue(genTask.strictLibraryClassLoading.get())
        assertTrue(sealTask.strictLibraryClassLoading.get())

        val repoDir = Files.createDirectories(tmp.resolve("meta-repo")).toFile()
        ext.metadataRepos.from(repoDir)
        val graalTask = project.tasks.getByName("generateGraalvmSbob") as GenerateGraalvmSbobTask
        assertEquals(setOf(repoDir), genTask.metadataRepos.files)
        assertEquals(setOf(repoDir), sealTask.metadataRepos.files)
        assertEquals(setOf(repoDir), graalTask.metadataRepos.files)

        val capsFile = Files.writeString(tmp.resolve("lib-caps.yaml"), "useBuiltinCatalog: true\noverrides: []\n").toFile()
        ext.libraryCapabilities { caps ->
            caps.useBuiltinCatalog.set(false)
            caps.policyFile.set(capsFile)
            caps.allow("ch.qos.logback:*", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            caps.allowStartupOnly("io.netty:netty-common", JvmEffect.JVM_EFFECT_PROCESS_EXEC)
            caps.disable("org.demo:raw")
        }
        assertFalse(genTask.libraryCapabilities.useBuiltinCatalog.get())
        assertEquals(
            capsFile,
            genTask.libraryCapabilities.policyFile
                .get()
                .asFile,
        )
        assertEquals(
            3,
            sealTask.libraryCapabilities.overrideSpecs
                .get()
                .size,
        )
        assertEquals(
            3,
            graalTask.libraryCapabilities.overrideSpecs
                .get()
                .size,
        )

        val mapped =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    useBuiltinLibrarySummaries = false,
                    libraryCapabilitiesFile = capsFile,
                    libraryCapabilityOverrides = ext.libraryCapabilities.overrideSpecs.get(),
                ),
            )
        assertFalse(mapped.libraryCapabilities.useBuiltinCatalog)
        assertEquals(3, mapped.libraryCapabilities.overrides.size)
        assertThrows(SbobFailureException::class.java) {
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    libraryCapabilityOverrides = listOf("BAD_FORMAT"),
                ),
            )
        }
        assertThrows(SbobFailureException::class.java) {
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    libraryCapabilityOverrides = listOf("NOPE|a:b|"),
                ),
            )
        }
        assertThrows(SbobFailureException::class.java) {
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    libraryCapabilityOverrides = listOf("ALLOW|a:b|NO_SUCH_EFFECT"),
                ),
            )
        }
    }

    @Test
    fun `registers extension and executes generateSbob sealSbob generateGraalvmSbob and printJlinkCommand`(
        @TempDir tmp: Path,
    ) {
        val projectDir = tmp.resolve("sample-app")
        Files.createDirectories(projectDir)
        val inputJar = buildBoot4AotJar(tmp.resolve("sample-raw.jar"))
        val preNativeClasses = tmp.resolve("pre-native-classes")
        writePreNativeClasses(preNativeClasses)

        val project = ProjectBuilder.builder().withProjectDir(projectDir.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")

        val ext = project.extensions.getByType(SbobExtension::class.java)
        val metadataRepo = Files.createDirectories(tmp.resolve("metadata-overlay"))
        Files.writeString(
            metadataRepo.resolve("reflect-config.json"),
            """[{"name": "com.acme.orders.SampleApp"}]""",
            StandardCharsets.UTF_8,
        )
        ext.inputJar.set(inputJar.toFile())
        ext.containerJarPath.set("/app/sample.jar")
        ext.assertVendor.set(true)
        ext.entryClass.set("com.acme.orders.SampleApp")
        ext.nativeBinaryPath.set("/app/sample-native")
        ext.classesDirs.from(preNativeClasses.toFile())
        ext.metadataRepos.from(metadataRepo.toFile())

        val genTask = project.tasks.getByName("generateSbob") as GenerateSbobTask
        genTask.generate()

        val outDir = ext.outputDir
            .get()
            .asFile
            .toPath()
        assertTrue(Files.isRegularFile(outDir.resolve(SbobSealManifest.PATH_BASE_YAML)))
        assertTrue(Files.isRegularFile(outDir.resolve(SbobSealManifest.PATH_JVM_YAML)))
        assertTrue(Files.isRegularFile(outDir.resolve(SbobSealManifest.PATH_SEAL_YAML)))

        val sealTask = project.tasks.getByName("sealSbob") as SealSbobTask
        sealTask.seal()
        val sealedJar = ext.sealedOutputJar
            .get()
            .asFile
            .toPath()
        val seal = SealVerifier.verifyFatJar(sealedJar)
        assertEquals("sample-raw.jar", seal.subject.jarName)
        ZipFile(sealedJar.toFile()).use { zf ->
            assertTrue(zf.getEntry("META-INF/sbob/sbob-seal.yaml") != null)
            assertTrue(zf.getEntry("BOOT-INF/classes/spring.properties") != null)
        }
        assertFalse(Files.exists(projectDir.resolve("build/resources/main/spring.properties")))

        val jlinkTask = project.tasks.getByName("printJlinkCommand") as PrintJlinkCommandTask
        jlinkTask.printCommand()
        val jlinkOut = Files.readString(
            ext.jlinkCommandFile
            .get()
            .asFile
            .toPath(),
            StandardCharsets.UTF_8,
        )
        assertTrue(jlinkOut.startsWith("jlink --add-modules "))
        assertTrue(jlinkOut.contains("--output '/opt/jre-minimal'"))

        val explainTask = project.tasks.getByName("explainSbob") as ExplainSbobTask
        explainTask.explain()
        val textReport =
            Files.readString(
                ext.explainReportFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(textReport.contains("SBoB Explain Report"))
        assertTrue(textReport.contains("sample-raw.jar"))

        val explainJsonFile = tmp.resolve("explain-report.json")
        explainTask.format.set("json")
        explainTask.maxWitnessesPerEffect.set(2)
        explainTask.reportFile.set(explainJsonFile.toFile())
        explainTask.explain()
        assertTrue(Files.readString(explainJsonFile, StandardCharsets.UTF_8).contains("\"canonicalContentSha256\""))
        verifySinkSitesAndReconcile(project, ext, tmp)

        val nativeOutDir = tmp.resolve("native-sbob-out")
        val graalTask = project.tasks.getByName("generateGraalvmSbob") as GenerateGraalvmSbobTask
        graalTask.outputDir.set(nativeOutDir.toFile())
        graalTask.generateNative()

        val nativeJvm = SbobJvmProfile.fromYaml(Files.readString(nativeOutDir.resolve(SbobSealManifest.PATH_JVM_YAML)))
        assertEquals(RuntimeKind.GRAALVM_NATIVE, nativeJvm.runtimeKind)
        assertEquals(listOf(PackagingLayout.NATIVE_BINARY), nativeJvm.runtimeInvariants.allowedPackagingLayouts)
        val foreignMeta = nativeOutDir.resolve("META-INF/native-image/dev.mazewall.platform/reachability-metadata.json")
        assertTrue(Files.isRegularFile(foreignMeta))
        assertTrue(Files.readString(foreignMeta).contains("\"foreign\""))

        val rawNative = tmp.resolve("sample-native")
        Files.copy(Path.of("/usr/bin/true"), rawNative)
        rawNative.toFile().setExecutable(true)
        ext.inputNativeBinary.set(rawNative.toFile())
        ext.outputDir.set(nativeOutDir.toFile())

        val sealNativeTask = project.tasks.getByName("sealNativeSbob") as SealNativeSbobTask
        sealNativeTask.sealNative()
        val sealedNativeBin = ext.sealedNativeBinary
            .get()
            .asFile
            .toPath()
        assertEquals("sample-native", SealVerifier.verifyNativeBinary(sealedNativeBin).subject.jarName)

        sealNativeTask.detached.set(true)
        sealNativeTask.sealNative()
        val detachedSidecar = ext.detachedNativeSeal
            .get()
            .asFile
            .toPath()
        assertEquals(
            "sample-native",
            SealVerifier.verifyNativeBinary(rawNative, detachedSealPath = detachedSidecar).subject.jarName,
        )
    }

    private fun buildBoot4AotJar(dest: Path): Path {
        val cf = ClassFile.of()
        val appBytes = buildSimpleClass(cf, "com/acme/orders/SampleApp", withMain = true)
        val aotBytes = buildSimpleClass(cf, "com/acme/orders/SampleApp__ApplicationContextInitializer", withMain = false)
        val launcherBytes = buildSimpleClass(cf, "org/springframework/boot/loader/launch/JarLauncher", withMain = false)
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.SampleApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)

        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            listOf(
                "META-INF/MANIFEST.MF" to manifest,
                "org/springframework/boot/loader/launch/JarLauncher.class" to launcherBytes,
                "BOOT-INF/classes/com/acme/orders/SampleApp.class" to appBytes,
                "BOOT-INF/classes/com/acme/orders/SampleApp__ApplicationContextInitializer.class" to aotBytes,
            ).forEach { (path, bytes) ->
                jos.putNextEntry(JarEntry(path))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        return dest
    }

    private fun writePreNativeClasses(dir: Path) {
        val cf = ClassFile.of()
        val pairs =
            listOf(
                "com/acme/orders/SampleApp.class" to buildSimpleClass(cf, "com/acme/orders/SampleApp", withMain = true),
                "com/acme/orders/SampleApp__ApplicationContextInitializer.class" to
                    buildSimpleClass(cf, "com/acme/orders/SampleApp__ApplicationContextInitializer", withMain = false),
            )
        for ((rel, bytes) in pairs) {
            val out = dir.resolve(rel)
            Files.createDirectories(out.parent)
            Files.write(out, bytes)
        }
    }

    private fun buildSimpleClass(
        cf: ClassFile,
        internalName: String,
        withMain: Boolean,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_25, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (withMain) {
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        }

    private fun verifySinkSitesAndReconcile(
        project: org.gradle.api.Project,
        ext: SbobExtension,
        tmp: Path,
    ) {
        val sinkSitesTask = project.tasks.getByName("sinkSitesSbob") as SinkSitesSbobTask
        sinkSitesTask.emitSinkSites()
        val sinkSitesFile =
            ext.sinkSitesReportFile
                .get()
                .asFile
                .toPath()
        assertTrue(Files.isRegularFile(sinkSitesFile))
        assertTrue(Files.readString(sinkSitesFile, StandardCharsets.UTF_8).contains("\"sinkSites\""))

        val traceFile = tmp.resolve("trace.json")
        Files.writeString(
            traceFile,
            """
            {
              "formatVersion": 1,
              "behavior": {
                "opens": ["/etc/resolv.conf"],
                "fsWritePaths": [],
                "syscalls": ["openat"],
                "execs": [],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/etc/resolv.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      {"className": "sun.net.dns.ResolverConfigurationImpl", "methodName": "loadConfig", "lineNumber": 1}
                    ]
                  }
                ]
              }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        ext.reconcileTraceFile.set(traceFile.toFile())
        val reconcileTask = project.tasks.getByName("reconcileSbob") as ReconcileSbobTask
        reconcileTask.sinkSitesFile.set(sinkSitesFile.toFile())
        reconcileTask.failOnEscape.set(true)
        reconcileTask.reconcile()
        val reconcileReport =
            Files.readString(
                ext.reconcileReportFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(reconcileReport.contains("SBoB Sink-Site Reconciliation Report"))
        assertTrue(reconcileReport.contains("steadyStateCoverage:"))
        val admissionDraft =
            Files.readString(
                ext.admissionDraftFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(admissionDraft.contains("sbob/fragment-class: admission"))
        assertTrue(admissionDraft.contains("policy-eligibility: \"false\""))
        assertFalse(admissionDraft.contains("sbob/managed-by: User"))
    }

    @Test
    fun `fails closed on missing waiver or capability files bad reference dates NaN thresholds and sanitizes draft names`(
        @TempDir tmp: Path,
    ) {
        val missingWaivers =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        waiversFile = tmp.resolve("missing-waivers.yaml").toFile(),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingWaivers.exitCode)

        val missingCaps =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        libraryCapabilitiesFile = tmp.resolve("missing-caps.yaml").toFile(),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingCaps.exitCode)

        val badDate =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        referenceDateRaw = "not-a-date",
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badDate.exitCode)

        val projectDir = tmp.resolve("reconcile-validation")
        Files.createDirectories(projectDir)
        val rawJar = buildBoot4AotJar(tmp.resolve("Orders_App_1.0.jar"))
        val traceFile = tmp.resolve("trace-empty.json")
        Files.writeString(
            traceFile,
            """{"formatVersion":1,"behavior":{"opens":[],"fsWritePaths":[],"syscalls":[],"execs":[],"connects":[],"ioUringOps":[],"stackProfile":[]}}""",
            StandardCharsets.UTF_8,
        )
        val project = ProjectBuilder.builder().withProjectDir(projectDir.toFile()).build()
        project.pluginManager.apply("dev.mazewall.sbob")
        val ext = project.extensions.getByType(SbobExtension::class.java)
        ext.inputJar.set(rawJar.toFile())
        ext.reconcileTraceFile.set(traceFile.toFile())
        val reconcileTask = project.tasks.getByName("reconcileSbob") as ReconcileSbobTask
        reconcileTask.minCoverage.set(Double.NaN)
        val nanEx = assertThrows(SbobFailureException::class.java) { reconcileTask.reconcile() }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, nanEx.exitCode)

        reconcileTask.minCoverage.set(0.0)
        reconcileTask.reconcile()
        val draftYaml =
            Files.readString(
                ext.admissionDraftFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(
            draftYaml.contains("name: orders-app-1-0-admission-draft"),
            "Expected DNS-1123 sanitized draft name, got:\n$draftYaml",
        )

        val multiTraceFile = tmp.resolve("multi-ig.ndjson")
        Files.writeString(
            multiTraceFile,
            """
            {"schema":"mw-ig-event.v1","container_name":"api","syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/a.conf","frames":[]}
            {"schema":"mw-ig-event.v1","container_name":"worker","syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/b.conf","frames":[]}
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        reconcileTask.traceFile.set(multiTraceFile.toFile())
        reconcileTask.format.set("json")
        val ambiguousEx = assertThrows(SbobFailureException::class.java) { reconcileTask.reconcile() }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ambiguousEx.exitCode)

        reconcileTask.containerName.set("api")
        reconcileTask.reconcile()
        val selectedJson =
            Files.readString(
                ext.reconcileReportFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(selectedJson.contains("/etc/a.conf"))
        assertTrue(!selectedJson.contains("/etc/b.conf"))
    }

    @Test
    fun `discovers SbobFrameworkAdapter providers from runtimeClasspath while ignoring non-adapters`(
        @TempDir tmp: Path,
    ) {
        val serviceRel = "META-INF/services/dev.mazewall.sbob.core.SbobFrameworkAdapter"
        val adapterDir = Files.createDirectories(tmp.resolve("adapter-dir"))
        val adapterServiceFile = adapterDir.resolve(serviceRel)
        Files.createDirectories(adapterServiceFile.parent)
        Files.writeString(adapterServiceFile, "com.example.Adapter\n", StandardCharsets.UTF_8)

        val plainDir = Files.createDirectories(tmp.resolve("plain-dir"))

        val adapterJar = tmp.resolve("adapter.jar")
        JarOutputStream(Files.newOutputStream(adapterJar)).use { jos ->
            jos.putNextEntry(JarEntry(serviceRel))
            jos.write("com.example.JarAdapter\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }

        val plainJar = tmp.resolve("plain.jar")
        JarOutputStream(Files.newOutputStream(plainJar)).use { jos ->
            jos.putNextEntry(JarEntry("com/example/Helper.class"))
            jos.write(byteArrayOf(1, 2, 3))
            jos.closeEntry()
        }

        val corruptJar = Files.writeString(tmp.resolve("corrupt.jar"), "not-a-zip", StandardCharsets.UTF_8)
        val nonJarFile = Files.writeString(tmp.resolve("notes.txt"), "hello", StandardCharsets.UTF_8)

        val project = ProjectBuilder.builder().withProjectDir(tmp.resolve("proj").toFile()).build()
        project.pluginManager.apply("java")
        project.pluginManager.apply("dev.mazewall.sbob")
        project.dependencies.add(
            "implementation",
            project.files(adapterDir.toFile(), plainDir.toFile(), adapterJar.toFile(), plainJar.toFile(), corruptJar.toFile(), nonJarFile.toFile()),
        )

        val ext = project.extensions.getByType(SbobExtension::class.java)
        assertEquals(
            setOf(adapterDir.toFile(), adapterJar.toFile()),
            ext.adapterClasspath.files,
        )
    }

    @Test
    fun `wires reconcileContainerName extension property to reconcileSbob task`() {
        val project = ProjectBuilder.builder().build()
        project.pluginManager.apply(SbobGradlePlugin::class.java)
        val ext = project.extensions.getByType(SbobExtension::class.java)
        ext.reconcileContainerName.set("api-container")

        val task = project.tasks.named("reconcileSbob", ReconcileSbobTask::class.java).get()
        assertEquals("api-container", task.containerName.get())
    }

    @Test
    fun `wires explainTargets sbob_target property and optionTargets to explainSbob task`(
        @TempDir tmp: Path,
    ) {
        val projectDir = tmp.resolve("explain-targets")
        Files.createDirectories(projectDir)
        val inputJar = buildBoot4AotJar(tmp.resolve("targets-raw.jar"))
        val project = ProjectBuilder.builder().withProjectDir(projectDir.toFile()).build()
        project.pluginManager.apply(SbobGradlePlugin::class.java)
        val ext = project.extensions.getByType(SbobExtension::class.java)
        ext.inputJar.set(inputJar.toFile())
        ext.explainTargets.set(setOf("com.acme.orders.SampleApp#main"))

        val task = project.tasks.named("explainSbob", ExplainSbobTask::class.java).get()
        assertEquals(setOf("com.acme.orders.SampleApp#main"), task.targets.get())
        task.setTargetOptions(listOf("com.acme.orders.SampleApp"))
        assertEquals(listOf("com.acme.orders.SampleApp"), task.optionTargets.get())
        task.propertyTargetSpec.set("com.acme.orders.SampleApp#main")
        task.explain()
        val reportText =
            Files.readString(
                ext.explainReportFile
                    .get()
                    .asFile
                    .toPath(),
                StandardCharsets.UTF_8,
            )
        assertTrue(reportText.contains("Scope Suitability"))
        assertTrue(reportText.contains("com.acme.orders.SampleApp.main"))
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
