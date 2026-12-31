package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.gradle.internal.SbobXrayPluginSupport
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobSealManifest
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.logging.Logging
import org.gradle.api.tasks.bundling.AbstractArchiveTask
import java.io.File
import java.io.IOException
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Gradle plugin (`dev.mazewall.sbob`) registering the `sbob` extension and offline SBoB tasks
 * (`generateSbob`, `sealSbob`, `generateGraalvmSbob`, `sealNativeSbob`, `printJlinkCommand`,
 * `xraySbob`, `xrayDiffSbob`, `xrayCompareSbob`, `xrayAggregate`).
 */
public class SbobGradlePlugin : Plugin<Project> {
    /** Configures `sbob` extension conventions and wires tasks onto [target]. */
    public override fun apply(target: Project) {
        val ext = target.extensions.create("sbob", SbobExtension::class.java)
        configureConventions(target, ext)
        registerAnalysisJarTasks(target, ext)
        registerReconcileAndSealJarTasks(target, ext)
        registerNativeAndUtilityTasks(target, ext)
        registerLibraryAndDistTasks(target, ext)
        SbobXrayPluginSupport.registerTasks(target, ext)
        target.plugins.withId("java") { _ ->
            SbobXrayPluginSupport.wireJavaClasspaths(target, ext.xray)
        }
    }

    private fun configureConventions(
        target: Project,
        ext: SbobExtension,
    ) {
        val adapterConfig =
            target.configurations.create(ADAPTER_CONFIGURATION_NAME) { cfg ->
                cfg.isCanBeConsumed = false
                cfg.isCanBeResolved = true
            }
        ext.adapterClasspath.from(adapterConfig)
        ext.outputDir.convention(target.layout.buildDirectory.dir("generated/sbob"))
        ext.sealedOutputJar.convention(target.layout.buildDirectory.file("libs/app-sbob-sealed.jar"))
        ext.sealedClasspathOutputDir.convention(target.layout.buildDirectory.dir("sbob-dist"))
        ext.libraryManifestFile.convention(target.layout.buildDirectory.file("generated/sbob/sbob-library.yaml"))
        ext.sealedLibraryOutputJar.convention(target.layout.buildDirectory.file("libs/lib-sbob-sealed.jar"))
        ext.failOnLibraryEscalation.convention(false)
        ext.diffCandidateFile.convention(ext.outputDir.file(SbobSealManifest.PATH_JVM_YAML))
        ext.diffFormat.convention("markdown")
        ext.diffReportFile.convention(target.layout.buildDirectory.file("reports/sbob/sbob-diff.md"))
        ext.failOnDiffEscalation.convention(false)
        ext.packagingLayout.convention(PackagingLayout.FAT_JAR)
        ext.assertVendor.convention(false)
        ext.embedFrameworkProperties.convention(true)
        ext.strictLibraryClassLoading.convention(false)
        ext.appPackages.convention(emptySet())
        ext.jlinkOutputDir.convention("/opt/jre-minimal")
        ext.jlinkCommandFile.convention(target.layout.buildDirectory.file("sbob/jlink-command.txt"))
        ext.explainReportFile.convention(target.layout.buildDirectory.file("reports/sbob/explain.txt"))
        ext.explainTargets.convention(emptySet())
        ext.sinkSitesReportFile.convention(target.layout.buildDirectory.file("reports/sbob/sink-sites.json"))
        ext.reconcileReportFile.convention(target.layout.buildDirectory.file("reports/sbob/reconcile.txt"))
        ext.admissionDraftFile.convention(target.layout.buildDirectory.file("reports/sbob/sbob.admission.draft.yaml"))
        ext.sealedNativeBinary.convention(target.layout.buildDirectory.file("native/nativeCompile/app-sbob-sealed"))
        ext.detachedNativeSeal.convention(target.layout.buildDirectory.file("native/nativeCompile/app.sbob-seal"))
        ext.nativeSealDetached.convention(false)
        ext.objcopyExecutable.convention("objcopy")
        ext.libraryCapabilities.useBuiltinCatalog.convention(true)
        ext.libraryCapabilities.overrideSpecs.convention(emptyList())
        SbobXrayPluginSupport.configureConventions(target, ext.xray)

        target.plugins.withId("java") { _ ->
            if (!target.plugins.hasPlugin("org.springframework.boot")) {
                ext.inputJar.convention(
                    target.tasks
                        .named("jar", AbstractArchiveTask::class.java)
                        .flatMap { jarTask -> jarTask.archiveFile },
                )
            }
            ext.adapterClasspath.from(
                target.configurations
                    .named("runtimeClasspath")
                    .flatMap { cfg -> cfg.elements }
                    .map { elems -> elems.map { loc -> loc.asFile }.filter { file -> containsSbobFrameworkAdapterService(file) } },
            )
        }
        target.plugins.withId("org.springframework.boot") { _ ->
            ext.inputJar.convention(
                target.tasks
                    .named("bootJar", AbstractArchiveTask::class.java)
                    .flatMap { bootJarTask -> bootJarTask.archiveFile },
            )
        }
    }

    private fun registerAnalysisJarTasks(
        target: Project,
        ext: SbobExtension,
    ) {
        target.tasks.register("generateSbob", GenerateSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Generates SBoB v1.7.0 artifacts from a JVM JAR."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.outputDir.set(ext.outputDir)
        }

        target.tasks.register("explainSbob", ExplainSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Writes an SBoB effect-witness explanation and I/O X-Ray report."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.format.convention("text")
            task.maxWitnessesPerEffect.convention(SbobGenerator.DEFAULT_MAX_WITNESSES_PER_EFFECT)
            task.targets.set(ext.explainTargets)
            task.propertyTargetSpec.set(target.providers.gradleProperty("sbob.target"))
            task.optionTargets.convention(emptyList())
            task.reportFile.set(ext.explainReportFile)
        }

        target.tasks.register("sinkSitesSbob", SinkSitesSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Writes a three-tier static SinkSiteManifest JSON or text report."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.format.convention("json")
            task.reportFile.set(ext.sinkSitesReportFile)
        }
    }

    private fun registerReconcileAndSealJarTasks(
        target: Project,
        ext: SbobExtension,
    ) {
        target.tasks.register("reconcileSbob", ReconcileSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Reconciles a runtime trace JSON against a static SinkSiteManifest."
            task.inputJar.set(ext.inputJar)
            task.traceFile.set(ext.reconcileTraceFile)
            task.containerName.set(ext.reconcileContainerName)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.format.convention("text")
            task.failOnEscape.convention(false)
            task.reportFile.set(ext.reconcileReportFile)
            task.admissionDraftFile.set(ext.admissionDraftFile)
        }

        target.tasks.register("sealSbob", SealSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Seals a JVM JAR with META-INF/sbob/ and optional framework adapter pre-seal entries."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.embedFrameworkProperties.set(ext.embedFrameworkProperties)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.sealedOutputJar.set(ext.sealedOutputJar)
        }
    }

    private fun registerNativeAndUtilityTasks(
        target: Project,
        ext: SbobExtension,
    ) {
        target.tasks.register("generateGraalvmSbob", GenerateGraalvmSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Generates GraalVM Path A SBoB artifacts and foreign FFM metadata."
            task.classesDirs.from(ext.classesDirs)
            task.dependencyJars.from(ext.dependencyJars)
            task.entryClass.set(ext.entryClass)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.nativeBinaryPath.set(ext.nativeBinaryPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.outputDir.set(ext.outputDir)
        }

        target.tasks.register("sealNativeSbob", SealNativeSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Seals a GraalVM native ELF64 binary with embedded .note.sbob or a detached .sbob-seal sidecar."
            task.inputBinary.set(ext.inputNativeBinary)
            task.sbobDir.set(ext.outputDir)
            task.detached.set(ext.nativeSealDetached)
            task.objcopyExecutable.set(ext.objcopyExecutable)
            val embeddedOutput = ext.sealedNativeBinary
            val detachedOutput = ext.detachedNativeSeal
            val unsetFile = target.objects.fileProperty()
            task.outputBinary.set(task.detached.flatMap { isDetached -> if (isDetached) unsetFile else embeddedOutput })
            task.detachedSealFile.set(task.detached.flatMap { isDetached -> if (isDetached) detachedOutput else unsetFile })
        }

        target.tasks.register("printJlinkCommand", PrintJlinkCommandTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Prints and records the stripped jlink module closure command from sbob-jvm.yaml."
            task.sbobJvmFile.set(ext.outputDir.file(SbobSealManifest.PATH_JVM_YAML))
            task.jlinkOutputDir.set(ext.jlinkOutputDir)
            task.jlinkCommandFile.set(ext.jlinkCommandFile)
        }
    }

    private fun registerLibraryAndDistTasks(
        target: Project,
        ext: SbobExtension,
    ) {
        target.tasks.register("generateLibrarySbob", GenerateLibrarySbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Generates a standalone library-level sbob-library.yaml manifest."
            task.inputJar.set(ext.inputJar)
            task.libraryModule.set(ext.libraryModule)
            task.libraryVersion.set(ext.libraryVersion)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.baselineManifestFile.set(ext.libraryBaselineFile)
            task.failOnEscalation.set(ext.failOnLibraryEscalation)
            task.manifestFile.set(ext.libraryManifestFile)
        }

        target.tasks.register("sealLibrarySbob", SealLibrarySbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Embeds META-INF/sbob/sbob-library.yaml inside a library JAR."
            task.inputJar.set(ext.inputJar)
            task.libraryModule.set(ext.libraryModule)
            task.libraryVersion.set(ext.libraryVersion)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.sealedOutputJar.set(ext.sealedLibraryOutputJar)
        }

        target.tasks.register("sealClasspathDirSbob", SealClasspathDirTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Seals a multi-JAR CLASSPATH_DIR distribution directory with META-INF/sbob/."
            task.inputDir.set(ext.classpathDir)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.entryClass.set(ext.entryClass)
            task.appPackages.set(ext.appPackages)
            task.adapterClasspath.from(ext.adapterClasspath)
            task.metadataRepos.from(ext.metadataRepos)
            task.observeReports.from(ext.observeReports)
            wireLibraryCapabilities(task.libraryCapabilities, ext.libraryCapabilities)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.outputDir.set(ext.sealedClasspathOutputDir)
        }

        target.tasks.register("diffSbob", DiffSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Diffs baseline and candidate SBoB profiles into text, json, markdown, or SARIF 2.1.0."
            task.baselineFile.set(ext.diffBaselineFile)
            task.candidateFile.set(ext.diffCandidateFile)
            task.format.set(ext.diffFormat)
            task.failOnEscalation.set(ext.failOnDiffEscalation)
            task.reportFile.set(ext.diffReportFile)
        }
    }

    private fun wireLibraryCapabilities(
        targetSpec: LibraryCapabilitiesSpec,
        sourceSpec: LibraryCapabilitiesSpec,
    ) {
        targetSpec.useBuiltinCatalog.set(sourceSpec.useBuiltinCatalog)
        targetSpec.policyFile.set(sourceSpec.policyFile)
        targetSpec.overrideSpecs.set(sourceSpec.overrideSpecs)
    }

    private companion object {
        const val TASK_GROUP = "verification"
        const val ADAPTER_CONFIGURATION_NAME = "sbobAdapter"
    }
}

private const val ADAPTER_SERVICE_RESOURCE = "META-INF/services/dev.mazewall.sbob.core.SbobFrameworkAdapter"
private val sbobPluginLogger = Logging.getLogger(SbobGradlePlugin::class.java)

private fun containsSbobFrameworkAdapterService(file: File): Boolean {
    if (file.isDirectory) {
        return file
            .toPath()
            .resolve(ADAPTER_SERVICE_RESOURCE)
            .toFile()
            .isFile
    }
    if (!file.isFile || !file.name.endsWith(".jar", ignoreCase = true)) {
        return false
    }
    return try {
        ZipFile(file).use { zip -> zip.getEntry(ADAPTER_SERVICE_RESOURCE) != null }
    } catch (ex: IOException) {
        sbobPluginLogger.warn(
            "Skipping unreadable or corrupt JAR while discovering SbobFrameworkAdapter providers on runtimeClasspath: {} ({})",
            file,
            ex.message.orEmpty(),
        )
        false
    }
}
