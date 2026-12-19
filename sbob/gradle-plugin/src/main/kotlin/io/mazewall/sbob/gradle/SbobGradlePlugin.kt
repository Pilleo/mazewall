package io.mazewall.sbob.gradle

import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobSealManifest
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.tasks.bundling.AbstractArchiveTask

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Gradle plugin (`io.mazewall.sbob`) registering the `sbob` extension and offline SBoB tasks
 * (`generateSbob`, `sealSbob`, `generateGraalvmSbob`, `sealNativeSbob`, `printJlinkCommand`).
 */
public class SbobGradlePlugin : Plugin<Project> {
    /** Configures `sbob` extension conventions and wires tasks onto [target]. */
    public override fun apply(target: Project) {
        val ext = target.extensions.create("sbob", SbobExtension::class.java)
        ext.outputDir.convention(target.layout.buildDirectory.dir("generated/sbob"))
        ext.sealedOutputJar.convention(target.layout.buildDirectory.file("libs/app-sbob-sealed.jar"))
        ext.packagingLayout.convention(PackagingLayout.FAT_JAR)
        ext.springBootVersion.convention("4.2.0")
        ext.assertVendor.convention(false)
        ext.embedSpringAotProperty.convention(true)
        ext.strictLibraryClassLoading.convention(false)
        ext.jlinkOutputDir.convention("/opt/jre-minimal")
        ext.jlinkCommandFile.convention(target.layout.buildDirectory.file("sbob/jlink-command.txt"))
        ext.sealedNativeBinary.convention(target.layout.buildDirectory.file("native/nativeCompile/app-sbob-sealed"))
        ext.detachedNativeSeal.convention(target.layout.buildDirectory.file("native/nativeCompile/app.sbob-seal"))
        ext.nativeSealDetached.convention(false)
        ext.objcopyExecutable.convention("objcopy")
        ext.libraryCapabilities.useBuiltinCatalog.convention(true)
        ext.libraryCapabilities.overrideSpecs.convention(emptyList())

        target.plugins.withId("org.springframework.boot") { _ ->
            ext.inputJar.convention(
                target.tasks
                    .named("bootJar", AbstractArchiveTask::class.java)
                    .flatMap { bootJarTask -> bootJarTask.archiveFile },
            )
        }

        target.tasks.register("generateSbob", GenerateSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Generates SBoB v0.4.0 artifacts from a Spring Boot 4 AOT Fat JAR."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.libraryCapabilities.useBuiltinCatalog.set(ext.libraryCapabilities.useBuiltinCatalog)
            task.libraryCapabilities.policyFile.set(ext.libraryCapabilities.policyFile)
            task.libraryCapabilities.overrideSpecs.set(ext.libraryCapabilities.overrideSpecs)
            task.assertVendor.set(ext.assertVendor)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.outputDir.set(ext.outputDir)
        }

        target.tasks.register("sealSbob", SealSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Seals a Spring Boot 4 AOT Fat JAR with META-INF/sbob/ and archive-only spring.properties."
            task.inputJar.set(ext.inputJar)
            task.packagingLayout.set(ext.packagingLayout)
            task.containerJarPath.set(ext.containerJarPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.libraryCapabilities.useBuiltinCatalog.set(ext.libraryCapabilities.useBuiltinCatalog)
            task.libraryCapabilities.policyFile.set(ext.libraryCapabilities.policyFile)
            task.libraryCapabilities.overrideSpecs.set(ext.libraryCapabilities.overrideSpecs)
            task.assertVendor.set(ext.assertVendor)
            task.embedSpringAotProperty.set(ext.embedSpringAotProperty)
            task.strictLibraryClassLoading.set(ext.strictLibraryClassLoading)
            task.referenceDateUtc.set(ext.referenceDateUtc)
            task.sealedOutputJar.set(ext.sealedOutputJar)
        }

        target.tasks.register("generateGraalvmSbob", GenerateGraalvmSbobTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Generates GraalVM Path A SBoB artifacts and foreign FFM metadata."
            task.classesDirs.from(ext.classesDirs)
            task.dependencyJars.from(ext.dependencyJars)
            task.startClass.set(ext.startClass)
            task.springBootVersion.set(ext.springBootVersion)
            task.nativeBinaryPath.set(ext.nativeBinaryPath)
            task.profileName.set(ext.profileName)
            task.waiversFile.set(ext.waiversFile)
            task.metadataRepos.from(ext.metadataRepos)
            task.libraryCapabilities.useBuiltinCatalog.set(ext.libraryCapabilities.useBuiltinCatalog)
            task.libraryCapabilities.policyFile.set(ext.libraryCapabilities.policyFile)
            task.libraryCapabilities.overrideSpecs.set(ext.libraryCapabilities.overrideSpecs)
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
            task.outputBinary.set(ext.sealedNativeBinary)
            task.detachedSealFile.set(ext.detachedNativeSeal)
        }

        target.tasks.register("printJlinkCommand", PrintJlinkCommandTask::class.java) { task ->
            task.group = TASK_GROUP
            task.description = "Prints and records the stripped jlink module closure command from sbob-jvm.yaml."
            task.sbobJvmFile.set(ext.outputDir.file(SbobSealManifest.PATH_JVM_YAML))
            task.jlinkOutputDir.set(ext.jlinkOutputDir)
            task.jlinkCommandFile.set(ext.jlinkCommandFile)
        }
    }

    private companion object {
        const val TASK_GROUP = "verification"
    }
}
