package io.mazewall.sbob.gradle

import io.mazewall.sbob.schema.PackagingLayout
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Gradle extension configuring offline SBoB generation, Fat JAR sealing, GraalVM Path A emission,
 * and minimal `jlink` image calculation (`sbob { ... }`).
 */
public interface SbobExtension {
    public val inputJar: RegularFileProperty
    public val sealedOutputJar: RegularFileProperty
    public val outputDir: DirectoryProperty
    public val packagingLayout: Property<PackagingLayout>
    public val containerJarPath: Property<String>
    public val nativeBinaryPath: Property<String>
    public val profileName: Property<String>
    public val startClass: Property<String>
    public val springBootVersion: Property<String>
    public val waiversFile: RegularFileProperty
    public val assertVendor: Property<Boolean>
    public val embedSpringAotProperty: Property<Boolean>
    public val strictLibraryClassLoading: Property<Boolean>
    public val referenceDateUtc: Property<String>
    public val jlinkOutputDir: Property<String>
    public val jlinkCommandFile: RegularFileProperty
    public val classesDirs: ConfigurableFileCollection
    public val dependencyJars: ConfigurableFileCollection
    public val metadataRepos: ConfigurableFileCollection
    public val inputNativeBinary: RegularFileProperty
    public val sealedNativeBinary: RegularFileProperty
    public val detachedNativeSeal: RegularFileProperty
    public val nativeSealDetached: Property<Boolean>
    public val objcopyExecutable: Property<String>
}
