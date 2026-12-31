package dev.mazewall.build

import org.gradle.api.Project
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.gradle.api.attributes.LibraryElements
import org.gradle.api.provider.ValueSource
import org.gradle.api.provider.ValueSourceParameters
import org.jetbrains.kotlin.gradle.dsl.KotlinJvmProjectExtension
import org.jetbrains.kotlin.gradle.tasks.BaseKotlinCompile
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

/** Parses Linux `CapEff` from `/proc/self/status` and checks bit 40 (`CAP_CHECKPOINT_RESTORE`). */
internal fun parseCapCheckpointRestore(statusContent: String): Boolean {
    val capEffHex =
        statusContent
            .lineSequence()
            .firstOrNull { it.startsWith("CapEff:") }
            ?.substringAfter(':')
            ?.trim()
            ?: return false
    val capEff = capEffHex.toULongOrNull(16) ?: return false
    return (capEff and (1uL shl 40)) != 0uL
}

/** Value source probing whether the current JVM process has `CAP_CHECKPOINT_RESTORE` (bit 40). */
abstract class CapCheckpointRestoreValueSource : ValueSource<Boolean, ValueSourceParameters.None> {
    override fun obtain(): Boolean =
        try {
            parseCapCheckpointRestore(Files.readString(Path.of("/proc/self/status")))
        } catch (_: IOException) {
            false
        }
}

/** Grants internal Kotlin visibility across [friendProjectPaths] using packaged JAR artifacts. */
@Deprecated("Retired for active modules; retained only for opt-in :profiler-jvmti-ebpf.")
fun Project.grantFriendAccess(
    compilationNames: Set<String>,
    vararg friendProjectPaths: String,
) {
    require(path == ":profiler-jvmti-ebpf") {
        "Cross-module grantFriendAccess is retired for $path; use JPMS qualified exports and @MazewallInternal public APIs instead."
    }
    val targetProject = this
    val allowedFriends = friendProjectPaths.toSet()
    val jarElement = objects.named(LibraryElements::class.java, LibraryElements.JAR)
    extensions
        .getByType(KotlinJvmProjectExtension::class.java)
        .target
        .compilations
        .matching { it.name in compilationNames }
        .configureEach {
            val compileConfig = targetProject.configurations.getByName(compileDependencyConfigurationName)
            compileConfig.attributes.attribute(LibraryElements.LIBRARY_ELEMENTS_ATTRIBUTE, jarElement)
            val friendJars =
                compileConfig.incoming
                    .artifactView {
                        componentFilter { id ->
                            id is ProjectComponentIdentifier && id.projectPath in allowedFriends
                        }
                    }.files
            compileTaskProvider.configure {
                (this as BaseKotlinCompile).friendPaths.from(friendJars)
            }
        }
}

/** Resolves the effective kernel execution lane (`ALL`, `BASELINE`, or `CONFINED`). */
fun Project.resolveKernelLane(): String {
    val explicit = providers.gradleProperty("mazewallKernelLane").orNull
    if (explicit != null) {
        require(explicit in setOf("ALL", "BASELINE", "CONFINED")) {
            "Invalid mazewallKernelLane: $explicit"
        }
        return explicit
    }
    val isCi =
        providers.environmentVariable("CI").orNull.equals("true", ignoreCase = true) ||
            providers.environmentVariable("GITHUB_ACTIONS").orNull.equals("true", ignoreCase = true)
    if (isCi) return "ALL"
    val hasCap = providers.of(CapCheckpointRestoreValueSource::class.java) {}.get()
    return if (hasCap) "ALL" else "BASELINE"
}
