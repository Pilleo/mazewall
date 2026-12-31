package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.gradle.internal.GradleTaskIoSupport
import dev.mazewall.sbob.schema.JvmEffect
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Gradle DSL configuration for coordinate-matched library capability summaries (`sbob.libraryCapabilities { ... }`).
 */
public abstract class LibraryCapabilitiesSpec {
    @get:Input
    public abstract val useBuiltinCatalog: Property<Boolean>

    @get:Optional
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    public abstract val policyFile: RegularFileProperty

    @get:Input
    public abstract val overrideSpecs: ListProperty<String>

    /** Widens both startup and steady-state capability caps for [module] (`groupId:artifactId` or `groupId:*`). */
    public fun allow(
        module: String,
        vararg effects: JvmEffect,
    ) {
        GradleTaskIoSupport.validateModuleSpec(module)
        overrideSpecs.add("ALLOW|$module|${effects.joinToString(",") { it.name }}")
    }

    /** Widens only the startup (Phase A) capability cap for [module] (`groupId:artifactId` or `groupId:*`). */
    public fun allowStartupOnly(
        module: String,
        vararg effects: JvmEffect,
    ) {
        GradleTaskIoSupport.validateModuleSpec(module)
        overrideSpecs.add("ALLOW_STARTUP|$module|${effects.joinToString(",") { it.name }}")
    }

    /** Disables summary capping for [module], falling back to raw bytecode effect analysis. */
    public fun disable(module: String) {
        GradleTaskIoSupport.validateModuleSpec(module)
        overrideSpecs.add("DISABLE|$module|")
    }
}
