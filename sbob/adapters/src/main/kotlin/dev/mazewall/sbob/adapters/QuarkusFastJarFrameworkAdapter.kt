package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.FrameworkContribution
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thin `ServiceLoader` adapter for Quarkus fast-jar / uber-jar applications driven strictly by
 * build-time Gizmo/Arc generated runner metadata (`io.quarkus.runner.*`, `*_Bean`, `*_ClientProxy`).
 */
public class QuarkusFastJarFrameworkAdapter : SbobFrameworkAdapter {
    override val id: String = "quarkus-fast-jar"
    override val priority: Int = ADAPTER_PRIORITY

    override fun matches(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): Boolean {
        val mainClass = universe.mainAttributes["Main-Class"]?.trim()
        return mainClass in QUARKUS_MAIN_CLASSES ||
            universe.findClassBytes(GENERATED_MAIN_INTERNAL) != null ||
            universe.findClassBytes(APPLICATION_IMPL_INTERNAL) != null ||
            universe.readResource(QUARKUS_APP_DAT) != null ||
            universe.readResource(QUARKUS_APP_DEPS) != null
    }

    override fun extract(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): FrameworkContribution {
        val entryInternal = resolveEntryInternal(universe, options)
        val generatedRoots =
            (universe.appClassNames + universe.libraryClassNames)
                .filterTo(sortedSetOf()) { name ->
                    name.startsWith(RUNNER_PREFIX) || isQuarkusGizmoGenerated(name)
                }
        val launcherMain =
            universe.mainAttributes["Main-Class"]?.trim()?.takeIf(String::isNotEmpty)
                ?: entryInternal.replace('/', '.')
        val launcherInternal = launcherMain.replace('.', '/')
        val bootstrapRunnerClasses =
            (universe.appClassNames + universe.libraryClassNames + universe.loaderClassNames)
                .filterTo(sortedSetOf()) { name ->
                    name.startsWith(BOOTSTRAP_RUNNER_PREFIX) || name == launcherInternal
                }
        val phaseARoots = (generatedRoots + bootstrapRunnerClasses).toSortedSet()
        val extraEffects =
            if (QuarkusLoggingConfigAnalyzer.writesLogFile(universe)) {
                setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            } else {
                emptySet()
            }
        return FrameworkContribution(
            entryClassInternal = entryInternal,
            launcherMainClass = launcherMain,
            defaultProfileName = "quarkus-app",
            frameworkMetadata =
                mapOf(
                    "framework" to "quarkus",
                    "wiringModel" to "gizmo-build-time",
                ),
            phaseARootClasses = phaseARoots,
            phaseAInstantiatedClasses = phaseARoots,
            additionalEffects = extraEffects,
            exemptReflectiveBootstrapOwners = EXEMPT_BOOTSTRAP_OWNERS,
            syntheticGlueClasses = generatedRoots,
        )
    }

    override fun isFrameworkGeneratedAppClass(
        internalName: String,
        classfileMajor: Int,
        classBytes: ByteArray,
    ): Boolean =
        internalName.startsWith(RUNNER_PREFIX) ||
            internalName.startsWith(BOOTSTRAP_RUNNER_PREFIX) ||
            isQuarkusGizmoGenerated(internalName)

    private fun resolveEntryInternal(
        universe: ClasspathUniverse,
        options: GeneratorOptions,
    ): String {
        val explicit =
            options.entryClass
                ?.trim()
                ?.replace('.', '/')
                ?.trim('/')
                ?.takeIf(String::isNotEmpty)
        val candidate =
            when {
                explicit != null -> explicit
                universe.findClassBytes(GENERATED_MAIN_INTERNAL) != null -> GENERATED_MAIN_INTERNAL
                else ->
                    universe.mainAttributes["Main-Class"]
                        ?.trim()
                        ?.takeIf(String::isNotEmpty)
                        ?.replace('.', '/')
            }
        if (candidate == null || universe.findClassBytes(candidate) == null) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Quarkus archive is missing entrypoint class bytecode (${candidate ?: "none"})",
            )
        }
        return candidate
    }

    private fun isQuarkusGizmoGenerated(internalName: String): Boolean = GIZMO_CLASS_PATTERNS.any { pattern -> pattern.matches(internalName) }

    private companion object {
        const val ADAPTER_PRIORITY = 90
        const val RUNNER_PREFIX = "io/quarkus/runner/"
        const val BOOTSTRAP_RUNNER_PREFIX = "io/quarkus/bootstrap/"
        const val GENERATED_MAIN_INTERNAL = "io/quarkus/runner/GeneratedMain"
        const val APPLICATION_IMPL_INTERNAL = "io/quarkus/runner/ApplicationImpl"
        const val QUARKUS_ENTRY_POINT_INTERNAL = "io/quarkus/bootstrap/runner/QuarkusEntryPoint"
        const val AOT_QUARKUS_ENTRY_POINT_INTERNAL = "io/quarkus/bootstrap/runner/AotQuarkusEntryPoint"
        const val RUNNER_CLASS_LOADER_INTERNAL = "io/quarkus/bootstrap/runner/RunnerClassLoader"
        const val AOT_RUNNER_CLASS_LOADER_INTERNAL = "io/quarkus/bootstrap/runner/AotRunnerClassLoader"
        const val QUARKUS_APP_DAT = "quarkus/quarkus-application.dat"
        const val QUARKUS_APP_DEPS = "quarkus-app-dependencies.txt"

        // Verified via javap on quarkus-bootstrap-runner-3.40.2.1: SerializedApplication makes zero reflective loader/lookup calls.
        // SmallRyeConfigBuilder and ArcContainerImpl are omitted so general-purpose config/container lookups are not globally exempted.
        val EXEMPT_BOOTSTRAP_OWNERS =
            setOf(
                APPLICATION_IMPL_INTERNAL,
                QUARKUS_ENTRY_POINT_INTERNAL,
                AOT_QUARKUS_ENTRY_POINT_INTERNAL,
                RUNNER_CLASS_LOADER_INTERNAL,
                AOT_RUNNER_CLASS_LOADER_INTERNAL,
            )
        val QUARKUS_MAIN_CLASSES =
            setOf(
                "io.quarkus.bootstrap.runner.QuarkusEntryPoint",
                "io.quarkus.bootstrap.runner.AotQuarkusEntryPoint",
                "io.quarkus.runner.GeneratedMain",
            )
        val GIZMO_CLASS_PATTERNS =
            listOf(
                Regex("^(?:.*/)?[^/]+_(?:Bean|ClientProxy|SubClass|AutoProxy|Synthetic_Bean|SubResources)$"),
                Regex("^(?:.*/)?[^/]+_(?:Observer|ProducerMethod|ProducerField|Route)_[^/]+_[0-9a-f]{8,}$"),
                Regex("^(?:.*/)?[^/]+\\\$\\\$QuarkusImpl$"),
                Regex("^(?:.*/)?[^/]+\\\$quarkusrest(?:invoker|subresource)?\\\$[^/]+_[0-9a-f]{8,}$"),
            )
    }
}
