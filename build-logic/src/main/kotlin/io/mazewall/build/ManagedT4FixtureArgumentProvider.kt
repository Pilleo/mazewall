package io.mazewall.build

import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.process.CommandLineArgumentProvider
import java.io.File

/** Resolves managed T4 fixture JVM properties and classpath lazily for configuration-cache reuse. */
abstract class ManagedT4FixtureArgumentProvider : CommandLineArgumentProvider {
    @get:Classpath
    abstract val fixtureFiles: ConfigurableFileCollection

    @get:Classpath
    abstract val enforcerJar: RegularFileProperty

    @get:Classpath
    abstract val managedLayoutFixtureJar: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val runtimeFiles: ConfigurableFileCollection

    @get:Optional
    @get:Input
    abstract val expectedPath: Property<String>

    @get:Optional
    @get:Input
    abstract val agentPath: Property<String>

    @get:Optional
    @get:Input
    abstract val vmArgumentsPath: Property<String>

    @get:Optional
    @get:Input
    abstract val supportManifestPath: Property<String>

    @get:Optional
    @get:Input
    abstract val applicationRootPath: Property<String>

    override fun asArguments(): Iterable<String> {
        val expected = expectedPath.orNull ?: error("fixture expectation manifest required")
        val agent = agentPath.orNull ?: error("fixture agent path required")
        val vmArguments = vmArgumentsPath.orNull ?: error("fixture VM argument manifest required")

        val runtime = runtimeFiles.files

        fun dependency(pattern: Regex): String =
            runtime.singleOrNull { pattern.matches(it.name) }?.canonicalPath
                ?: error("Expected exactly one runtime dependency matching ${pattern.pattern}")

        val ordered =
            listOf(
                fixtureFiles.singleFile.canonicalPath,
                enforcerJar.get().asFile.canonicalPath,
                dependency(Regex("""^kotlin-stdlib-[0-9].*\.jar$""")),
                dependency(Regex("""^kotlinx-serialization-core-jvm-[0-9].*\.jar$""")),
                dependency(Regex("""^kotlinx-serialization-json-jvm-[0-9].*\.jar$""")),
                dependency(Regex("""^annotations-[0-9].*\.jar$""")),
                managedLayoutFixtureJar.get().asFile.canonicalPath,
            )

        return buildList {
            add("-Dmazewall.managed.t4.fixture.classpath=${ordered.joinToString(File.pathSeparator)}")
            add("-Dmazewall.managed.t4.fixture.expected=$expected")
            add("-Dmazewall.managed.t4.fixture.agent=$agent")
            add("-Dmazewall.managed.t4.fixture.vmArguments=$vmArguments")
            supportManifestPath.orNull?.let { add("-Dmazewall.managed.t4.fixture.supportManifest=$it") }
            applicationRootPath.orNull?.let { add("-Dmazewall.managed.t4.fixture.applicationRoot=$it") }
        }
    }
}
