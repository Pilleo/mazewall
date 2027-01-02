package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.MapProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

data class PackageSourceEntry(
    val relativePath: String,
    val content: String,
)

object PackageTopologyPolicy {
    val PUBLISHED_MODULE_ROOTS: Map<String, List<String>> =
        linkedMapOf(
            ":platform" to listOf("platform/src/main/kotlin", "platform/src/main/java"),
            ":enforcer" to listOf("enforcer/src/main/kotlin", "enforcer/src/main/java"),
            ":profiler" to listOf("profiler/src/main/kotlin", "profiler/src/main/java"),
            ":kernelhound" to listOf("kernelhound/src/main/kotlin", "kernelhound/src/main/java"),
            ":kernelhound-sbob" to listOf("kernelhound-sbob/src/main/kotlin", "kernelhound-sbob/src/main/java"),
            ":kernelhound-portals" to listOf("kernelhound-portals/src/main/kotlin", "kernelhound-portals/src/main/java"),
            ":portals:runtime" to listOf("portals/runtime/src/main/kotlin", "portals/runtime/src/main/java"),
            ":portals:codegen" to listOf("portals/codegen/src/main/kotlin", "portals/codegen/src/main/java"),
            ":portals:worker" to listOf("portals/worker/src/main/kotlin", "portals/worker/src/main/java"),
            ":portals:processor" to listOf("portals/processor/src/main/java"),
            ":portals:testing" to listOf("portals/testing/src/main/kotlin", "portals/testing/src/main/java"),
            ":sbob:annotations" to listOf("sbob/annotations/src/main/java"),
            ":sbob:schema" to listOf("sbob/schema/src/main/kotlin", "sbob/schema/src/main/java"),
            ":sbob:core" to listOf("sbob/core/src/main/kotlin", "sbob/core/src/main/java"),
            ":sbob:graalvm-feature" to listOf("sbob/graalvm-feature/src/main/kotlin", "sbob/graalvm-feature/src/main/java"),
            ":sbob:cli" to listOf("sbob/cli/src/main/kotlin", "sbob/cli/src/main/java"),
            ":sbob:gradle-plugin" to listOf("sbob/gradle-plugin/src/main/kotlin", "sbob/gradle-plugin/src/main/java"),
            ":sbob:maven-plugin" to listOf("sbob/maven-plugin/src/main/java"),
            ":sbob:runtime" to listOf("sbob/runtime/src/main/kotlin", "sbob/runtime/src/main/java"),
            ":sbob:agent" to listOf("sbob/agent/src/main/kotlin", "sbob/agent/src/main/java"),
            ":sbob:spring-boot" to listOf("sbob/spring-boot/src/main/kotlin", "sbob/spring-boot/src/main/java"),
            ":sbob:adapters" to listOf("sbob/adapters/src/main/kotlin", "sbob/adapters/src/main/java"),
            ":sbob:micronaut" to listOf("sbob/micronaut/src/main/java"),
        )

    val RETIRED_PACKAGES =
        setOf(
            "dev.mazewall",
            "dev.mazewall.core",
            "dev.mazewall.enforcer",
            "dev.mazewall.enforcer.supervisor",
            "dev.mazewall.profiler",
            "dev.mazewall.profiler.engine",
            "dev.mazewall.profiler.attribution",
            "dev.mazewall.sbob",
        )

    val JAVA_KEYWORDS =
        setOf(
            "abstract",
            "assert",
            "boolean",
            "break",
            "byte",
            "case",
            "catch",
            "char",
            "class",
            "const",
            "continue",
            "default",
            "do",
            "double",
            "else",
            "enum",
            "extends",
            "final",
            "finally",
            "float",
            "for",
            "goto",
            "if",
            "implements",
            "import",
            "instanceof",
            "int",
            "interface",
            "long",
            "native",
            "new",
            "package",
            "private",
            "protected",
            "public",
            "return",
            "short",
            "static",
            "strictfp",
            "super",
            "switch",
            "synchronized",
            "this",
            "throw",
            "throws",
            "transient",
            "try",
            "void",
            "volatile",
            "while",
            "true",
            "false",
            "null",
            "_",
        )

    private val PACKAGE_PATTERN = Regex("(?m)^package\\s+([A-Za-z0-9_.]+)\\s*;?\\s*$")

    fun findViolations(sourcesByModule: Map<String, List<PackageSourceEntry>>): List<String> {
        val packageOwners = linkedMapOf<String, LinkedHashSet<String>>()
        val violations = mutableListOf<String>()
        for ((modulePath, entries) in sourcesByModule) {
            for (entry in entries) {
                val packageName =
                    PACKAGE_PATTERN.find(entry.content)?.groupValues?.get(1)
                        ?: continue
                if (packageName in RETIRED_PACKAGES) {
                    violations += "${entry.relativePath} declares retired package $packageName"
                }
                val badSegments = packageName.split('.').filter(JAVA_KEYWORDS::contains)
                if (badSegments.isNotEmpty()) {
                    violations += "${entry.relativePath} declares package '$packageName' containing Java keyword(s): $badSegments"
                }
                packageOwners.getOrPut(packageName) { linkedSetOf() }.add(modulePath)
            }
        }
        for ((pkg, owners) in packageOwners) {
            if (owners.size > 1) {
                violations += "Split package '$pkg' across published modules ${owners.sorted()}"
            }
        }
        return violations
    }

    fun scanRepository(
        repositoryRoot: Path,
        moduleRelativeRoots: Map<String, List<String>> = PUBLISHED_MODULE_ROOTS,
    ): List<String> {
        val sourcesByModule = linkedMapOf<String, List<PackageSourceEntry>>()
        for ((modulePath, roots) in moduleRelativeRoots) {
            val moduleEntries = mutableListOf<PackageSourceEntry>()
            for (rootRel in roots) {
                val rootFile = repositoryRoot.resolve(rootRel).toFile()
                if (!rootFile.exists()) continue
                rootFile
                    .walkTopDown()
                    .filter { it.isFile && (it.extension == "kt" || it.extension == "java") && it.name != "module-info.java" }
                    .sortedBy { it.invariantSeparatorsPath }
                    .forEach { source ->
                        val rel = source
                            .toPath()
                            .toAbsolutePath()
                            .normalize()
                            .let { repositoryRoot.toAbsolutePath().normalize().relativize(it) }
                            .toString()
                            .replace(File.separatorChar, '/')
                        moduleEntries.add(PackageSourceEntry(rel, source.readText()))
                    }
            }
            sourcesByModule[modulePath] = moduleEntries
        }
        return findViolations(sourcesByModule)
    }
}

/** Rejects retired flat packages, split packages across published modules, and Java keyword segments. */
@CacheableTask
abstract class VerifyPackageTopology : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val productionSourceRoots: ConfigurableFileCollection

    @get:Input
    abstract val moduleRelativeRoots: MapProperty<String, List<String>>

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        val rootPath = repositoryRoot.get().asFile.toPath()
        val violations = PackageTopologyPolicy.scanRepository(rootPath, moduleRelativeRoots.get())
        check(violations.isEmpty()) {
            "Package topology violations:\n${violations.joinToString("\n")}"
        }
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}
