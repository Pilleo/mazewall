package dev.mazewall.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import java.nio.file.Files
import java.nio.file.Path

data class ApiSnapshotInput(
    val relativePath: String,
    val displayLabel: String,
    val content: String,
)

object SupportedApiSurfacePolicy {
    val PORTAL_ARTIFACTS = listOf("runtime", "codegen", "worker")

    val PORTAL_IMPLEMENTATION_PACKAGES =
        listOf(
            "dev/mazewall/ffi/",
            "dev/mazewall/seccomp/",
            "dev/mazewall/enforcer/engine/",
            "dev/mazewall/profiler/engine/",
            "dev/mazewall/portal/wire/",
            "dev/mazewall/portal/spi/",
            "dev/mazewall/portal/internal/",
            "java/lang/foreign/",
        )

    val SUPPORTED_PLATFORM_TYPES =
        setOf(
            "dev/mazewall/platform/MazewallException",
            "dev/mazewall/platform/NetworkEndpoint",
            "dev/mazewall/platform/function/ThrowingRunnable",
            "dev/mazewall/platform/lifecycle/Pid",
            "dev/mazewall/platform/lifecycle/SandboxedPath",
            "dev/mazewall/platform/lifecycle/Tid",
            "dev/mazewall/platform/syscall/Arch",
            "dev/mazewall/platform/syscall/SeccompAction",
            "dev/mazewall/platform/syscall/Syscall",
        )

    val PORTAL_RUNTIME_EXTRA_PLATFORM_TYPES = setOf("dev/mazewall/platform/process/JvmLaunchPreparation")

    const val PLATFORM_SNAPSHOT_RELATIVE_PATH = "platform/api/platform.api"
    const val PORTAL_RUNTIME_SNAPSHOT_RELATIVE_PATH = "portals/runtime/api/runtime.api"

    val PLATFORM_FORBIDDEN_SYMBOLS =
        listOf(
            "dev/mazewall/ffi/",
            "dev/mazewall/platform/engine/",
            "dev/mazewall/platform/native/",
            "dev/mazewall/seccomp/",
            "java/lang/foreign/",
        )

    val MODULE_FORBIDDEN_SYMBOLS: Map<String, List<String>> =
        linkedMapOf(
            "enforcer/api/enforcer.api" to
                listOf(
                    "dev/mazewall/enforcer/supervisor/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/landlock/",
                    "dev/mazewall/seccomp/",
                    "dev/mazewall/enforcer/engine/",
                    "dev/mazewall/sbob/",
                ),
            "profiler/api/profiler.api" to
                listOf(
                    "dev/mazewall/profiler/engine/",
                    "dev/mazewall/profiler/collector/",
                    "dev/mazewall/profiler/compiler/",
                    "dev/mazewall/profiler/iterative/",
                    "dev/mazewall/profiler/strace/",
                    "dev/mazewall/profiler/triage/",
                    "dev/mazewall/profiler/tierE/",
                    "dev/mazewall/profiler/ffi/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                ),
            "kernelhound/api/kernelhound.api" to
                listOf(
                    "dev/mazewall/kernelhound/internal/",
                    "dev/mazewall/kernelhound/ffi/",
                    "dev/mazewall/kernelhound/spi/",
                    "dev/mazewall/profiler/internal/",
                    "dev/mazewall/profiler/ffi/",
                    "dev/mazewall/portal/internal/",
                    "dev/mazewall/portal/spi/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "dev/mazewall/landlock/",
                    "java/lang/foreign/",
                ),
            "kernelhound-sbob/api/kernelhound-sbob.api" to
                listOf(
                    "dev/mazewall/kernelhound/internal/",
                    "dev/mazewall/kernelhound/ffi/",
                    "dev/mazewall/kernelhound/spi/",
                    "dev/mazewall/kernelhound/sbob/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "dev/mazewall/landlock/",
                    "java/lang/foreign/",
                ),
            "kernelhound-portals/api/kernelhound-portals.api" to
                listOf(
                    "dev/mazewall/kernelhound/internal/",
                    "dev/mazewall/kernelhound/ffi/",
                    "dev/mazewall/kernelhound/spi/",
                    "dev/mazewall/kernelhound/portals/internal/",
                    "dev/mazewall/portal/internal/",
                    "dev/mazewall/portal/spi/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "dev/mazewall/landlock/",
                    "java/lang/foreign/",
                ),
            "sbob/schema/api/schema.api" to
                listOf(
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "java/lang/foreign/",
                ),
            "sbob/core/api/core.api" to
                listOf(
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/graalvm-feature/api/graalvm-feature.api" to
                listOf(
                    "dev/mazewall/sbob/graalvm/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/cli/api/cli.api" to
                listOf(
                    "dev/mazewall/sbob/cli/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/gradle-plugin/api/gradle-plugin.api" to
                listOf(
                    "dev/mazewall/sbob/gradle/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/runtime/api/runtime.api" to
                listOf(
                    "dev/mazewall/sbob/runtime/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/agent/api/agent.api" to
                listOf(
                    "dev/mazewall/sbob/agent/internal/",
                    "dev/mazewall/sbob/runtime/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/spring-boot/api/spring-boot.api" to
                listOf(
                    "dev/mazewall/sbob/spring/internal/",
                    "dev/mazewall/sbob/agent/internal/",
                    "dev/mazewall/sbob/runtime/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
            "sbob/adapters/api/adapters.api" to
                listOf(
                    "dev/mazewall/sbob/adapters/internal/",
                    "dev/mazewall/sbob/core/internal/",
                    "dev/mazewall/sbob/schema/internal/",
                    "dev/mazewall/ffi/",
                    "dev/mazewall/seccomp/",
                    "java/lang/foreign/",
                ),
        ) + PORTAL_ARTIFACTS.associate { "portals/$it/api/$it.api" to PORTAL_IMPLEMENTATION_PACKAGES }

    private val PLATFORM_TYPE_PATTERN = Regex("""dev/mazewall/platform/[\w/$]+""")

    fun allowedPlatformTypesFor(snapshotRelativePath: String): Set<String> =
        if (snapshotRelativePath == PORTAL_RUNTIME_SNAPSHOT_RELATIVE_PATH) {
            SUPPORTED_PLATFORM_TYPES + PORTAL_RUNTIME_EXTRA_PLATFORM_TYPES
        } else {
            SUPPORTED_PLATFORM_TYPES
        }

    val UNIVERSAL_FORBIDDEN_SYMBOLS =
        listOf(
            "dev/mazewall/ffi/",
            "dev/mazewall/seccomp/",
            "java/lang/foreign/",
        )

    fun discoverModuleSnapshotRelativePaths(repositoryRoot: Path): List<String> =
        ArchitectureAtlasPolicy
            .discoverPublishedModules(repositoryRoot)
            .mapNotNull { it.apiSnapshotPath }
            .filterNot { it == PLATFORM_SNAPSHOT_RELATIVE_PATH }

    fun forbiddenSymbolsFor(
        snapshotRelativePath: String,
        discoveredPublishedSnapshots: Set<String> = emptySet(),
    ): List<String>? =
        MODULE_FORBIDDEN_SYMBOLS[snapshotRelativePath]
            ?: if (snapshotRelativePath in discoveredPublishedSnapshots) {
                UNIVERSAL_FORBIDDEN_SYMBOLS
            } else {
                null
            }

    fun findViolations(
        platformSnapshot: ApiSnapshotInput,
        moduleSnapshots: List<ApiSnapshotInput>,
        discoveredPublishedSnapshots: Set<String> = emptySet(),
    ): List<String> {
        val violations = mutableListOf<String>()
        for (snapshot in moduleSnapshots) {
            val forbiddenSymbols = forbiddenSymbolsFor(snapshot.relativePath, discoveredPublishedSnapshots)
            if (forbiddenSymbols == null) {
                violations.add("Unknown API snapshot '${snapshot.relativePath}' has no forbidden-symbol policy")
                continue
            }
            for (symbol in forbiddenSymbols) {
                if (symbol in snapshot.content) {
                    violations.add("${snapshot.displayLabel} exposes $symbol")
                }
            }
        }
        for (symbol in PLATFORM_FORBIDDEN_SYMBOLS) {
            if (symbol in platformSnapshot.content) {
                violations.add("${platformSnapshot.displayLabel} exposes $symbol")
            }
        }
        for (snapshot in moduleSnapshots) {
            val allowed = allowedPlatformTypesFor(snapshot.relativePath)
            PLATFORM_TYPE_PATTERN
                .findAll(snapshot.content)
                .map { it.value.substringBefore('$') }
                .distinct()
                .filterNot { it in allowed }
                .forEach { unsupported ->
                    violations.add("${snapshot.displayLabel} exposes unsupported platform type $unsupported")
                }
        }
        return violations
    }
}

/** Rejects implementation packages and unsupported platform types from published Kotlin ABI snapshots. */
@CacheableTask
abstract class VerifySupportedApiSurface : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val platformSnapshot: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val moduleSnapshots: ConfigurableFileCollection

    @get:Input
    abstract val moduleSnapshotRelativePaths: ListProperty<String>

    @get:Internal
    abstract val repositoryRoot: DirectoryProperty

    @get:OutputFile
    abstract val stampFile: RegularFileProperty

    @TaskAction
    fun verify() {
        val rootDir = repositoryRoot.get().asFile
        val trackedFiles = moduleSnapshots.files
        val platformFile = platformSnapshot.asFile.get()
        val platformInput =
            ApiSnapshotInput(
                relativePath = SupportedApiSurfacePolicy.PLATFORM_SNAPSHOT_RELATIVE_PATH,
                displayLabel = platformFile.path,
                content = platformFile.readText(),
            )
        val moduleInputs =
            moduleSnapshotRelativePaths.get().map { relPath ->
                val file = rootDir.resolve(relPath)
                check(file.isFile && file in trackedFiles) {
                    "Missing or untracked API snapshot file: ${file.path}"
                }
                ApiSnapshotInput(
                    relativePath = relPath,
                    displayLabel = file.path,
                    content = file.readText(),
                )
            }
        val discoveredSnapshots =
            SupportedApiSurfacePolicy
                .discoverModuleSnapshotRelativePaths(rootDir.toPath())
                .toSet()
        val violations = SupportedApiSurfacePolicy.findViolations(platformInput, moduleInputs, discoveredSnapshots)
        check(violations.isEmpty()) {
            "Published API contains implementation declarations:\n${violations.joinToString("\n")}"
        }
        val stamp = stampFile.asFile.get().toPath()
        Files.createDirectories(stamp.parent)
        Files.writeString(stamp, "ok\n")
    }
}
