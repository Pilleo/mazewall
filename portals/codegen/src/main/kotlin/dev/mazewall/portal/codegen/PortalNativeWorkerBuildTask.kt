// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.codegen

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.spi.PortalNativeImageElfCheck
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.provider.ProviderFactory
import org.gradle.api.provider.SetProperty
import org.gradle.api.tasks.Classpath
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import org.gradle.work.DisableCachingByDefault
import java.io.File
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.jar.JarFile
import javax.inject.Inject

/**
 * Gradle 9 Configuration-Cache-safe task that builds and attests a Path A GraalVM Native Image
 * portal worker binary and its `<binary>.sha256` sidecar.
 *
 * Pipeline:
 * 1. Extracts `META-INF/mazewall/native/portal_native_pthread_entry.c` from [workerClasspath]
 *    into the task's private [getTemporaryDir] (never `/tmp`).
 * 2. Compiles the pthread `__wrap_main` trampoline with hardened `gcc` flags.
 * 3. Invokes GraalVM `native-image` with all mandatory containment/W^X/linker flags.
 * 4. Runs build-time ELF64 `PT_INTERP`, `DT_NEEDED`, and `DT_RUNPATH` preflight via
 *    [PortalNativeImageElfCheck].
 * 5. Sets POSIX mode `0500` on the binary and `0400` on the sidecar BEFORE atomic publish via
 *    [GeneratedOutputPublisher], producing `<binary>.sha256` directly consumable by
 *    `PortalNativeImageSpec.fromDigestFile(...)`.
 */
@DisableCachingByDefault(
    because = "Compiles a host-specific GraalVM Native Image ELF binary using local gcc and native-image toolchains.",
)
public abstract class PortalNativeWorkerBuildTask : DefaultTask() {
    @get:Inject
    protected abstract val execOperations: ExecOperations

    @get:Inject
    protected abstract val providers: ProviderFactory

    /** Fully qualified name of the Path A `main(String[])` entrypoint class. */
    @get:Input
    public abstract val mainClassName: Property<String>

    /** Complete classpath for `native-image`, including compiled entrypoint, impl, and `portals-worker.jar`. */
    @get:Classpath
    public abstract val workerClasspath: ConfigurableFileCollection

    /** Extra ELF64 `DT_NEEDED` shared-library basenames allowed beyond the glibc baseline. */
    @get:Input
    public abstract val allowedDependencies: SetProperty<String>

    /** Extra GraalVM `native-image` CLI flags (e.g. `-Ob`). */
    @get:Input
    public abstract val extraNativeImageArgs: ListProperty<String>

    /** Extra native linker options passed via `-H:NativeLinkerOption=<opt>`. */
    @get:Input
    public abstract val nativeLinkerOptions: ListProperty<String>

    /** C compiler executable for compiling `portal_native_pthread_entry.c` (defaults to `gcc`). */
    @get:Input
    public abstract val cCompiler: Property<String>

    /** Optional explicit path to GraalVM `native-image` executable (auto-discovered when unset). */
    @get:Input
    @get:Optional
    public abstract val nativeImageExecutable: Property<String>

    /** Output native binary file (atomically published with POSIX mode `0500`). */
    @get:OutputFile
    public abstract val outputBinary: RegularFileProperty

    /** Output SHA-256 sidecar file directly consumable by `PortalNativeImageSpec.fromDigestFile`. */
    @get:OutputFile
    public abstract val digestFile: RegularFileProperty

    @TaskAction
    public fun buildNativeWorker(): Unit =
        executeBuild(
            exec = execOperations,
            envLookup = { key -> providers.environmentVariable(key).orNull },
            sysPropLookup = { key -> providers.systemProperty(key).orNull },
        )

    internal fun executeBuild(
        exec: ExecOperations,
        envLookup: (String) -> String? = { key -> providers.environmentVariable(key).orNull },
        sysPropLookup: (String) -> String? = { key -> providers.systemProperty(key).orNull },
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
    ) {
        val mainClass = validateMainClass(mainClassName.get())
        val compilerBin = validateExecutableName(cCompiler.getOrElse(DEFAULT_C_COMPILER), "cCompiler")
        val allowedDeps = validateAllowedDependencies(allowedDependencies.get())
        val extraArgs = validateExtraNativeImageArgs(extraNativeImageArgs.get())
        val linkerOpts = validateLinkerOptions(nativeLinkerOptions.get())
        val nativeImageBin = resolveNativeImageExecutable(envLookup, sysPropLookup)
        val cpFiles = workerClasspath.files.filter { it.exists() }.sortedBy { it.absolutePath }
        require(cpFiles.isNotEmpty()) { "PortalNativeWorkerBuildTask requires a non-empty workerClasspath" }

        val finalBinary = outputBinary
            .get()
            .asFile
            .toPath()
            .toAbsolutePath()
            .normalize()
        val finalDigest = digestFile
            .get()
            .asFile
            .toPath()
            .toAbsolutePath()
            .normalize()
        validateOutputDestinations(finalBinary, finalDigest)

        val tempParent = temporaryDir.toPath()
        Files.createDirectories(tempParent)
        val workRoot = Files.createTempDirectory(tempParent, "portal-native-build-")
        var stagedBinary: Path? = null
        var stagedDigest: Path? = null

        ResourceRetirement.runWithCleanup(
            action = {
                val trampolineSource = extractPthreadTrampoline(cpFiles, workRoot)
                val trampolineObject = compileTrampoline(exec, compilerBin, trampolineSource, workRoot)
                val builtBinary =
                    invokeNativeImage(
                        exec = exec,
                        nativeImageBin = nativeImageBin,
                        trampolineObject = trampolineObject,
                        linkerOpts = linkerOpts,
                        extraArgs = extraArgs,
                        cpFiles = cpFiles,
                        workRoot = workRoot,
                        binaryFileName = finalBinary.fileName.toString(),
                        mainClass = mainClass,
                    )
                val _ =
                    PortalNativeImageElfCheck.verifyBinaryElf(
                        elfFile = builtBinary,
                        extraAllowedDependencies = allowedDeps,
                        expectedMachine = expectedMachine,
                    )

                Files.createDirectories(finalBinary.parent)
                Files.createDirectories(finalDigest.parent)
                val binStage = Files.createTempFile(finalBinary.parent, ".portal-native-", ".staging")
                stagedBinary = binStage
                val sha256 = copyAndDigest(builtBinary, binStage)
                applyPosixPermissionsIfSupported(binStage, OWNER_EXEC_ONLY_PERMISSIONS)

                val digestStage = Files.createTempFile(finalDigest.parent, ".portal-native-sha-", ".staging")
                stagedDigest = digestStage
                Files.writeString(digestStage, "$sha256  ${finalBinary.fileName}\n")
                applyPosixPermissionsIfSupported(digestStage, OWNER_READ_ONLY_PERMISSIONS)

                GeneratedOutputPublisher.publish(listOf(binStage to finalBinary, digestStage to finalDigest))
            },
            cleanup = {
                attempt { stagedBinary?.let { Files.deleteIfExists(it) } }
                attempt { stagedDigest?.let { Files.deleteIfExists(it) } }
                attempt { deleteTreeRecursive(workRoot) }
            },
        )
    }

    private fun extractPthreadTrampoline(
        cpFiles: List<File>,
        workRoot: Path,
    ): Path {
        val target = workRoot.resolve("portal_native_pthread_entry.c")
        for (entry in cpFiles) {
            if (entry.isDirectory) {
                val candidate = entry.toPath().resolve(PTHREAD_ENTRY_RESOURCE)
                if (Files.isRegularFile(candidate, NOFOLLOW_LINKS)) {
                    Files.copy(candidate, target, StandardCopyOption.REPLACE_EXISTING)
                    return target
                }
            } else if (entry.isFile && entry.extension.equals("jar", ignoreCase = true)) {
                JarFile(entry).use { jar ->
                    val zipEntry = jar.getJarEntry(PTHREAD_ENTRY_RESOURCE) ?: return@use
                    jar.getInputStream(zipEntry).use { input ->
                        Files.copy(input, target, StandardCopyOption.REPLACE_EXISTING)
                    }
                    return target
                }
            }
        }
        throw GradleException(
            "Bundled $PTHREAD_ENTRY_RESOURCE not found on workerClasspath; " +
                "add dev.mazewall:portals-worker to the worker runtime classpath",
        )
    }

    private fun compileTrampoline(
        exec: ExecOperations,
        compilerBin: String,
        trampolineSource: Path,
        workRoot: Path,
    ): Path {
        val objFile = workRoot.resolve("portal_native_pthread_entry.o")
        exec.exec { spec ->
            spec.workingDir(workRoot.toFile())
            spec.commandLine(
                compilerBin,
                "-c",
                "-O2",
                "-fPIC",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fstack-protector-strong",
                trampolineSource.toAbsolutePath().toString(),
                "-o",
                objFile.toAbsolutePath().toString(),
            )
        }
        require(Files.isRegularFile(objFile, NOFOLLOW_LINKS)) {
            "C compiler '$compilerBin' did not produce trampoline object file: $objFile"
        }
        return objFile
    }

    private fun invokeNativeImage(
        exec: ExecOperations,
        nativeImageBin: String,
        trampolineObject: Path,
        linkerOpts: List<String>,
        extraArgs: List<String>,
        cpFiles: List<File>,
        workRoot: Path,
        binaryFileName: String,
        mainClass: String,
    ): Path {
        val builtBinary = workRoot.resolve(binaryFileName)
        val cpString = cpFiles.joinToString(File.pathSeparator) { it.absolutePath }
        val command =
            buildList {
                add(nativeImageBin)
                add("--enable-native-access=ALL-UNNAMED")
                add("-H:+UnlockExperimentalVMOptions")
                addAll(extraArgs)
                for (opt in linkerOpts) {
                    add("-H:NativeLinkerOption=$opt")
                }
                add("-H:-UseContainerSupport")
                add("-H:NativeLinkerOption=${trampolineObject.toAbsolutePath()}")
                add("-H:NativeLinkerOption=-Wl,--wrap=main")
                add("-H:NativeLinkerOption=-Wl,-z,noexecstack")
                add("-H:NativeLinkerOption=-lpthread")
                add("-cp")
                add(cpString)
                add("-o")
                add(builtBinary.toAbsolutePath().toString())
                add(mainClass)
            }
        exec.exec { spec ->
            spec.workingDir(workRoot.toFile())
            spec.commandLine(command)
        }
        require(Files.isRegularFile(builtBinary, NOFOLLOW_LINKS)) {
            "GraalVM native-image did not produce expected regular binary file: $builtBinary"
        }
        return builtBinary
    }

    private fun resolveNativeImageExecutable(
        envLookup: (String) -> String?,
        sysPropLookup: (String) -> String?,
    ): String {
        val explicit = nativeImageExecutable.orNull?.trim()?.takeIf { it.isNotEmpty() }
        if (explicit != null) {
            return validateExecutableName(explicit, "nativeImageExecutable")
        }
        val directCandidates =
            listOfNotNull(
                envLookup("GRAALVM_HOME")?.takeIf { it.isNotBlank() }?.let { "$it/bin/native-image" },
                envLookup("JAVA_HOME")?.takeIf { it.isNotBlank() }?.let { "$it/bin/native-image" },
                sysPropLookup("user.home")?.takeIf { it.isNotBlank() }?.let { "$it/.sdkman/candidates/java/current/bin/native-image" },
            )
        val pathCandidates =
            envLookup("PATH")
                ?.split(File.pathSeparator)
                ?.filter { it.isNotBlank() }
                ?.map { "$it/native-image" }
                .orEmpty()
        return (directCandidates + pathCandidates).firstOrNull { File(it).canExecute() }
            ?: throw GradleException(
                "GraalVM native-image executable not found; configure nativeImageExecutable or set " +
                    "GRAALVM_HOME, JAVA_HOME, or PATH to a GraalVM 25 installation",
            )
    }

    private fun validateMainClass(raw: String): String {
        val trimmed = raw.trim()
        PortalNativeWorkerNaming.validateQualifiedClassName(trimmed, "mainClassName")
        return trimmed
    }

    private fun validateExecutableName(
        raw: String,
        fieldName: String,
    ): String {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty() && '\u0000' !in trimmed) {
            "$fieldName must be a non-blank executable path without NUL bytes"
        }
        return trimmed
    }

    private fun validateAllowedDependencies(deps: Set<String>): Set<String> {
        for (dep in deps) {
            require(dep.isNotBlank() && '\u0000' !in dep && '/' !in dep && '\\' !in dep) {
                "Invalid DT_NEEDED allowlist entry in allowedDependencies: '$dep'"
            }
        }
        return java.util.Set.copyOf(deps)
    }

    private fun validateExtraNativeImageArgs(args: List<String>): List<String> {
        for (arg in args) {
            require(arg.isNotBlank() && '\u0000' !in arg) {
                "extraNativeImageArgs entries must be non-blank without NUL bytes"
            }
            val trimmed = arg.trim()
            val lower = trimmed.lowercase(Locale.ROOT)
            require(!trimmed.startsWith("@")) {
                "extraNativeImageArgs forbids response file arguments: '$arg'"
            }
            if (lower.startsWith(NATIVE_LINKER_OPTION_PREFIX)) {
                require('=' in trimmed) {
                    "extraNativeImageArgs forbids bare '-H:NativeLinkerOption'; use nativeLinkerOptions instead"
                }
                validateSingleLinkerOption(trimmed.substringAfter('='), "extraNativeImageArgs")
                continue
            }
            require(!isForbiddenExtraArg(lower)) {
                "extraNativeImageArgs forbids overriding task-managed flag: '$arg'"
            }
            require(!enablesExecStack(trimmed)) {
                "extraNativeImageArgs forbids enabling executable stack: '$arg'"
            }
        }
        return java.util.List.copyOf(args)
    }

    private fun validateLinkerOptions(options: List<String>): List<String> {
        for (opt in options) {
            validateSingleLinkerOption(opt, "nativeLinkerOptions")
        }
        return java.util.List.copyOf(options)
    }

    private fun validateSingleLinkerOption(
        opt: String,
        sourceLabel: String,
    ) {
        require(opt.isNotBlank() && '\u0000' !in opt) {
            "$sourceLabel entries must be non-blank without NUL bytes"
        }
        val trimmed = opt.trim()
        require(!trimmed.startsWith("@") && ",@" !in trimmed) {
            "$sourceLabel forbids linker response file arguments: '$opt'"
        }
        require(!enablesExecStack(trimmed)) {
            "$sourceLabel forbids enabling executable stack: '$opt'"
        }
    }

    private fun isForbiddenExtraArg(lower: String): Boolean =
        lower in FORBIDDEN_EXACT_EXTRA_ARGS ||
            FORBIDDEN_PREFIX_EXTRA_ARGS.any(lower::startsWith) ||
            "usecontainersupport" in lower

    private fun enablesExecStack(raw: String): Boolean = "execstack" in raw.lowercase(Locale.ROOT).replace("noexecstack", " ")

    private fun validateOutputDestinations(
        binaryPath: Path,
        digestPath: Path,
    ) {
        require(binaryPath != digestPath) {
            "outputBinary and digestFile must be distinct paths: $binaryPath"
        }
        for (destination in listOf(binaryPath, digestPath)) {
            require(!Files.exists(destination, NOFOLLOW_LINKS) || Files.isRegularFile(destination, NOFOLLOW_LINKS)) {
                "portal native worker output must be a regular non-symlink file: $destination"
            }
        }
    }

    private fun copyAndDigest(
        source: Path,
        destination: Path,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(source, NOFOLLOW_LINKS).use { input ->
            Files.newOutputStream(destination).use { output ->
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                    output.write(buffer, 0, read)
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun applyPosixPermissionsIfSupported(
        path: Path,
        permissions: Set<PosixFilePermission>,
    ) {
        if ("posix" in FileSystems.getDefault().supportedFileAttributeViews()) {
            Files.setPosixFilePermissions(path, permissions)
        }
    }

    private fun deleteTreeRecursive(path: Path) {
        if (Files.notExists(path, NOFOLLOW_LINKS)) return
        Files.walk(path).use { paths ->
            paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }

    internal companion object {
        internal const val PTHREAD_ENTRY_RESOURCE: String = "META-INF/mazewall/native/portal_native_pthread_entry.c"
        private const val DEFAULT_C_COMPILER: String = "gcc"
        private val OWNER_EXEC_ONLY_PERMISSIONS: Set<PosixFilePermission> =
            PosixFilePermissions.fromString("r-x------")
        private val OWNER_READ_ONLY_PERMISSIONS: Set<PosixFilePermission> =
            PosixFilePermissions.fromString("r--------")
        private const val NATIVE_LINKER_OPTION_PREFIX: String = "-h:nativelinkeroption"
        private val FORBIDDEN_EXACT_EXTRA_ARGS: Set<String> =
            setOf(
                "-cp",
                "-classpath",
                "--class-path",
                "-o",
                "-h:name",
                "-h:path",
                "-h:class",
                "-h:-unlockexperimentalvmoptions",
                "-h:±unlockexperimentalvmoptions",
                "-h:unlockexperimentalvmoptions=false",
            )
        private val FORBIDDEN_PREFIX_EXTRA_ARGS: List<String> =
            listOf(
                "-cp=",
                "-classpath=",
                "--class-path=",
                "-o=",
                "-h:name=",
                "-h:path=",
                "-h:class=",
            )
    }
}
