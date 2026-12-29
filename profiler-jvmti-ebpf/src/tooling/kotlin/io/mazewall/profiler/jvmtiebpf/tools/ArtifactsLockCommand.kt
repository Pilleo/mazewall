@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.enforcer.api.execution.PinnedManifestEntry
import io.mazewall.profiler.compiler.ClassLookup
import io.mazewall.profiler.compiler.LiveCorridorClassIndex
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.PinnedJarSpec
import java.io.IOException
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.HexFormat

internal data class RoleJarSpec(
    val role: String,
    val path: Path,
)

internal data class ArtifactsLockCliRequest(
    val entrySpec: String,
    val readRoot: Path?,
    val liveDir: Path?,
    val moduleJars: List<RoleJarSpec>,
    val classJars: List<RoleJarSpec>,
    val outputPath: Path,
)

internal object ArtifactsLockCommand {
    private const val HASH_BUFFER_BYTES = 65_536
    private const val MAX_JAR_BYTES = 512L * 1024L * 1024L

    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
    ): Int {
        val request = parseArgs(args)
        val entry = LiveCorridorPlanExporter.parseCorridorEntry(request.entrySpec)
        val seenRoles = HashSet<String>()
        val seenRealPaths = HashSet<Path>()
        val moduleEntries = request.moduleJars.map { pinEntry(it, seenRoles, seenRealPaths) }
        val classEntries = request.classJars.map { pinEntry(it, seenRoles, seenRealPaths) }

        validateEntryExists(entry, classEntries)

        val manifest =
            PinnedArtifactsManifest(
                entry = entry,
                readRoot = request.readRoot?.normalize(),
                modulePath = moduleEntries,
                classPath = classEntries,
                liveDir = request.liveDir?.normalize(),
            )
        writeManifestAtomic(request.outputPath, manifest.toJson())
        stdout.println(
            "LOCKED PinnedArtifactsManifest out=${request.outputPath} " +
                "module_jars=${manifest.modulePath.size} class_jars=${manifest.classPath.size} " +
                "entry=${entry.owner}#${entry.name}${entry.descriptor}",
        )
        return 0
    }

    internal fun parseArgs(args: List<String>): ArtifactsLockCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val moduleJars = ArrayList<RoleJarSpec>()
        val classJars = ArrayList<RoleJarSpec>()
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--module-jar" -> {
                    require(index + 1 < args.size) { "missing value for --module-jar" }
                    moduleJars.add(parseRoleJar(flag, args[index + 1]))
                    index += 2
                }
                "--class-jar" -> {
                    require(index + 1 < args.size) { "missing value for --class-jar" }
                    classJars.add(parseRoleJar(flag, args[index + 1]))
                    index += 2
                }
                "--entry", "--read-root", "--live-dir", "--out" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate artifacts-lock option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown artifacts-lock option: $flag")
            }
        }
        val entry = requireNotNull(singleValues["--entry"]) { "artifacts-lock requires --entry" }
        val output = Path.of(requireNotNull(singleValues["--out"]) { "artifacts-lock requires --out" })
        require(output.isAbsolute) { "artifacts-lock --out path must be absolute: $output" }
        require(classJars.isNotEmpty()) { "artifacts-lock requires at least one --class-jar" }
        val readRoot =
            singleValues["--read-root"]?.let { raw ->
                val path = Path.of(raw)
                require(path.isAbsolute) { "artifacts-lock --read-root must be absolute: $path" }
                path
            }
        val liveDir =
            singleValues["--live-dir"]?.let { raw ->
                val path = Path.of(raw)
                require(path.isAbsolute) { "artifacts-lock --live-dir must be absolute: $path" }
                path
            }
        return ArtifactsLockCliRequest(
            entrySpec = entry,
            readRoot = readRoot,
            liveDir = liveDir,
            moduleJars = moduleJars,
            classJars = classJars,
            outputPath = output,
        )
    }

    private fun parseRoleJar(
        flag: String,
        raw: String,
    ): RoleJarSpec {
        val eq = raw.indexOf('=')
        require(eq > 0 && eq < raw.lastIndex) { "artifacts-lock $flag must be <role=abs-path>: $raw" }
        val role = raw.substring(0, eq)
        require(role.isNotBlank()) { "artifacts-lock $flag role must not be blank: $raw" }
        val path = Path.of(raw.substring(eq + 1))
        require(path.isAbsolute) { "artifacts-lock $flag path must be absolute: $path" }
        return RoleJarSpec(role = role, path = path)
    }

    private fun pinEntry(
        spec: RoleJarSpec,
        seenRoles: MutableSet<String>,
        seenRealPaths: MutableSet<Path>,
    ): PinnedManifestEntry {
        require(seenRoles.add(spec.role)) { "Duplicate artifacts-lock role: ${spec.role}" }
        val realPath =
            try {
                spec.path.toRealPath()
            } catch (missing: IOException) {
                throw IllegalArgumentException("Artifact JAR missing or unreadable for role '${spec.role}': ${spec.path}", missing)
            }
        require(Files.isRegularFile(realPath)) {
            "Artifact JAR must be a regular file for role '${spec.role}': $realPath"
        }
        require(seenRealPaths.add(realPath)) {
            "Duplicate artifacts-lock JAR path for role '${spec.role}': $realPath"
        }
        val sha = sha256BoundedFile(realPath, spec.role)
        return PinnedManifestEntry(role = spec.role, path = realPath, sha256 = sha)
    }

    private fun validateEntryExists(
        entry: LiveCorridorFrame,
        classEntries: List<PinnedManifestEntry>,
    ) {
        val specs = classEntries.map { PinnedJarSpec(label = it.role, jarPath = it.path, includeCanonicalPath = true) }
        LiveCorridorClassIndex(specs).use { index ->
            when (val lookup = index.lookup(entry.owner)) {
                is ClassLookup.Missing ->
                    throw IllegalArgumentException(
                        "Entry class '${entry.owner}' not found in pinned class_path JARs or java.base",
                    )
                is ClassLookup.Ambiguous ->
                    throw IllegalArgumentException(
                        "Entry class '${entry.owner}' is ambiguous across pinned class_path JARs: ${lookup.reason}",
                    )
                is ClassLookup.Found -> {
                    val found = lookup.info.methods.any { it.name == entry.name && it.descriptor == entry.descriptor }
                    require(found) {
                        "Entry method '${entry.owner}#${entry.name}${entry.descriptor}' not found in class '${entry.owner}'"
                    }
                }
            }
        }
    }

    private fun sha256BoundedFile(
        path: Path,
        role: String,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        Files.newInputStream(path).use { input ->
            val buffer = ByteArray(HASH_BUFFER_BYTES)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                total += read
                require(total <= MAX_JAR_BYTES) {
                    "Artifact JAR for role '$role' exceeds max size ($MAX_JAR_BYTES bytes): $path"
                }
                digest.update(buffer, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    private fun writeManifestAtomic(
        output: Path,
        json: String,
    ) {
        require(output.isAbsolute) { "artifacts-lock --out path must be absolute: $output" }
        require(!Files.exists(output)) { "artifacts-lock output already exists: $output" }
        val parent = requireNotNull(output.parent) { "artifacts-lock output must have a parent directory: $output" }
        require(Files.isDirectory(parent)) { "artifacts-lock output directory must exist: $parent" }
        val temporary = Files.createTempFile(parent, ".pinned-artifacts-", ".json")
        var moved = false
        try {
            Files.writeString(temporary, json)
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE)
            moved = true
        } finally {
            if (!moved) Files.deleteIfExists(temporary)
        }
    }
}
