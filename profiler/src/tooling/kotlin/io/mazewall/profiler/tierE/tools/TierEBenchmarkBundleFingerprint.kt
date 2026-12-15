package io.mazewall.profiler.tierE.tools

import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

/** Current byte/permission identity; historical v2 identities remain bound to pinned replay. */
public object TierEBenchmarkBundleFingerprint {
    internal const val SOURCE_PATHS_ENV: String = "MAZEWALL_TIER_E_SOURCE_PATHS_FILE"

    private val scope = listOf(
        "gradle",
        "build-logic",
        "enforcer",
        "platform",
        "profiler",
        "gradlew",
        "gradlew.bat",
        "build.gradle.kts",
        "settings.gradle.kts",
        "gradle.properties",
    )

    public fun listScopedPaths(repository: Path): List<String> {
        require(command(repository, "git", "rev-parse", "--is-inside-work-tree").trim() == "true") {
            "Bundle source is not a Git checkout"
        }
        val tracked = command(repository, "git", "ls-files", "-z", "--cached", "--", *scope.toTypedArray())
            .split('\u0000')
            .filter(String::isNotBlank)
        val others = command(repository, "git", "ls-files", "-z", "--others", "--exclude-standard", "--", *scope.take(5).toTypedArray())
            .split('\u0000')
            .filter(String::isNotBlank)
        return (tracked + others).distinct().sorted()
    }

    public fun read(
        repository: Path,
        usdt: Boolean,
        nativeBuildType: String,
    ): String {
        val pathsFile = System.getenv(SOURCE_PATHS_ENV)?.takeIf(String::isNotBlank)?.let(Path::of)
        val paths = if (pathsFile != null) {
            loadScopedPathsFile(pathsFile)
        } else {
            listScopedPaths(repository)
        }
        return readWithPaths(repository, paths, usdt, nativeBuildType)
    }

    internal fun readWithPaths(
        repository: Path,
        paths: List<String>,
        usdt: Boolean,
        nativeBuildType: String,
    ): String {
        require(nativeBuildType.matches(Regex("[A-Za-z0-9_]+"))) { "Invalid native build type" }
        val validatedPaths = validateScopedPaths(paths)
        val input = ByteArrayOutputStream()

        fun write(text: String) = input.write(text.toByteArray(Charsets.UTF_8))
        write("tier-e-benchmark-bundle-v3\u0000usdt=$usdt\u0000native_build_type=$nativeBuildType\u0000")
        write("cmake=${command(repository, "cmake", "--version").lineSequence().first()}\u0000")
        write("compiler=${command(repository, "c++", "--version").lineSequence().first()}\u0000")
        write("java=${command(repository, "java", "-version").lineSequence().first()}\u0000")
        for (path in validatedPaths) {
            write("path=$path\u0000")
            val resolved = repository.resolve(path)
            if (Files.exists(resolved, NOFOLLOW_LINKS)) {
                val permissions = Files
                    .getPosixFilePermissions(resolved, NOFOLLOW_LINKS)
                    .map { it.name }
                    .sorted()
                    .joinToString(",")
                write("permissions=$permissions\u0000")
                write(command(repository, "sha256sum", path))
            } else {
                write("MISSING  $path\n")
            }
        }
        return MessageDigest
            .getInstance("SHA-256")
            .digest(input.toByteArray())
            .joinToString("") { "%02x".format(Locale.ROOT, it) }
    }

    internal fun loadScopedPathsFile(pathsFile: Path): List<String> {
        require(Files.isRegularFile(pathsFile, NOFOLLOW_LINKS)) { "Missing source path manifest: $pathsFile" }
        val raw = Files.readAllBytes(pathsFile)
        if (raw.isEmpty()) return emptyList()
        val decoded = raw.toString(Charsets.UTF_8)
        val entries = decoded.split('\u0000')
        require(entries.last().isEmpty()) { "Source path manifest is not NUL-terminated" }
        return validateScopedPaths(entries.dropLast(1))
    }

    private fun validateScopedPaths(paths: List<String>): List<String> =
        paths
            .map { path ->
                require(path.isNotEmpty() && !path.startsWith('/') && '\u0000' !in path) {
                    "Invalid scoped source path: $path"
                }
                val parsed = Path.of(path)
                require(!parsed.isAbsolute && parsed.none { (it.toString() == "..") || (it.toString() == ".") }) {
                    "Scoped source path escapes workspace: $path"
                }
                require((path in scope) || scope.take(5).any { dir -> path.startsWith("$dir/") }) {
                    "Source path is outside benchmark fingerprint scope: $path"
                }
                path
            }.distinct()
            .sorted()

    private fun command(
        repository: Path,
        vararg args: String,
    ): String {
        val process = ProcessBuilder(*args)
            .directory(repository.toFile())
            .redirectErrorStream(true)
            .apply {
                environment()["GIT_MASTER"] = "1"
            }.start()
        val text = process.inputStream.bufferedReader().use { it.readText() }
        check(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0) {
            "Bundle fingerprint command failed: ${args.first()}"
        }
        return text
    }
}
