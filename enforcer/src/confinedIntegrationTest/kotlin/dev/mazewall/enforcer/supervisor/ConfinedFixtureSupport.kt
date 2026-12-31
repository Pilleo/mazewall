package dev.mazewall.enforcer.supervisor

import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

internal object ConfinedFixtureSupport {
    private val FORWARDED_PROPERTIES =
        listOf(
            "mazewall.confined.helper.classpath",
            "mazewall.confined.helper.childEffectsJar",
            "mazewall.confined.operation.jar",
            "mazewall.confined.digestCache",
        )

    private val cachedDigests: Map<Path, String> by lazy {
        val raw = System.getProperty("mazewall.confined.digestCache") ?: return@lazy emptyMap()
        val path = Path.of(raw)
        if (!Files.isRegularFile(path)) {
            return@lazy emptyMap()
        }
        Files
            .readAllLines(path)
            .mapNotNull { line ->
                val tab = line.indexOf('\t')
                if (tab <= 0) {
                    null
                } else {
                    Path.of(line.substring(0, tab)) to line.substring(tab + 1)
                }
            }.toMap()
    }

    fun prepareDigestCache(): Path {
        val cacheFile = Files.createTempFile("mazewall-confined-digests-", ".tsv")
        val immutablePaths = linkedSetOf<Path>()
        prebuiltHelperClasspath(includeChildEffects = true)?.let(immutablePaths::addAll)
        prebuiltOperationJar()?.let(immutablePaths::add)
        val modulesPath = Path.of(System.getProperty("java.home"), "lib/modules")
        if (Files.isRegularFile(modulesPath)) {
            immutablePaths.add(modulesPath.toRealPath())
        }
        Files.readAllLines(Path.of("/proc/self/maps")).forEach { row ->
            val fields = row.split(Regex(" +"), limit = 6)
            val mappedPath = fields.getOrNull(5) ?: return@forEach
            val perms = fields.getOrNull(1) ?: return@forEach
            val readOnlyShareable = perms.endsWith('p') || (perms.length >= 2 && perms[1] != 'w' && perms.endsWith('s'))
            if (mappedPath.startsWith('/') && !mappedPath.endsWith(" (deleted)") && readOnlyShareable) {
                val candidate = Path.of(mappedPath)
                if (Files.isRegularFile(candidate)) {
                    immutablePaths.add(candidate.toRealPath())
                }
            }
        }
        val lines = immutablePaths.map { path -> "$path\t${computeSha256(path)}" }
        Files.write(cacheFile, lines)
        System.setProperty("mazewall.confined.digestCache", cacheFile.toAbsolutePath().toString())
        return cacheFile
    }

    fun cleanupDigestCache(cacheFile: Path?) {
        System.clearProperty("mazewall.confined.digestCache")
        if (cacheFile != null) {
            Files.deleteIfExists(cacheFile)
        }
    }

    fun forwardedJvmArgs(): List<String> =
        FORWARDED_PROPERTIES.mapNotNull { key ->
            System.getProperty(key)?.let { value -> "-D$key=$value" }
        }

    fun runIsolatedMethod(
        className: String,
        methodName: String,
        vararg args: String,
    ) {
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            forwardedJvmArgs(),
            className,
            methodName,
            *args,
        )
    }

    fun prebuiltHelperClasspath(includeChildEffects: Boolean): List<Path>? {
        val raw = System.getProperty("mazewall.confined.helper.classpath") ?: return null
        val entries =
            raw
                .split(File.pathSeparator)
                .filter(String::isNotBlank)
                .map { Path.of(it).toRealPath() }
                .toMutableList()
        if (includeChildEffects) {
            val childEffects =
                System.getProperty("mazewall.confined.helper.childEffectsJar")
                    ?: error("Missing mazewall.confined.helper.childEffectsJar property")
            entries.add(Path.of(childEffects).toRealPath())
        }
        return entries
    }

    fun prebuiltOperationJar(): Path? = System.getProperty("mazewall.confined.operation.jar")?.let { Path.of(it).toRealPath() }

    fun digest(path: Path): String {
        val realPath = path.toRealPath()
        return cachedDigests[realPath] ?: computeSha256(realPath)
    }

    private fun computeSha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path).use { stream ->
            val buffer = ByteArray(65536)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
