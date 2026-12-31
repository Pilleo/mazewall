// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi

import java.io.IOException
import java.lang.module.FindException
import java.lang.module.InvalidModuleDescriptorException
import java.lang.module.ModuleDescriptor
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.util.zip.ZipFile

/**
 * Trusted Mazewall/Kotlin JPMS module verification, partial-Shade uber-JAR detection,
 * pure ZIP/filesystem resource probes, and policy-aware path resolution.
 */
internal object PortalClasspathModules {
    const val WORKER_MODULE: String = "dev.mazewall.portal.worker"
    private const val PLATFORM_MODULE: String = "dev.mazewall.platform"
    private const val ENFORCER_MODULE: String = "dev.mazewall.enforcer"
    private const val RUNTIME_MODULE: String = "dev.mazewall.portal.runtime"
    private const val KOTLIN_STDLIB_MODULE: String = "kotlin.stdlib"
    private const val MULTI_RELEASE_VERSIONS_PREFIX: String = "META-INF/versions/"
    private const val MIN_JPMS_RELEASE: Int = 9
    private const val MAX_FOREIGN_PACKAGES_REPORTED: Int = 6
    private const val MAX_ZIP_CLASS_SCAN_ENTRIES: Int = 65_536

    private val ALLOWED_MODULE_PREFIXES: Map<String, List<String>> =
        mapOf(
            PLATFORM_MODULE to listOf("dev.mazewall.platform", "dev.mazewall.ffi"),
            ENFORCER_MODULE to listOf("dev.mazewall.enforcer", "dev.mazewall.ffi.enforcer", "dev.mazewall.ffi.supervisor", "dev.mazewall.landlock", "dev.mazewall.seccomp"),
            RUNTIME_MODULE to listOf("dev.mazewall.portal"),
            WORKER_MODULE to listOf("dev.mazewall.portal.worker"),
            KOTLIN_STDLIB_MODULE to listOf("kotlin", "org.intellij.lang.annotations", "org.jetbrains.annotations"),
        )

    private val EXCLUDED_MODULE_PREFIXES: Map<String, List<String>> =
        mapOf(
            PLATFORM_MODULE to listOf("dev.mazewall.ffi.enforcer", "dev.mazewall.ffi.supervisor"),
            RUNTIME_MODULE to listOf("dev.mazewall.portal.worker"),
        )

    val REQUIRED_MODULES: Set<String> =
        setOf(
            PLATFORM_MODULE,
            ENFORCER_MODULE,
            RUNTIME_MODULE,
            WORKER_MODULE,
            KOTLIN_STDLIB_MODULE,
        )

    private val MERGED_RUNTIME_MARKERS: Map<String, String> =
        linkedMapOf(
            "dev/mazewall/portal/Portals.class" to RUNTIME_MODULE,
            "dev/mazewall/platform/engine/NativeEngine.class" to PLATFORM_MODULE,
            "dev/mazewall/enforcer/api/ProcessLockdown.class" to ENFORCER_MODULE,
            "dev/mazewall/portal/worker/PortalWorkerMain.class" to WORKER_MODULE,
        )

    fun readExplicitModuleDescriptor(entry: Path): ModuleDescriptor? {
        if (!Files.isRegularFile(entry, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(entry)) return null
        return try {
            ModuleFinder
                .of(entry)
                .findAll()
                .singleOrNull()
                ?.descriptor()
                ?.takeUnless { it.isAutomatic }
        } catch (_: FindException) {
            null
        }
    }

    fun readExplicitModuleName(entry: Path): String? = readExplicitModuleDescriptor(entry)?.name()

    fun readTrustedModuleName(entry: Path): String? {
        val descriptor = readExplicitModuleDescriptor(entry)
        val moduleName = descriptor?.name()?.takeIf { it in REQUIRED_MODULES }
        return if (moduleName != null && findForeignPackagesForTrustedModule(entry, moduleName, descriptor).isEmpty()) {
            moduleName
        } else {
            null
        }
    }

    fun rejectIfMergedUberJar(jarPath: Path) {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(jarPath)) return
        val matched = findMergedRuntimeMarkers(jarPath)
        val descriptor = readExplicitModuleDescriptor(jarPath)
        val claimedModule = descriptor?.name()?.takeIf { it in REQUIRED_MODULES }
        if (matched.isEmpty() && claimedModule == null) return
        val foreignPackages =
            if (claimedModule != null) {
                findForeignPackagesForTrustedModule(jarPath, claimedModule, descriptor)
            } else {
                emptyList()
            }
        val isCleanSingleModule =
            claimedModule != null &&
                (matched.isEmpty() || (matched.size == 1 && matched.single() == claimedModule)) &&
                foreignPackages.isEmpty()
        if (isCleanSingleModule) return
        val moduleSummary = (matched + listOfNotNull(claimedModule)).distinct().sorted().joinToString()
        val foreignDetail =
            if (foreignPackages.isEmpty()) {
                ""
            } else {
                val sample = foreignPackages.take(MAX_FOREIGN_PACKAGES_REPORTED).joinToString()
                val suffix = if (foreignPackages.size > MAX_FOREIGN_PACKAGES_REPORTED) ", ..." else ""
                "; unexpected foreign package(s): $sample$suffix"
            }
        throw IllegalArgumentException(
            "Merged Shadow/Shade uber-JAR detected: $jarPath (contains classes from Mazewall module(s): $moduleSummary$foreignDetail). " +
                "Merged uber-JARs collapse JPMS module boundaries and break the worker trust split between " +
                "--module-path (5 trusted named modules with --enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer) " +
                "and --guest-classpath (post-TSYNC URLClassLoader with zero native access). " +
                "Remediation: (1) package with Spring Boot bootJar and declare guest JARs in ${PortalClasspathSnapshots.WORKER_DEPS_RESOURCE} " +
                "or PortalIsolateConfig.guestJarAllowlist, (2) distribute the 5 Mazewall runtime JARs separately " +
                "alongside your guest JAR (Gradle installDist / Maven dependency copy), or (3) exclude Mazewall " +
                "runtime artifacts from Shadow/Shade merging and launch with --module-path <mods> " +
                "--add-modules dev.mazewall.portal.runtime,dev.mazewall.portal.worker " +
                "--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer.",
        )
    }

    fun findForeignPackagesForTrustedModule(
        jarPath: Path,
        moduleName: String,
        descriptor: ModuleDescriptor? = readExplicitModuleDescriptor(jarPath),
        maxZipEntries: Int = MAX_ZIP_CLASS_SCAN_ENTRIES,
    ): List<String> {
        val foreign = LinkedHashSet<String>()
        descriptor?.packages()?.forEach { pkg ->
            if (!isExpectedPackageForTrustedModule(moduleName, pkg)) {
                foreign.add(pkg.ifEmpty { "<unnamed>" })
            }
        }
        collectForeignPackagesFromZip(jarPath, moduleName, foreign, maxZipEntries)
        return foreign.sorted()
    }

    fun isExpectedPackageForTrustedModule(
        moduleName: String,
        pkg: String,
    ): Boolean {
        val allowed = ALLOWED_MODULE_PREFIXES[moduleName]
        val excluded = EXCLUDED_MODULE_PREFIXES[moduleName].orEmpty()
        return pkg.isNotEmpty() &&
            allowed != null &&
            allowed.any { matchesPackagePrefix(pkg, it) } &&
            excluded.none { matchesPackagePrefix(pkg, it) }
    }

    fun directoryContainsTrustedRuntimeMarkers(directory: Path): Boolean {
        if (MERGED_RUNTIME_MARKERS.keys.any { Files.isRegularFile(directory.resolve(it), NOFOLLOW_LINKS) }) {
            return true
        }
        val moduleInfo = directory.resolve("module-info.class")
        if (!Files.isRegularFile(moduleInfo, NOFOLLOW_LINKS)) return false
        return try {
            Files.newInputStream(moduleInfo, NOFOLLOW_LINKS).use { input ->
                ModuleDescriptor.read(input).name() in REQUIRED_MODULES
            }
        } catch (_: IOException) {
            false
        } catch (_: InvalidModuleDescriptorException) {
            false
        }
    }

    fun jarContainsClassEntry(
        jarPath: Path,
        classResourcePath: String,
    ): Boolean {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(jarPath)) return false
        return try {
            ZipFile(jarPath.toFile()).use { zip ->
                zip.getEntry(classResourcePath) != null || hasVersionedZipEntry(zip, classResourcePath)
            }
        } catch (_: IOException) {
            false
        }
    }

    private fun hasVersionedZipEntry(
        zip: ZipFile,
        classResourcePath: String,
    ): Boolean {
        val entries = zip.entries()
        var scanned = 0
        while (entries.hasMoreElements() && scanned < MAX_ZIP_CLASS_SCAN_ENTRIES) {
            scanned++
            val name = entries.nextElement().name
            if (name.startsWith(MULTI_RELEASE_VERSIONS_PREFIX) && stripVersionedPrefix(name) == classResourcePath) {
                return true
            }
        }
        return false
    }

    fun readWorkerDepsFromJar(jarPath: Path): Set<String> {
        if (!Files.isRegularFile(jarPath, NOFOLLOW_LINKS) || !PortalClasspathSnapshots.isJarFileName(jarPath)) return emptySet()
        return try {
            ZipFile(jarPath.toFile()).use { zip ->
                val entry = zip.getEntry(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE) ?: return emptySet()
                zip.getInputStream(entry).use(PortalClasspathSnapshots::parseWorkerDepsAllowlist)
            }
        } catch (_: IOException) {
            emptySet()
        }
    }

    fun readWorkerDepsFromDirectory(
        directory: Path,
        strictMode: Boolean,
    ): Set<String> {
        val resourceFile = directory.resolve(PortalClasspathSnapshots.WORKER_DEPS_RESOURCE)
        val exists = if (strictMode) Files.isRegularFile(resourceFile, NOFOLLOW_LINKS) else Files.isRegularFile(resourceFile)
        if (!exists) return emptySet()
        return try {
            val stream = if (strictMode) Files.newInputStream(resourceFile, NOFOLLOW_LINKS) else Files.newInputStream(resourceFile)
            stream.use(PortalClasspathSnapshots::parseWorkerDepsAllowlist)
        } catch (_: IOException) {
            emptySet()
        }
    }

    fun resolvePathForPolicy(
        entry: Path,
        strictMode: Boolean,
        label: String,
    ): Path {
        PortalClasspathSnapshots.validateRawEntryChars(entry, label)
        val rawAbsolute = entry.toAbsolutePath()
        if (strictMode) {
            RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, label)
            val normalized = rawAbsolute.normalize()
            RawPortalClasspathValidation.requireNoSymlinkChain(normalized, label)
            return normalized
        }
        return try {
            rawAbsolute.toRealPath()
        } catch (missing: IOException) {
            throw IllegalArgumentException("$label entry does not exist or cannot be resolved: $rawAbsolute", missing)
        }
    }

    fun canonicalizeIfExistsForPolicy(
        entry: Path,
        strictMode: Boolean,
    ): Path? {
        val rawAbsolute = entry.toAbsolutePath()
        return if (strictMode) {
            val normalized = rawAbsolute.normalize()
            if (Files.exists(normalized, NOFOLLOW_LINKS)) normalized else null
        } else {
            try {
                if (Files.exists(rawAbsolute)) rawAbsolute.toRealPath() else null
            } catch (_: IOException) {
                null
            }
        }
    }

    private fun findMergedRuntimeMarkers(jarPath: Path): List<String> =
        try {
            ZipFile(jarPath.toFile()).use { zip ->
                MERGED_RUNTIME_MARKERS.entries
                    .filter { (classEntry, _) -> zip.getEntry(classEntry) != null }
                    .map { it.value }
            }
        } catch (_: IOException) {
            emptyList()
        }

    private fun collectForeignPackagesFromZip(
        jarPath: Path,
        moduleName: String,
        foreign: MutableSet<String>,
        maxZipEntries: Int = MAX_ZIP_CLASS_SCAN_ENTRIES,
    ) {
        try {
            ZipFile(jarPath.toFile()).use { zip ->
                val entries = zip.entries()
                var scanned = 0
                while (entries.hasMoreElements() && scanned < maxZipEntries) {
                    scanned++
                    val entry = entries.nextElement()
                    if (!entry.isDirectory && entry.name.endsWith(".class")) {
                        recordZipEntryForeignPackage(entry.name, moduleName, foreign)
                    }
                }
                if (entries.hasMoreElements()) {
                    foreign.add("<scan-limit-exceeded:$maxZipEntries>")
                }
            }
        } catch (_: IOException) {
            foreign.add("<unreadable-archive>")
        }
    }

    private fun recordZipEntryForeignPackage(
        entryName: String,
        moduleName: String,
        foreign: MutableSet<String>,
    ) {
        val normalizedName = normalizeClassEntryName(entryName) ?: return
        val slash = normalizedName.lastIndexOf('/')
        val pkg = if (slash < 0) "" else normalizedName.substring(0, slash).replace('/', '.')
        if (!isExpectedPackageForTrustedModule(moduleName, pkg)) {
            foreign.add(pkg.ifEmpty { "<unnamed>" })
        }
    }

    private fun normalizeClassEntryName(entryName: String): String? =
        when {
            entryName == "module-info.class" -> null
            entryName.startsWith(MULTI_RELEASE_VERSIONS_PREFIX) ->
                stripVersionedPrefix(entryName)?.takeUnless { it == "module-info.class" }
            entryName.startsWith("META-INF/") -> null
            else -> entryName
        }

    private fun stripVersionedPrefix(entryName: String): String? {
        val afterPrefix = entryName.removePrefix(MULTI_RELEASE_VERSIONS_PREFIX)
        val slash = afterPrefix.indexOf('/')
        if (slash <= 0 || slash >= afterPrefix.length - 1) return null
        val release = afterPrefix.substring(0, slash).toIntOrNull() ?: return null
        return if (release >= MIN_JPMS_RELEASE) afterPrefix.substring(slash + 1) else null
    }

    private fun matchesPackagePrefix(
        pkg: String,
        prefix: String,
    ): Boolean = pkg == prefix || pkg.startsWith("$prefix.")
}
