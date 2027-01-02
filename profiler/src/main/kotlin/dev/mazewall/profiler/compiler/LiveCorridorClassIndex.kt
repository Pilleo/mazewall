@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import java.io.ByteArrayInputStream
import java.io.IOException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.LineNumber
import java.net.URI
import java.nio.file.FileSystem
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.HexFormat
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

internal data class PinnedJarSpec(
    val label: String,
    val jarPath: Path,
    val includeCanonicalPath: Boolean = true,
)

internal sealed interface ClassOrigin {
    data object JavaBase : ClassOrigin {
        override val displayLabel: String = "java.base"
    }

    data class JdkModule(
        val moduleName: String,
    ) : ClassOrigin {
        override val displayLabel: String = "jrt:$moduleName"
    }

    data class Pinned(
        val label: String,
        val sha256: String,
    ) : ClassOrigin {
        override val displayLabel: String = "pinned:$label"
    }

    val displayLabel: String
}

internal data class OfflineInvokeTarget(
    val owner: String,
    val name: String,
    val descriptor: String,
    val lineNumber: Int? = null,
    val isStatic: Boolean = false,
)

internal data class OfflineMethodInfo(
    val name: String,
    val descriptor: String,
    val isAbstract: Boolean,
    val isNative: Boolean,
    val isBridge: Boolean,
    val isSynthetic: Boolean,
    val lines: Set<Int>,
    val minLine: Int?,
    val maxLine: Int?,
    val invokes: List<OfflineInvokeTarget>,
    val hasInvokeDynamic: Boolean = false,
    val isStatic: Boolean = false,
)

internal data class OfflineClassInfo(
    val origin: ClassOrigin,
    val superName: String?,
    val interfaceNames: List<String>,
    val methods: List<OfflineMethodInfo>,
    val classSha256: String = "",
    val hasStaticInitializer: Boolean = false,
)

internal sealed interface ClassLookup {
    data class Found(
        val info: OfflineClassInfo,
    ) : ClassLookup

    data object Missing : ClassLookup

    data class Ambiguous(
        val reason: String,
    ) : ClassLookup
}

/**
 * Offline JDK 25 `java.lang.classfile` index over `jrt:/modules/java.base` (plus
 * optional secondary `jrt:/modules/<module>` lookup for auditing) and SHA-256-pinned
 * application JARs. Performs zero classloading and executes zero user code.
 */
internal class LiveCorridorClassIndex(
    pinnedJars: List<PinnedJarSpec>,
    javaHome: Path? = null,
    private val targetJdkFeature: Int = Runtime.version().feature(),
) : AutoCloseable {
    private class OpenPinnedJar(
        val artifact: PinnedPlanArtifact,
        val zip: ZipFile,
        val classEntries: Map<String, ZipEntry>,
    ) : AutoCloseable {
        override fun close() {
            zip.close()
        }
    }

    private val openJars: List<OpenPinnedJar>
    val pinnedArtifacts: List<PinnedPlanArtifact>
    private val jrtFileSystem: FileSystem
    private val ownsJrtFileSystem: Boolean
    private val secondaryJdkModules: List<String> by lazy { discoverSecondaryJdkModules() }
    private val classFileParser: ClassFile = ClassFile.of()
    private val cache: MutableMap<String, ClassLookup> = LinkedHashMap()
    private val secondaryCache: MutableMap<String, ClassLookup> = LinkedHashMap()

    init {
        require(pinnedJars.isNotEmpty()) { "At least one pinned JAR is required" }
        val (resolvedJrt, ownsJrt) = openJrtFileSystem(javaHome)
        jrtFileSystem = resolvedJrt
        ownsJrtFileSystem = ownsJrt
        val seenLabels = HashSet<String>()
        val seenShas = HashSet<String>()
        val opened = ArrayList<OpenPinnedJar>(pinnedJars.size)
        try {
            for (spec in pinnedJars) {
                // SUPPRESSION-RATIONALE: [ownership-transfer] Returned OpenPinnedJar owns ZipFile and is closed in close() or rollback.
                @Suppress("MissingUseCall")
                val openJar = openAndIndexJar(spec, targetJdkFeature, seenLabels, seenShas)
                opened.add(openJar)
            }
        } catch (failure: IOException) {
            closeQuietly(opened, failure)
            closeOwnedJrt(failure)
            throw failure
        } catch (failure: IllegalArgumentException) {
            closeQuietly(opened, failure)
            closeOwnedJrt(failure)
            throw failure
        }
        openJars = opened
        pinnedArtifacts =
            opened
                .map { it.artifact }
                .sortedWith(compareBy<PinnedPlanArtifact> { it.sha256 }.thenBy { it.label })
    }

    fun lookup(owner: String): ClassLookup = cache.getOrPut(owner) { readAndParse(owner) }

    /**
     * Looks up [owner] in `java.base` and pinned JARs first, then falls back to
     * non-`java.base` JDK modules under `jrt:/modules/<module>` so `corridor-xray` can
     * distinguish JDK module classes from unpinned application/library classes.
     */
    fun lookupIncludingJdkModules(owner: String): ClassLookup {
        val primary = lookup(owner)
        if (primary !is ClassLookup.Missing) return primary
        return secondaryCache.getOrPut(owner) { readFromSecondaryJdkModules(owner) }
    }

    fun declaresMethod(
        owner: String,
        name: String,
        descriptor: String,
    ): Boolean {
        val info = (lookup(owner) as? ClassLookup.Found)?.info ?: return false
        return info.methods.any { it.name == name && it.descriptor == descriptor }
    }

    fun isSameOrSupertype(
        targetOwner: String,
        candidateSubtype: String,
    ): Boolean {
        if (targetOwner == candidateSubtype || targetOwner == JAVA_LANG_OBJECT) return true
        val visited = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.add(candidateSubtype)
        var found = false
        while (!found && queue.isNotEmpty() && visited.size < MAX_SUPERTYPE_VISITS) {
            val current = queue.removeFirst()
            if (visited.add(current)) {
                found = inspectSupertypes(current, targetOwner, visited, queue)
            }
        }
        return found
    }

    private fun inspectSupertypes(
        current: String,
        targetOwner: String,
        visited: Set<String>,
        queue: ArrayDeque<String>,
    ): Boolean {
        val info = (lookup(current) as? ClassLookup.Found)?.info ?: return false
        val direct = buildList {
            info.superName?.let(::add)
            addAll(info.interfaceNames)
        }
        if (targetOwner in direct) return true
        direct.filter { it !in visited }.forEach(queue::add)
        return false
    }

    override fun close() {
        var firstError: IOException? = null
        for (jar in openJars) {
            try {
                jar.zip.close()
            } catch (failure: IOException) {
                if (firstError == null) firstError = failure else firstError.addSuppressed(failure)
            }
        }
        if (ownsJrtFileSystem) {
            try {
                jrtFileSystem.close()
            } catch (failure: IOException) {
                if (firstError == null) firstError = failure else firstError.addSuppressed(failure)
            }
        }
        cache.clear()
        secondaryCache.clear()
        if (firstError != null) throw firstError
    }

    private fun closeOwnedJrt(primaryFailure: Throwable) {
        if (!ownsJrtFileSystem) return
        try {
            jrtFileSystem.close()
        } catch (closeFailure: IOException) {
            primaryFailure.addSuppressed(closeFailure)
        }
    }

    private fun discoverSecondaryJdkModules(): List<String> {
        val modulesDir = jrtFileSystem.getPath("/modules")
        if (!Files.isDirectory(modulesDir)) return emptyList()
        return Files.list(modulesDir).use { stream ->
            stream
                .map { it.fileName.toString() }
                .filter { it != "java.base" }
                .sorted()
                .toList()
        }
    }

    private fun readAndParse(owner: String): ClassLookup {
        val resourcePath = owner.replace('.', '/') + ".class"
        val jrtPath = jrtFileSystem.getPath(JAVA_BASE_JRT_PREFIX, resourcePath)
        val inJavaBase = Files.isRegularFile(jrtPath)
        val matchingJars = openJars.filter { resourcePath in it.classEntries }
        return when {
            inJavaBase && matchingJars.isNotEmpty() ->
                ClassLookup.Ambiguous("Pinned JAR shadows java.base class $owner")
            inJavaBase ->
                ClassLookup.Found(parseClass(readBoundedPath(jrtPath, owner), ClassOrigin.JavaBase))
            matchingJars.size > 1 ->
                ClassLookup.Ambiguous("Class $owner appears in multiple pinned JARs")
            matchingJars.size == 1 -> {
                val jar = matchingJars.single()
                val entry = checkNotNull(jar.classEntries[resourcePath])
                val bytes = readBoundedZipEntry(jar.zip, entry, owner)
                val origin = ClassOrigin.Pinned(jar.artifact.label, jar.artifact.sha256)
                ClassLookup.Found(parseClass(bytes, origin))
            }
            else -> ClassLookup.Missing
        }
    }

    private fun readFromSecondaryJdkModules(owner: String): ClassLookup {
        val resourcePath = owner.replace('.', '/') + ".class"
        val matches = ArrayList<Pair<String, Path>>(1)
        for (moduleName in secondaryJdkModules) {
            val candidate = jrtFileSystem.getPath("/modules/$moduleName", resourcePath)
            if (Files.isRegularFile(candidate)) {
                matches.add(moduleName to candidate)
            }
        }
        return when {
            matches.isEmpty() -> ClassLookup.Missing
            matches.size > 1 ->
                ClassLookup.Ambiguous("Class $owner appears in multiple JDK modules: ${matches.joinToString { it.first }}")
            else -> {
                val (moduleName, path) = matches.single()
                ClassLookup.Found(parseClass(readBoundedPath(path, owner), ClassOrigin.JdkModule(moduleName)))
            }
        }
    }

    private fun parseClass(
        bytes: ByteArray,
        origin: ClassOrigin,
    ): OfflineClassInfo {
        val model = classFileParser.parse(bytes)
        val superName = model.superclass().map { it.asInternalName().replace('/', '.') }.orElse(null)
        val interfaces = model.interfaces().map { it.asInternalName().replace('/', '.') }
        val methods = model.methods().map(::parseMethod)
        return OfflineClassInfo(
            origin = origin,
            superName = superName,
            interfaceNames = interfaces,
            methods = methods,
            classSha256 = sha256Hex(bytes),
            hasStaticInitializer = methods.any { it.name == "<clinit>" },
        )
    }

    private fun parseMethod(method: java.lang.classfile.MethodModel): OfflineMethodInfo {
        val mask = method.flags().flagsMask()
        val code = method.code().orElse(null)
        val elements = code?.elementList().orEmpty()
        var currentLine: Int? = null
        val invokes = ArrayList<OfflineInvokeTarget>()
        var hasInvokeDynamic = false
        for (element in elements) {
            when (element) {
                is LineNumber -> currentLine = element.line()
                is InvokeInstruction ->
                    invokes.add(
                        OfflineInvokeTarget(
                            owner = element.owner().asInternalName().replace('/', '.'),
                            name = element.name().stringValue(),
                            descriptor = element.type().stringValue(),
                            lineNumber = currentLine,
                            isStatic = element.opcode() == Opcode.INVOKESTATIC,
                        ),
                    )
                is InvokeDynamicInstruction -> hasInvokeDynamic = true
                else -> Unit
            }
        }
        val lineNumbers =
            code
                ?.findAttribute(Attributes.lineNumberTable())
                ?.map { table -> table.lineNumbers().map { it.lineNumber() } }
                ?.orElse(emptyList())
                .orEmpty()
        return OfflineMethodInfo(
            name = method.methodName().stringValue(),
            descriptor = method.methodType().stringValue(),
            isAbstract = mask and ACC_ABSTRACT != 0,
            isNative = mask and ACC_NATIVE != 0,
            isBridge = mask and ACC_BRIDGE != 0,
            isSynthetic = mask and ACC_SYNTHETIC != 0,
            lines = lineNumbers.toSet(),
            minLine = lineNumbers.minOrNull(),
            maxLine = lineNumbers.maxOrNull(),
            invokes = invokes,
            hasInvokeDynamic = hasInvokeDynamic,
            isStatic = mask and ACC_STATIC != 0,
        )
    }

    internal companion object {
        const val MAX_CLASSFILE_BYTES: Int = 16 * 1024 * 1024
        const val MAX_JAR_BYTES: Long = 128L * 1024L * 1024L
        private const val JAVA_BASE_JRT_PREFIX = "/modules/java.base"
        private const val JAVA_LANG_OBJECT = "java.lang.Object"
        private const val MAX_SUPERTYPE_VISITS = 128
        private const val MANIFEST_PATH = "META-INF/MANIFEST.MF"
        private const val MAX_MANIFEST_BYTES = 1024 * 1024
        private const val VERSIONS_PREFIX = "META-INF/versions/"
        private const val MIN_MULTI_RELEASE_VERSION = 9

        // JVMS Table 4.6-A method access flags (avoids importing java.lang.reflect.*).
        private const val ACC_STATIC = 0x0008
        private const val ACC_BRIDGE = 0x0040
        private const val ACC_NATIVE = 0x0100
        private const val ACC_ABSTRACT = 0x0400
        private const val ACC_SYNTHETIC = 0x1000

        private fun openJrtFileSystem(javaHome: Path?): Pair<FileSystem, Boolean> {
            if (javaHome == null) {
                return FileSystems.getFileSystem(URI.create("jrt:/")) to false
            }
            require(javaHome.isAbsolute) { "--java-home must be absolute: $javaHome" }
            val realTarget =
                try {
                    javaHome.toRealPath()
                } catch (missing: IOException) {
                    throw IllegalArgumentException("Java home unavailable: $javaHome", missing)
                }
            require(Files.isDirectory(realTarget)) { "--java-home must be a directory: $realTarget" }
            val currentHome =
                try {
                    Path.of(System.getProperty("java.home")).toRealPath()
                } catch (_: IOException) {
                    Path.of(System.getProperty("java.home")).toAbsolutePath().normalize()
                }
            if (realTarget == currentHome) {
                return FileSystems.getFileSystem(URI.create("jrt:/")) to false
            }
            val env = mapOf("java.home" to realTarget.toString())
            return FileSystems.newFileSystem(URI.create("jrt:/"), env) to true
        }

        private fun openAndIndexJar(
            spec: PinnedJarSpec,
            targetJdkFeature: Int,
            seenLabels: MutableSet<String>,
            seenShas: MutableSet<String>,
        ): OpenPinnedJar {
            val realPath =
                try {
                    spec.jarPath.toRealPath()
                } catch (missing: IOException) {
                    throw IllegalArgumentException("Pinned JAR unavailable: ${spec.jarPath}", missing)
                }
            require(Files.isRegularFile(realPath)) { "Pinned JAR must be a regular file: $realPath" }
            val jarSize = Files.size(realPath)
            require(jarSize <= MAX_JAR_BYTES) {
                "Pinned JAR exceeds max size ($MAX_JAR_BYTES bytes): $realPath ($jarSize bytes)"
            }
            val sha = sha256File(realPath)
            require(seenLabels.add(spec.label)) { "Duplicate pinned JAR label: ${spec.label}" }
            require(seenShas.add(sha)) { "Duplicate pinned JAR sha256 for label ${spec.label}: $sha" }
            val artifact =
                PinnedPlanArtifact(
                    label = spec.label,
                    sha256 = sha,
                    canonicalPath = if (spec.includeCanonicalPath) realPath.toString() else null,
                )

            // SUPPRESSION-RATIONALE: [ownership-transfer] OpenPinnedJar/ZipFile is owned by LiveCorridorClassIndex and closed in close() or init rollback.
            @Suppress("MissingUseCall")
            val zip = ZipFile(realPath.toFile())
            return buildOpenPinnedJar(zip, artifact, spec.label, targetJdkFeature)
        }

        private fun buildOpenPinnedJar(
            zip: ZipFile,
            artifact: PinnedPlanArtifact,
            label: String,
            targetJdkFeature: Int,
        ): OpenPinnedJar =
            try {
                val classEntries = indexJarClassEntries(zip, label, targetJdkFeature)
                // SUPPRESSION-RATIONALE: [ownership-transfer] OpenPinnedJar is owned by LiveCorridorClassIndex and closed in close() or init rollback.
                @Suppress("MissingUseCall")
                OpenPinnedJar(artifact, zip, classEntries)
            } catch (failure: IOException) {
                zip.close()
                throw failure
            } catch (failure: IllegalArgumentException) {
                zip.close()
                throw failure
            }

        private fun indexJarClassEntries(
            zip: ZipFile,
            label: String,
            targetJdkFeature: Int,
        ): Map<String, ZipEntry> {
            val isMultiRelease = isMultiReleaseJar(zip)
            val seenRawEntries = HashSet<String>()
            val baseEntries = LinkedHashMap<String, ZipEntry>()
            val versionedEntries = LinkedHashMap<String, Pair<Int, ZipEntry>>()
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                if (entry.isDirectory || !name.endsWith(".class")) continue
                require(seenRawEntries.add(name)) {
                    "Duplicate classfile entry in pinned JAR '$label': $name"
                }
                if (name.startsWith(VERSIONS_PREFIX)) {
                    recordVersionedEntry(name, entry, isMultiRelease, targetJdkFeature, versionedEntries)
                } else {
                    baseEntries[name] = entry
                }
            }
            val resolved = LinkedHashMap<String, ZipEntry>(baseEntries.size + versionedEntries.size)
            resolved.putAll(baseEntries)
            for ((canonicalName, pair) in versionedEntries) {
                resolved[canonicalName] = pair.second
            }
            return resolved
        }

        private fun recordVersionedEntry(
            entryName: String,
            entry: ZipEntry,
            isMultiRelease: Boolean,
            targetJdkFeature: Int,
            versionedEntries: MutableMap<String, Pair<Int, ZipEntry>>,
        ) {
            if (!isMultiRelease) return
            val remainder = entryName.removePrefix(VERSIONS_PREFIX)
            val slash = remainder.indexOf('/')
            val version = if (slash > 0) remainder.substring(0, slash).toIntOrNull() else null
            if (version != null && version in MIN_MULTI_RELEASE_VERSION..targetJdkFeature) {
                val canonicalName = remainder.substring(slash + 1)
                val existing = versionedEntries[canonicalName]
                if (existing == null || version > existing.first) {
                    versionedEntries[canonicalName] = version to entry
                }
            }
        }

        private fun isMultiReleaseJar(zip: ZipFile): Boolean {
            val manifestEntry = zip.getEntry(MANIFEST_PATH) ?: return false
            val bytes =
                zip.getInputStream(manifestEntry).use { input ->
                    val read = input.readNBytes(MAX_MANIFEST_BYTES + 1)
                    require(read.size <= MAX_MANIFEST_BYTES) { "JAR manifest exceeds $MAX_MANIFEST_BYTES bytes" }
                    read
                }
            val manifest = Manifest(ByteArrayInputStream(bytes))
            return manifest.mainAttributes.getValue("Multi-Release")?.equals("true", ignoreCase = true) == true
        }

        private fun readBoundedPath(
            path: Path,
            owner: String,
        ): ByteArray =
            Files.newInputStream(path).use { input ->
                val bytes = input.readNBytes(MAX_CLASSFILE_BYTES + 1)
                require(bytes.size <= MAX_CLASSFILE_BYTES) {
                    "Classfile for $owner exceeds $MAX_CLASSFILE_BYTES bytes"
                }
                bytes
            }

        private fun readBoundedZipEntry(
            zip: ZipFile,
            entry: ZipEntry,
            owner: String,
        ): ByteArray =
            zip.getInputStream(entry).use { input ->
                val bytes = input.readNBytes(MAX_CLASSFILE_BYTES + 1)
                require(bytes.size <= MAX_CLASSFILE_BYTES) {
                    "Classfile for $owner exceeds $MAX_CLASSFILE_BYTES bytes"
                }
                bytes
            }

        fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

        fun sha256File(path: Path): String {
            val digest = MessageDigest.getInstance("SHA-256")
            Files.newInputStream(path).use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                }
            }
            return HexFormat.of().formatHex(digest.digest())
        }

        private fun closeQuietly(
            jars: List<OpenPinnedJar>,
            primaryFailure: Throwable,
        ) {
            for (jar in jars) {
                try {
                    jar.zip.close()
                } catch (closeFailure: IOException) {
                    primaryFailure.addSuppressed(closeFailure)
                }
            }
        }
    }
}
