package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.Closeable
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.instruction.InvokeInstruction
import java.net.URI
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.FileSystem
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.spi.FileSystemProvider
import java.util.ServiceLoader
import java.util.concurrent.ConcurrentHashMap
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Target JDK runtime image (`jrt:/` or `lib/modules`) metadata indexer using JDK 25 `java.lang.classfile`.
 */
internal class JdkRuntimeIndex private constructor(
    val jdkVersion: String,
    internal val jrtFs: FileSystem,
    private val closeableFs: Closeable?,
    private val classToModule: Map<String, String>,
    val allowedJdkHiddenClassCallers: List<String>,
) : Closeable {
    private val classHierarchyCache = ConcurrentHashMap<String, ClassHeader>()
    private val classMethodsCache = ConcurrentHashMap<String, Set<String>>()

    data class ClassHeader(
        val moduleName: String,
        val superName: String?,
        val interfaces: List<String>,
    )

    fun owningModule(internalClassName: String): String? = classToModule[internalClassName]

    /**
     * Target JDK feature release (e.g. `25`) parsed from [jdkVersion]. A classfile-major fallback value
     * (e.g. `69`) is mapped back to its feature release.
     */
    val featureVersion: Int
        get() {
            val lead = jdkVersion.takeWhile(Char::isDigit).toIntOrNull() ?: return Runtime.version().feature()
            return if (lead > CLASSFILE_MAJOR_OFFSET) lead - CLASSFILE_MAJOR_OFFSET else lead
        }

    fun headerOf(internalClassName: String): ClassHeader? {
        val cached = classHierarchyCache[internalClassName]
        val mod = classToModule[internalClassName]
        val classPath = if (cached == null && mod != null) jrtFs.getPath("/modules/$mod/$internalClassName.class") else null
        return if (cached != null) {
            cached
        } else if (classPath == null || !Files.isRegularFile(classPath) || mod == null) {
            null
        } else {
            val model = ClassFile.of().parse(Files.readAllBytes(classPath))
            ClassHeader(
                moduleName = mod,
                superName = model.superclass().map { it.asInternalName() }.orElse(null),
                interfaces = model.interfaces().map { it.asInternalName() },
            ).also { classHierarchyCache[internalClassName] = it }
        }
    }

    fun methodExists(
        internalClassName: String,
        methodName: String,
        descriptor: String,
    ): Boolean {
        val mod = classToModule[internalClassName] ?: return false
        val methods =
            classMethodsCache.computeIfAbsent(internalClassName) { cls ->
                val classPath = jrtFs.getPath("/modules/$mod/$cls.class")
                if (!Files.isRegularFile(classPath)) {
                    emptySet()
                } else {
                    val model = ClassFile.of().parse(Files.readAllBytes(classPath))
                    model.methods().mapTo(HashSet()) { m ->
                        m.methodName().stringValue() + m.methodTypeSymbol().descriptorString()
                    }
                }
            }
        return (methodName + descriptor) in methods
    }

    fun classExists(internalClassName: String): Boolean = internalClassName in classToModule

    override fun close() {
        closeableFs?.close()
    }

    companion object {
        private const val INITIAL_CLASS_MAP_CAPACITY = 32_768
        private const val CLASSFILE_MAJOR_OFFSET = 44
        private val hiddenOwnerMarkerBytes =
            "java/lang/invoke/MethodHandles\$Lookup".toByteArray(StandardCharsets.US_ASCII)
        private val hiddenLookupMethods =
            setOf("defineHiddenClass", "defineHiddenClassWithClassData", "makeHiddenClassDefiner")
        private val hiddenDefinerMethods = setOf("defineClass", "defineClassAsLookup")
        private val excludedHiddenClassCallers =
            setOf(
                "java/lang/invoke/MethodHandles\$Lookup",
                "java/lang/invoke/MethodHandles\$Lookup\$ClassDefiner",
            )

        private data class HostImageSnapshot(
            val version: String,
            val classToModule: Map<String, String>,
            val hiddenCallers: List<String>,
        )

        @Volatile
        private var cachedHostSnapshot: HostImageSnapshot? = null

        fun open(targetJdkHome: Path?): JdkRuntimeIndex = open(targetJdkHome, System.getProperty("java.home"))

        internal fun open(
            targetJdkHome: Path?,
            rawJavaHome: String?,
        ): JdkRuntimeIndex {
            val runningHome = resolveRunningJavaHome(rawJavaHome)
            val candidateHome =
                targetJdkHome ?: runningHome ?: throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK runtime image could not be resolved because java.home is unset or invalid and no target JDK home was provided",
                )
            val modulesFile = candidateHome.resolve("lib").resolve("modules")
            if (!Files.isDirectory(candidateHome) || !Files.isRegularFile(modulesFile)) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK runtime image is missing lib/modules: $candidateHome",
                )
            }
            val resolvedHome = candidateHome.toRealPath()
            return if (runningHome != null && resolvedHome == runningHome) {
                val fs = FileSystems.getFileSystem(URI.create("jrt:/"))
                val snap =
                    cachedHostSnapshot
                        ?: synchronized(this) {
                            cachedHostSnapshot ?: loadHostSnapshot(fs, resolvedHome).also { cachedHostSnapshot = it }
                        }
                // SUPPRESSION-RATIONALE: [ownership-transfer] Caller owns the returned Closeable JdkRuntimeIndex.
                @Suppress("MissingUseCall")
                JdkRuntimeIndex(
                    jdkVersion = snap.version,
                    jrtFs = fs,
                    closeableFs = null,
                    classToModule = snap.classToModule,
                    allowedJdkHiddenClassCallers = snap.hiddenCallers,
                )
            } else {
                // SUPPRESSION-RATIONALE: [ownership-transfer] Caller owns the returned Closeable JdkRuntimeIndex.
                @Suppress("MissingUseCall")
                openWithJrtOpener(resolvedHome, runningHome, ::openJrtFileSystem)
            }
        }

        private fun resolveRunningJavaHome(rawJavaHome: String?): Path? {
            if (rawJavaHome.isNullOrBlank()) return null
            return try {
                Path.of(rawJavaHome).toRealPath()
            } catch (_: java.nio.file.InvalidPathException) {
                null
            } catch (_: java.io.IOException) {
                null
            }
        }

        private fun loadHostSnapshot(
            fs: FileSystem,
            resolvedHome: Path,
        ): HostImageSnapshot {
            val version = detectJdkVersion(fs, resolvedHome)
            val classMap = indexModuleClasses(fs)
            val hiddenCallers = discoverHiddenClassCallers(fs, classMap)
            return HostImageSnapshot(version, classMap, hiddenCallers)
        }

        internal fun openWithJrtOpener(
            resolvedHome: Path,
            runningHome: Path?,
            openJrt: (Path, Path?) -> Pair<FileSystem, Closeable?>,
        ): JdkRuntimeIndex {
            val (fs, closable) = openJrt(resolvedHome, runningHome)
            return try {
                val version = detectJdkVersion(fs, resolvedHome)
                val classMap = indexModuleClasses(fs)
                val hiddenCallers = discoverHiddenClassCallers(fs, classMap)
                JdkRuntimeIndex(
                    jdkVersion = version,
                    jrtFs = fs,
                    closeableFs = closable,
                    classToModule = classMap,
                    allowedJdkHiddenClassCallers = hiddenCallers,
                )
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Close opened JRT filesystem on any init failure, merging fatal Errors first.
                @Suppress("TooGenericExceptionCaught")
                failure: Throwable,
            ) {
                throw closeAndMerge(failure, closable)
            }
        }

        internal fun openJrtFileSystem(
            resolvedHome: Path,
            runningHome: Path?,
            newFileSystem: (URI, Map<String, Any>, ClassLoader) -> FileSystem = ::newTargetJrtFileSystem,
        ): Pair<FileSystem, Closeable?> {
            if (runningHome != null && resolvedHome == runningHome) {
                return FileSystems.getFileSystem(URI.create("jrt:/")) to null
            }
            val jrtJar = resolvedHome.resolve("lib").resolve("jrt-fs.jar")
            if (!Files.isRegularFile(jrtJar)) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK image is missing lib/jrt-fs.jar: $resolvedHome",
                )
            }
            validateJrtFsProviderEntry(jrtJar, resolvedHome)
            // SUPPRESSION-RATIONALE: [ownership-transfer] URLClassLoader is closed on rollback here or by the returned closer.
            @Suppress("MissingUseCall")
            val loader = URLClassLoader(arrayOf(jrtJar.toUri().toURL()), null)
            return openJrtWithLoader(loader, newFileSystem, mapOf("java.home" to resolvedHome.toString()))
        }

        internal fun openJrtWithLoader(
            loader: URLClassLoader,
            newFileSystem: (URI, Map<String, Any>, ClassLoader) -> FileSystem,
            env: Map<String, Any> = emptyMap(),
        ): Pair<FileSystem, Closeable> {
            val fs = try {
                newFileSystem(URI.create("jrt:/"), env, loader)
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Roll back loader on any failure creating the JRT FS.
                @Suppress("TooGenericExceptionCaught")
                failure: Throwable,
            ) {
                throw closeAndMerge(failure, loader)
            }

            // SUPPRESSION-RATIONALE: [ownership-transfer] Returned as the composite closer owned by JdkRuntimeIndex.
            @Suppress("MissingUseCall")
            val closer = Closeable { closeIndependently(fs, loader) }
            return fs to closer
        }

        private fun validateJrtFsProviderEntry(
            jrtJar: Path,
            resolvedHome: Path,
        ) {
            val hasProvider =
                try {
                    java.util.jar.JarFile(jrtJar.toFile()).use { jf ->
                        val entry = jf.getEntry("META-INF/services/java.nio.file.spi.FileSystemProvider")
                        entry != null &&
                            jf.getInputStream(entry).use { input ->
                                String(input.readAllBytes(), StandardCharsets.UTF_8)
                                    .lineSequence()
                                    .map { it.substringBefore('#').trim() }
                                    .any(String::isNotEmpty)
                            }
                    }
                } catch (ex: java.io.IOException) {
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_JDK_IMAGE,
                        "Target JDK lib/jrt-fs.jar is unreadable or corrupt: $resolvedHome",
                        cause = ex,
                    )
                }
            if (!hasProvider) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK lib/jrt-fs.jar does not declare a 'jrt' FileSystemProvider: $resolvedHome",
                )
            }
        }

        private fun newTargetJrtFileSystem(
            uri: URI,
            env: Map<String, Any>,
            loader: ClassLoader,
        ): FileSystem {
            // Only invoke a ServiceLoader provider directly when it actually originates from target jrt-fs.jar;
            // OpenJDK's built-in JrtFileSystemProvider lives in the boot layer (classLoader == null) and must
            // receive env["java.home"] via FileSystems.newFileSystem so it opens the target lib/modules.
            val customProvider =
                ServiceLoader
                    .load(FileSystemProvider::class.java, loader)
                    .firstOrNull { it.scheme.equals("jrt", ignoreCase = true) && it.javaClass.classLoader === loader }
            return if (customProvider != null) {
                customProvider.newFileSystem(uri, env)
            } else {
                FileSystems.newFileSystem(uri, env, loader)
            }
        }

        internal fun closeIndependently(
            first: Closeable,
            second: Closeable,
        ) {
            var failure: Throwable? = closeAndMergeOptional(null, first)
            failure = closeAndMergeOptional(failure, second)
            failure?.let { throw it }
        }

        private fun closeAndMergeOptional(
            current: Throwable?,
            resource: Closeable,
        ): Throwable? =
            try {
                resource.close()
                current
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Always proceed to close remaining resources and merge failures fatal-first.
                @Suppress("TooGenericExceptionCaught")
                caught: Error,
            ) {
                throw mergeFailure(current, caught)
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Always proceed to close remaining resources and merge failures fatal-first.
                @Suppress("TooGenericExceptionCaught")
                caught: Exception,
            ) {
                mergeFailure(current, caught)
            }

        private fun closeAndMerge(
            primary: Throwable,
            resource: Closeable?,
        ): Throwable {
            if (resource == null) return primary
            return try {
                resource.close()
                primary
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Merge rollback close failure fatal-first with primary failure.
                @Suppress("TooGenericExceptionCaught")
                cleanup: Error,
            ) {
                throw mergeFailure(primary, cleanup)
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Merge rollback close failure fatal-first with primary failure.
                @Suppress("TooGenericExceptionCaught")
                cleanup: Exception,
            ) {
                mergeFailure(primary, cleanup)
            }
        }

        private fun mergeFailure(
            current: Throwable?,
            next: Throwable,
        ): Throwable {
            if (current == null) return next
            val currentFatal = current is Error
            val nextFatal = next is Error
            return if (!currentFatal && nextFatal) {
                next.addSuppressed(current)
                next
            } else {
                current.addSuppressed(next)
                current
            }
        }

        private fun detectJdkVersion(
            fs: FileSystem,
            home: Path,
        ): String {
            val releaseFile = home.resolve("release")
            if (Files.isRegularFile(releaseFile)) {
                val line = Files.readAllLines(releaseFile, StandardCharsets.UTF_8).firstOrNull { it.startsWith("JAVA_VERSION=") }
                if (line != null) {
                    return line.substringAfter("JAVA_VERSION=").trim().trim('"')
                }
            }
            val javaBaseInfo = fs.getPath("/modules/java.base/module-info.class")
            if (Files.isRegularFile(javaBaseInfo)) {
                val model = ClassFile.of().parse(Files.readAllBytes(javaBaseInfo))
                return model.majorVersion().toString()
            }
            return Runtime.version().feature().toString()
        }

        private fun indexModuleClasses(fs: FileSystem): Map<String, String> {
            val modulesRoot = fs.getPath("/modules")
            if (!Files.isDirectory(modulesRoot)) {
                throw SbobFailureException(ExitCode.ERR_INVALID_JDK_IMAGE, "Invalid jrt:/modules filesystem")
            }
            val map = HashMap<String, String>(INITIAL_CLASS_MAP_CAPACITY)
            Files.list(modulesRoot).use { modStream ->
                for (modDir in modStream) {
                    val modName = modDir.fileName.toString()
                    indexSingleModule(modDir, modName, map)
                }
            }
            return map
        }

        private fun indexSingleModule(
            modDir: Path,
            modName: String,
            outMap: MutableMap<String, String>,
        ) {
            Files.walk(modDir).use { paths ->
                for (path in paths) {
                    val name = path.fileName?.toString() ?: continue
                    if (name.endsWith(".class") && name != "module-info.class" && Files.isRegularFile(path)) {
                        val rel = modDir.relativize(path).invariantSeparatorsPathString
                        outMap[rel.removeSuffix(".class")] = modName
                    }
                }
            }
        }

        private fun discoverHiddenClassCallers(
            fs: FileSystem,
            classToModule: Map<String, String>,
        ): List<String> {
            val cf = ClassFile.of()
            val callers = sortedSetOf<String>()
            for ((internalName, modName) in classToModule) {
                val eligible = modName == "java.base" && internalName !in excludedHiddenClassCallers
                val path = if (eligible) fs.getPath("/modules/java.base/$internalName.class") else null
                if (path != null && Files.isRegularFile(path)) {
                    val bytes = Files.readAllBytes(path)
                    if (containsBytes(bytes, hiddenOwnerMarkerBytes) && invokesDefineHiddenClass(cf.parse(bytes))) {
                        callers.add(internalName)
                    }
                }
            }
            return callers.toList()
        }

        private fun containsBytes(
            haystack: ByteArray,
            needle: ByteArray,
        ): Boolean {
            val limit = haystack.size - needle.size
            if (limit < 0 || needle.isEmpty()) return false
            val first = needle[0]
            var found = false
            var i = 0
            while (!found && i <= limit) {
                if (haystack[i] == first) {
                    var j = 1
                    while (j < needle.size && haystack[i + j] == needle[j]) {
                        j++
                    }
                    found = j == needle.size
                }
                i++
            }
            return found
        }

        private fun invokesDefineHiddenClass(model: ClassModel): Boolean =
            model.methods().any { method ->
                method
                    .code()
                    .map { code ->
                    code.elementList().any { element ->
                        element is InvokeInstruction && isHiddenClassCall(element)
                    }
                }.orElse(false)
            }

        private fun isHiddenClassCall(invoke: InvokeInstruction): Boolean {
            val owner = invoke.owner().asInternalName()
            val name = invoke.name().stringValue()
            return (owner == "java/lang/invoke/MethodHandles\$Lookup" && name in hiddenLookupMethods) ||
                (owner == "java/lang/invoke/MethodHandles\$Lookup\$ClassDefiner" && name in hiddenDefinerMethods)
        }
    }
}
