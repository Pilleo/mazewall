package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.Closeable
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.instruction.InvokeInstruction
import java.net.URI
import java.net.URLClassLoader
import java.nio.file.FileSystem
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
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
        val classPath = jrtFs.getPath("/modules/$mod/$internalClassName.class")
        if (!Files.isRegularFile(classPath)) {
            return false
        }
        val model = ClassFile.of().parse(Files.readAllBytes(classPath))
        return model.methods().any { m ->
            m.methodName().equalsString(methodName) && m.methodTypeSymbol().descriptorString() == descriptor
        }
    }

    fun classExists(internalClassName: String): Boolean = internalClassName in classToModule

    override fun close() {
        closeableFs?.close()
    }

    companion object {
        private const val INITIAL_CLASS_MAP_CAPACITY = 32_768
        private const val CLASSFILE_MAJOR_OFFSET = 44
        private val hiddenLookupMethods =
            setOf("defineHiddenClass", "defineHiddenClassWithClassData", "makeHiddenClassDefiner")
        private val hiddenDefinerMethods = setOf("defineClass", "defineClassAsLookup")

        fun open(targetJdkHome: Path?): JdkRuntimeIndex {
            val runningHome = Path.of(System.getProperty("java.home")).toRealPath()
            val candidateHome = targetJdkHome ?: runningHome
            val modulesFile = candidateHome.resolve("lib").resolve("modules")
            if (!Files.isDirectory(candidateHome) || !Files.isRegularFile(modulesFile)) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK runtime image is missing lib/modules: $candidateHome",
                )
            }
            val resolvedHome = candidateHome.toRealPath()
            return openWithJrtOpener(resolvedHome, runningHome, ::openJrtFileSystem)
        }

        internal fun openWithJrtOpener(
            resolvedHome: Path,
            runningHome: Path,
            openJrt: (Path, Path) -> Pair<FileSystem, Closeable?>,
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
            runningHome: Path,
            newFileSystem: (URI, Map<String, Any>, ClassLoader) -> FileSystem = FileSystems::newFileSystem,
        ): Pair<FileSystem, Closeable?> {
            if (resolvedHome == runningHome) {
                return FileSystems.getFileSystem(URI.create("jrt:/")) to null
            }
            val jrtJar = resolvedHome.resolve("lib").resolve("jrt-fs.jar")
            if (!Files.isRegularFile(jrtJar)) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_JDK_IMAGE,
                    "Target JDK image is missing lib/jrt-fs.jar: $resolvedHome",
                )
            }
            // SUPPRESSION-RATIONALE: [ownership-transfer] URLClassLoader is closed on rollback here or by the returned closer.
            @Suppress("MissingUseCall")
            val loader = URLClassLoader(arrayOf(jrtJar.toUri().toURL()), null)
            return openJrtWithLoader(loader, newFileSystem)
        }

        internal fun openJrtWithLoader(
            loader: URLClassLoader,
            newFileSystem: (URI, Map<String, Any>, ClassLoader) -> FileSystem,
        ): Pair<FileSystem, Closeable> {
            val fs = try {
                newFileSystem(URI.create("jrt:/"), emptyMap(), loader)
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Roll back loader on any failure creating the JRT FileSystem, merging fatal Errors first.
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

        internal fun closeIndependently(
            first: Closeable,
            second: Closeable,
        ) {
            var failure: Throwable? = null
            try {
                first.close()
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Always proceed to close second resource and merge failures fatal-first.
                @Suppress("TooGenericExceptionCaught")
                caught: Throwable,
            ) {
                failure = mergeFailure(failure, caught)
            }
            try {
                second.close()
            } catch (
                // SUPPRESSION-RATIONALE: [cleanup-boundary] Merge second close failure fatal-first with any prior failure.
                @Suppress("TooGenericExceptionCaught")
                caught: Throwable,
            ) {
                failure = mergeFailure(failure, caught)
            }
            failure?.let { throw it }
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
                cleanup: Throwable,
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
                val line = Files.readAllLines(releaseFile).firstOrNull { it.startsWith("JAVA_VERSION=") }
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
            val prefixes = listOf("java/lang/invoke/", "jdk/internal/reflect/")
            for ((internalName, modName) in classToModule) {
                if (modName == "java.base" && prefixes.any { internalName.startsWith(it) }) {
                    val path = fs.getPath("/modules/java.base/$internalName.class")
                    if (Files.isRegularFile(path)) {
                        val model = cf.parse(Files.readAllBytes(path))
                        if (invokesDefineHiddenClass(model)) {
                            callers.add(internalName)
                        }
                    }
                }
            }
            return callers.toList()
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
