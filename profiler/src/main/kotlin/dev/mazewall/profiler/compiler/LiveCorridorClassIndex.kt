@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact
import java.io.IOException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.net.URI
import java.nio.file.FileSystem
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.HexFormat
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
)

internal data class OfflineClassInfo(
    val origin: ClassOrigin,
    val superName: String?,
    val interfaceNames: List<String>,
    val methods: List<OfflineMethodInfo>,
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
 * Offline JDK 25 `java.lang.classfile` index over `jrt:/modules/java.base` and
 * SHA-256-pinned application JARs. Performs zero classloading and executes zero user code.
 */
internal class LiveCorridorClassIndex(
    pinnedJars: List<PinnedJarSpec>,
) : AutoCloseable {
    private class OpenPinnedJar(
        val artifact: PinnedPlanArtifact,
        val zip: ZipFile,
    ) : AutoCloseable {
        override fun close() {
            zip.close()
        }
    }

    private val openJars: List<OpenPinnedJar>
    val pinnedArtifacts: List<PinnedPlanArtifact>
    private val jrtFileSystem: FileSystem = FileSystems.getFileSystem(URI.create("jrt:/"))
    private val classFileParser: ClassFile = ClassFile.of()
    private val cache: MutableMap<String, ClassLookup> = LinkedHashMap()

    init {
        require(pinnedJars.isNotEmpty()) { "At least one pinned JAR is required" }
        val seenLabels = HashSet<String>()
        val seenShas = HashSet<String>()
        val opened = ArrayList<OpenPinnedJar>(pinnedJars.size)
        try {
            for (spec in pinnedJars) {
                val realPath =
                    try {
                        spec.jarPath.toRealPath()
                    } catch (missing: IOException) {
                        throw IllegalArgumentException("Pinned JAR unavailable: ${spec.jarPath}", missing)
                    }
                require(Files.isRegularFile(realPath)) { "Pinned JAR must be a regular file: $realPath" }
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

                // SUPPRESSION-RATIONALE: [ownership-transfer] OpenPinnedJar is owned by LiveCorridorClassIndex and closed in close() or init rollback.
                @Suppress("MissingUseCall")
                val openJar = OpenPinnedJar(artifact, zip)
                opened.add(openJar)
            }
        } catch (failure: IOException) {
            closeQuietly(opened, failure)
            throw failure
        } catch (failure: IllegalArgumentException) {
            closeQuietly(opened, failure)
            throw failure
        }
        openJars = opened
        pinnedArtifacts =
            opened
                .map { it.artifact }
                .sortedWith(compareBy<PinnedPlanArtifact> { it.sha256 }.thenBy { it.label })
    }

    fun lookup(owner: String): ClassLookup = cache.getOrPut(owner) { readAndParse(owner) }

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
        cache.clear()
        if (firstError != null) throw firstError
    }

    private fun readAndParse(owner: String): ClassLookup {
        val resourcePath = owner.replace('.', '/') + ".class"
        val jrtPath = jrtFileSystem.getPath(JAVA_BASE_JRT_PREFIX, resourcePath)
        val inJavaBase = Files.isRegularFile(jrtPath)
        val matchingJars = openJars.filter { it.zip.getEntry(resourcePath) != null }
        val result: ClassLookup =
            when {
                inJavaBase && matchingJars.isNotEmpty() ->
                    ClassLookup.Ambiguous("Pinned JAR shadows java.base class $owner")
                inJavaBase ->
                    ClassLookup.Found(parseClass(Files.readAllBytes(jrtPath), ClassOrigin.JavaBase))
                matchingJars.size > 1 ->
                    ClassLookup.Ambiguous("Class $owner appears in multiple pinned JARs")
                matchingJars.size == 1 -> {
                    val jar = matchingJars.single()
                    val entry = checkNotNull(jar.zip.getEntry(resourcePath))
                    val bytes = jar.zip.getInputStream(entry).use { it.readAllBytes() }
                    val origin = ClassOrigin.Pinned(jar.artifact.label, jar.artifact.sha256)
                    ClassLookup.Found(parseClass(bytes, origin))
                }
                else -> ClassLookup.Missing
            }
        return result
    }

    private fun parseClass(
        bytes: ByteArray,
        origin: ClassOrigin,
    ): OfflineClassInfo {
        val model = classFileParser.parse(bytes)
        val superName = model.superclass().map { it.asInternalName().replace('/', '.') }.orElse(null)
        val interfaces = model.interfaces().map { it.asInternalName().replace('/', '.') }
        val methods =
            model.methods().map { method ->
                val mask = method.flags().flagsMask()
                val code = method.code().orElse(null)
                val elements = code?.elementList().orEmpty()
                val invokes =
                    elements
                        .filterIsInstance<InvokeInstruction>()
                        .map { invoke ->
                            OfflineInvokeTarget(
                                owner = invoke.owner().asInternalName().replace('/', '.'),
                                name = invoke.name().stringValue(),
                                descriptor = invoke.type().stringValue(),
                            )
                        }
                val hasInvokeDynamic = elements.any { it is InvokeDynamicInstruction }
                val lineNumbers =
                    code
                        ?.findAttribute(Attributes.lineNumberTable())
                        ?.map { table -> table.lineNumbers().map { it.lineNumber() } }
                        ?.orElse(emptyList())
                        .orEmpty()
                OfflineMethodInfo(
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
                )
            }
        return OfflineClassInfo(origin, superName, interfaces, methods)
    }

    private companion object {
        const val JAVA_BASE_JRT_PREFIX = "/modules/java.base"
        const val JAVA_LANG_OBJECT = "java.lang.Object"
        const val MAX_SUPERTYPE_VISITS = 128

        // JVMS Table 4.6-A method access flags (avoids importing java.lang.reflect.*).
        const val ACC_BRIDGE = 0x0040
        const val ACC_NATIVE = 0x0100
        const val ACC_ABSTRACT = 0x0400
        const val ACC_SYNTHETIC = 0x1000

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

        fun closeQuietly(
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
