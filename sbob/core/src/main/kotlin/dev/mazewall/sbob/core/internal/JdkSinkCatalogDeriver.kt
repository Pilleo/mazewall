package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.lang.classfile.instruction.InvokeDynamicInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.constant.DirectMethodHandleDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Derives public JDK OS-boundary sinks by walking backward from the small Linux native choke-point
 * table (`jdk-native-chokepoints.tsv`) across `jrt:/`, including interface/abstract supertype
 * dispatch and `InvokeDynamicInstruction` bootstrap method handles.
 */
internal object JdkSinkCatalogDeriver {
    const val CHOKEPOINTS_RESOURCE: String = "/dev/mazewall/sbob/core/jdk-native-chokepoints.tsv"

    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    private val auditedModules =
        listOf(
            "java.base",
            "java.net.http",
            "java.management",
            "jdk.attach",
            "jdk.httpserver",
            "java.rmi",
            "java.logging",
            "jdk.jfr",
        )

    val auditedPublicClasses: Set<String> =
        setOf(
            "java/io/File",
            "java/io/FileInputStream",
            "java/io/FileOutputStream",
            "java/io/FileReader",
            "java/io/FileWriter",
            "java/io/RandomAccessFile",
            "java/io/PrintWriter",
            "java/io/PrintStream",
            "java/nio/file/Files",
            "java/nio/file/Path",
            "java/nio/file/FileSystems",
            "java/nio/file/spi/FileSystemProvider",
            "java/nio/channels/FileChannel",
            "java/nio/channels/AsynchronousFileChannel",
            "java/nio/channels/SocketChannel",
            "java/nio/channels/ServerSocketChannel",
            "java/nio/channels/DatagramChannel",
            "java/nio/channels/AsynchronousSocketChannel",
            "java/nio/channels/AsynchronousServerSocketChannel",
            "java/nio/channels/NetworkChannel",
            "java/nio/channels/spi/SelectorProvider",
            "java/net/Socket",
            "java/net/ServerSocket",
            "java/net/DatagramSocket",
            "java/net/MulticastSocket",
            "java/net/URL",
            "java/net/InetAddress",
            "java/net/http/HttpClient",
            "java/net/http/WebSocket\$Builder",
            "com/sun/net/httpserver/HttpServer",
            "com/sun/net/httpserver/HttpsServer",
            "java/rmi/registry/LocateRegistry",
            "java/rmi/Naming",
            "java/util/zip/ZipFile",
            "java/util/jar/JarFile",
            "java/util/Formatter",
            "java/util/Scanner",
            "java/util/logging/FileHandler",
            "java/util/logging/SocketHandler",
            "jdk/jfr/Recording",
            "java/lang/ProcessBuilder",
            "java/lang/ProcessHandle",
            "java/lang/Runtime",
            "java/lang/System",
            "java/lang/foreign/Linker",
            "java/lang/foreign/SymbolLookup",
            "com/sun/tools/attach/VirtualMachine",
            "javax/management/remote/JMXConnectorFactory",
            "javax/management/MBeanServerFactory",
            "javax/management/MBeanServer",
        )

    private val scannedPrefixes: List<String> =
        listOf(
            "sun/nio/fs/",
            "sun/nio/ch/",
            "sun/net/",
            "sun/net/httpserver/",
            "java/io/",
            "java/nio/file/",
            "java/nio/channels/",
            "java/net/",
            "javax/net/",
            "jdk/internal/net/http/",
            "com/sun/net/httpserver/",
            "java/rmi/",
            "sun/rmi/",
            "java/util/zip/",
            "java/util/jar/",
            "java/util/logging/",
            "java/util/Formatter",
            "java/util/Scanner",
            "java/lang/Process",
            "java/lang/Runtime",
            "java/lang/System",
            "java/lang/foreign/",
            "jdk/internal/foreign/",
            "jdk/internal/loader/",
            "java/lang/management/",
            "javax/management/",
            "sun/management/",
            "com/sun/management/",
            "com/sun/tools/attach/",
            "sun/tools/attach/",
            "jdk/jfr/",
        )

    private val plumbingFencePrefixes: List<String> =
        listOf(
            "java/lang/ClassLoader",
            "java/security/",
            "java/util/ServiceLoader",
            "java/util/Locale",
            "java/util/TimeZone",
            "java/security/SecureRandom",
        )

    private val dispatchBridgeSupertypes: Set<String> =
        setOf(
            "java/nio/file/spi/FileSystemProvider",
            "sun/nio/fs/AbstractFileSystemProvider",
            "java/nio/file/Path",
            "java/io/FileSystem",
            "java/nio/file/attribute/FileAttributeView",
            "java/nio/file/attribute/BasicFileAttributeView",
            "java/nio/file/attribute/PosixFileAttributeView",
            "sun/nio/fs/DynamicFileAttributeView",
            "java/nio/channels/NetworkChannel",
            "java/nio/channels/AsynchronousServerSocketChannel",
            "java/nio/channels/spi/SelectorProvider",
            "java/net/SocketImpl",
            "java/net/URLStreamHandler",
            "java/net/http/HttpClient",
            "java/net/http/WebSocket\$Builder",
            "java/net/spi/InetAddressResolver",
            "javax/net/SocketFactory",
            "javax/net/ServerSocketFactory",
            "java/lang/foreign/Linker",
            "com/sun/tools/attach/spi/AttachProvider",
            "com/sun/net/httpserver/HttpServer",
            "java/lang/ProcessHandle",
            "javax/management/MBeanServer",
        )

    data class DerivedCatalog(
        val publicSinks: Map<MethodSignature, Set<JvmEffect>>,
        val chokepointsVerified: Int,
        val missingChokepoints: List<MethodSignature>,
        val writeOnlyDerivedPublicSinks: Set<MethodSignature> = emptySet(),
    )

    private val dualModeConditionalDeleteHubs: Set<MethodSignature> =
        setOf(
            // Both hubs unlink/delete only when the caller explicitly passes DELETE_ON_CLOSE or OPEN_DELETE.
            MethodSignature(
                "sun/nio/fs/UnixChannelFactory",
                "open",
                "(ILsun/nio/fs/UnixPath;Lsun/nio/fs/UnixChannelFactory\$Flags;I)Ljava/io/FileDescriptor;",
            ),
            MethodSignature(
                "java/util/zip/ZipFile\$Source",
                "<init>",
                "(Ljava/util/zip/ZipFile\$Source\$Key;ZLjava/util/zip/ZipCoder;)V",
            ),
        )

    private class GraphAccumulator {
        val reverseEdges = HashMap<MethodSignature, MutableSet<MethodSignature>>()
        val publicMethods = HashSet<MethodSignature>()
        val supertypesByClass = HashMap<String, List<String>>()
        val declaredByClass = HashMap<String, MutableSet<MethodSignature>>()
        val seeds = HashMap<MethodSignature, MutableSet<JvmEffect>>()
    }

    fun loadChokepoints(): Map<MethodSignature, Set<JvmEffect>> {
        val stream =
            JdkSinkCatalogDeriver::class.java.getResourceAsStream(CHOKEPOINTS_RESOURCE)
                ?: error("Missing chokepoints resource: $CHOKEPOINTS_RESOURCE")
        val map = linkedMapOf<MethodSignature, Set<JvmEffect>>()
        val lines = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }.lines()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val cols = line.split('\t')
            require(cols.size == 2) { "Malformed chokepoint line: $line" }
            val sig = MethodSignature.parse(cols[0])
            val effects = cols[1].split(',').map { JvmEffect.valueOf(EFFECT_PREFIX + it.trim()) }.toSet()
            map[sig] = effects
        }
        return map
    }

    fun derive(jdk: JdkRuntimeIndex): DerivedCatalog {
        val chokepoints = loadChokepoints()
        val missingChokepoints =
            (chokepoints.keys + dualModeConditionalDeleteHubs)
                .filter { !jdk.methodExists(it.owner, it.name, it.descriptor) }
                .sorted()
        val acc = GraphAccumulator()
        val fs = jdk.jrtFs
        val cf = ClassFile.of()
        for (modName in auditedModules) {
            val modDir = fs.getPath("/modules/$modName")
            if (Files.isDirectory(modDir)) {
                scanModule(modDir, cf, chokepoints, acc)
            }
        }
        addSupertypeDispatchEdges(acc)
        val reached = propagateBackward(acc.seeds, acc.reverseEdges)
        val writeOnlySeeds =
            acc.seeds
                .filterValues { fx -> JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in fx && JvmEffect.JVM_EFFECT_FS_READ !in fx }
                .mapValues { setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE).toMutableSet() }
        val writeOnlyReached =
            propagateBackward(writeOnlySeeds, acc.reverseEdges, excludedCallers = dualModeConditionalDeleteHubs)
        val publicSinks = TreeMap<MethodSignature, Set<JvmEffect>>()
        val writeOnlyPublic = TreeSet<MethodSignature>()
        for (sig in acc.publicMethods) {
            val fx = reached[sig]
            if (!fx.isNullOrEmpty()) {
                publicSinks[sig] = fx.toSortedSet(compareBy { it.ordinal })
            }
            if (!writeOnlyReached[sig].isNullOrEmpty()) {
                writeOnlyPublic.add(sig)
            }
        }
        return DerivedCatalog(
            publicSinks = publicSinks,
            chokepointsVerified = (chokepoints.keys + dualModeConditionalDeleteHubs).size - missingChokepoints.size,
            missingChokepoints = missingChokepoints,
            writeOnlyDerivedPublicSinks = writeOnlyPublic,
        )
    }

    fun generateTsv(
        jdk: JdkRuntimeIndex,
        exclusions: Set<MethodSignature>,
    ): String {
        val derived = derive(jdk)
        val sb = StringBuilder()
        sb.appendLine("# Generated from OpenJDK ${jdk.jdkVersion} jrt:/ via :sbob:core:generateJdkSinkCatalog")
        sb.appendLine("# Source choke points: jdk-native-chokepoints.tsv")
        for ((sig, effects) in derived.publicSinks) {
            if (sig in exclusions) continue
            val fxCol = effects.joinToString(",") { it.name.removePrefix(EFFECT_PREFIX) }
            sb.appendLine("EXACT\t$sig\t$fxCol")
        }
        return sb.toString()
    }

    private fun scanModule(
        modDir: Path,
        cf: ClassFile,
        chokepoints: Map<MethodSignature, Set<JvmEffect>>,
        acc: GraphAccumulator,
    ) {
        Files.walk(modDir).use { stream ->
            for (path in stream) {
                val internal = toInternalClassName(modDir, path) ?: continue
                if (!shouldScan(internal)) continue
                indexClassModel(internal, cf.parse(Files.readAllBytes(path)), chokepoints, acc)
            }
        }
    }

    private fun indexClassModel(
        internal: String,
        model: ClassModel,
        chokepoints: Map<MethodSignature, Set<JvmEffect>>,
        acc: GraphAccumulator,
    ) {
        val supers = mutableListOf<String>()
        model.superclass().ifPresent { supers.add(it.asInternalName()) }
        model.interfaces().forEach { supers.add(it.asInternalName()) }
        acc.supertypesByClass[internal] = supers

        val isAuditedPublic = internal in auditedPublicClasses
        val declared = acc.declaredByClass.computeIfAbsent(internal) { HashSet() }
        for (method in model.methods()) {
            val name = method.methodName().stringValue()
            val desc = method.methodTypeSymbol().descriptorString()
            val sig = MethodSignature(internal, name, desc)
            declared.add(sig)
            val flags = method.flags().flagsMask()
            val isPublic = (flags and ClassFile.ACC_PUBLIC) != 0 && (flags and ClassFile.ACC_SYNTHETIC) == 0
            if (isAuditedPublic && isPublic && name != "<clinit>") {
                acc.publicMethods.add(sig)
            }
            seedIfChokepoint(sig, chokepoints, acc)
            val code = method.code().orElse(null) ?: continue
            indexMethodCalls(sig, code.elementList(), chokepoints, acc)
        }
    }

    private fun indexMethodCalls(
        caller: MethodSignature,
        elements: List<java.lang.classfile.CodeElement>,
        chokepoints: Map<MethodSignature, Set<JvmEffect>>,
        acc: GraphAccumulator,
    ) {
        for (el in elements) {
            when (el) {
                is InvokeInstruction -> {
                    val callee =
                        MethodSignature(
                            el.owner().asInternalName(),
                            el.name().stringValue(),
                            el.typeSymbol().descriptorString(),
                        )
                    seedIfChokepoint(callee, chokepoints, acc)
                    acc.reverseEdges.computeIfAbsent(callee) { HashSet() }.add(caller)
                }
                is InvokeDynamicInstruction -> {
                    recordMethodHandleTarget(caller, el.bootstrapMethod(), chokepoints, acc)
                    for (arg in el.bootstrapArgs()) {
                        if (arg is DirectMethodHandleDesc) {
                            recordMethodHandleTarget(caller, arg, chokepoints, acc)
                        }
                    }
                }
                else -> Unit
            }
        }
    }

    private fun recordMethodHandleTarget(
        caller: MethodSignature,
        handle: DirectMethodHandleDesc,
        chokepoints: Map<MethodSignature, Set<JvmEffect>>,
        acc: GraphAccumulator,
    ) {
        val owner = handle.owner().descriptorString().removeSurrounding("L", ";")
        val callee = MethodSignature(owner, handle.methodName(), handle.lookupDescriptor())
        seedIfChokepoint(callee, chokepoints, acc)
        acc.reverseEdges.computeIfAbsent(callee) { HashSet() }.add(caller)
    }

    private fun newEffectSet(): MutableSet<JvmEffect> = TreeSet(compareBy(JvmEffect::ordinal))

    private fun seedIfChokepoint(
        sig: MethodSignature,
        chokepoints: Map<MethodSignature, Set<JvmEffect>>,
        acc: GraphAccumulator,
    ) {
        val direct = chokepoints[sig]
        if (direct != null) {
            acc.seeds.computeIfAbsent(sig) { newEffectSet() }.addAll(direct)
        }
    }

    private fun addSupertypeDispatchEdges(acc: GraphAccumulator) {
        for ((subClass, declared) in acc.declaredByClass) {
            val ancestors = collectAncestors(subClass, acc.supertypesByClass).filter { it in dispatchBridgeSupertypes }
            if (ancestors.isEmpty()) continue
            for (method in declared) {
                for (ancestor in ancestors) {
                    val superSig = MethodSignature(ancestor, method.name, method.descriptor)
                    if (superSig in acc.declaredByClass[ancestor].orEmpty()) {
                        acc.reverseEdges.computeIfAbsent(method) { HashSet() }.add(superSig)
                    }
                }
            }
        }
    }

    private fun collectAncestors(
        start: String,
        supertypes: Map<String, List<String>>,
    ): Set<String> {
        val seen = HashSet<String>()
        val queue = ArrayDeque<String>(supertypes[start].orEmpty())
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            if (seen.add(cur)) {
                queue.addAll(supertypes[cur].orEmpty())
            }
        }
        return seen
    }

    private fun propagateBackward(
        seeds: Map<MethodSignature, MutableSet<JvmEffect>>,
        reverseEdges: Map<MethodSignature, MutableSet<MethodSignature>>,
        excludedCallers: Set<MethodSignature> = emptySet(),
    ): Map<MethodSignature, Set<JvmEffect>> {
        val effectsByMethod = HashMap<MethodSignature, MutableSet<JvmEffect>>()
        val queue = ArrayDeque<MethodSignature>()
        for ((seed, fx) in seeds) {
            effectsByMethod[seed] = fx.toMutableSet()
            queue.addLast(seed)
        }
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            val curEffects = effectsByMethod[cur].orEmpty()
            for (caller in reverseEdges[cur].orEmpty()) {
                if (isFencedPlumbing(caller.owner) || caller in excludedCallers) continue
                val target = effectsByMethod.computeIfAbsent(caller) { newEffectSet() }
                if (target.addAll(curEffects)) {
                    queue.addLast(caller)
                }
            }
        }
        return effectsByMethod
    }

    private fun isFencedPlumbing(owner: String): Boolean = plumbingFencePrefixes.any { owner.startsWith(it) }

    private fun shouldScan(internalName: String): Boolean =
        internalName in auditedPublicClasses ||
            internalName in dispatchBridgeSupertypes ||
            scannedPrefixes.any { internalName.startsWith(it) }

    private fun toInternalClassName(
        modDir: Path,
        path: Path,
    ): String? {
        val name = path.fileName?.toString() ?: return null
        return if (name.endsWith(".class") && name != "module-info.class" && Files.isRegularFile(path)) {
            modDir
                .relativize(path)
                .toString()
                .replace('\\', '/')
                .removeSuffix(".class")
        } else {
            null
        }
    }
}

/** CLI entry point invoked by Gradle task `:sbob:core:generateJdkSinkCatalog`. */
internal object JdkSinkCatalogGeneratorMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val outPath = Path.of(args.firstOrNull() ?: "build/generated/jdk-sink-catalog.tsv")
        val targetHome = args.getOrNull(1)?.takeIf(String::isNotBlank)?.let(Path::of)
        JdkRuntimeIndex.open(targetHome).use { jdk ->
            val tsv = JdkSinkCatalogDeriver.generateTsv(jdk, emptySet())
            outPath.parent?.let { Files.createDirectories(it) }
            Files.writeString(outPath, tsv, StandardCharsets.UTF_8)
            println("Wrote derived JDK ${jdk.jdkVersion} sink catalog to $outPath")
        }
    }
}
