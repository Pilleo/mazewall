package io.mazewall.sbob.graalvm.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Built-in JNI/FFI models and supertype sink resolution for GraalVM Path B,
 * mirroring `:sbob:core`'s `JniLibraryCatalog` and `BytecodeLookupHelpers.walkSupertypesForSink`.
 */
internal object GraalNativeCatalog {
    private const val VERSION_SUFFIX = "-[0-9]+(?:\\.[0-9]+)*(?:[.-](?!jar(?:[.-]|$))(?:[0-9]+|[a-z][a-z0-9]*))*\\.jar$"

    private val jniEpollEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
        )

    private val jniUringEffects: Set<JvmEffect> = jniEpollEffects + JvmEffect.JVM_EFFECT_IO_URING

    private val jniUnixCommonEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_FS_READ,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )

    private val jniQuicEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_FS_READ,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        )

    private val jniMacosDnsEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_FS_READ,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        )

    private val jniTomcatAprEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_FS_READ,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
        )

    private val builtinJniPrefixes: List<Pair<String, Set<JvmEffect>>> =
        listOf(
            "io/netty/channel/epoll/" to jniEpollEffects,
            "io/netty/channel/uring/" to jniUringEffects,
            "io/netty/channel/unix/" to jniUnixCommonEffects,
            "io/netty/handler/codec/quic/" to jniQuicEffects,
            "io/netty/resolver/dns/macos/" to jniMacosDnsEffects,
            "org/apache/tomcat/jni/" to jniTomcatAprEffects,
        )

    private val builtinFfiModels: Map<String, BuiltinJarSpec> =
        mapOf(
            "io/netty/util/internal/CleanerJava24Linker\$Holder#<clinit>()V" to
                BuiltinJarSpec(
                    token = "netty-common",
                    primaryCoord = "io.netty:netty-common",
                    allowedShadedCoords = setOf("org.jctools:jctools-core", "org.jctools:jctools-core-jdk11"),
                ),
        )

    fun builtinJniForClass(owner: String): Set<JvmEffect> = builtinJniPrefixes.firstOrNull { (prefix, _) -> owner.startsWith(prefix) }?.second.orEmpty()

    fun isBuiltinFfiCaller(
        callerSignature: String,
        universe: ClasspathUniverse?,
    ): Boolean {
        val spec = builtinFfiModels[callerSignature] ?: return false
        val owner = callerSignature.substringBefore('#')
        val definingJar =
            universe
                ?.takeIf { owner !in it.appClassNames && owner in it.libraryClassNames }
                ?.findDefiningLibraryJar(owner)
                ?.takeIf { it.isNotBlank() }
                ?: return false
        return isMatchingBuiltinJar(definingJar, spec, universe)
    }

    private fun isMatchingBuiltinJar(
        definingJar: String,
        spec: BuiltinJarSpec,
        universe: ClasspathUniverse,
    ): Boolean {
        val coords = universe.libraryJarMavenCoordinates(definingJar)
        if (coords.isNotEmpty()) {
            return spec.primaryCoord in coords && coords.all { it == spec.primaryCoord || it in spec.allowedShadedCoords }
        }
        val jarBase = definingJar.lowercase(java.util.Locale.ROOT).substringAfterLast('/')
        val groupId = spec.primaryCoord.substringBefore(':')
        val versionedJarRegex = Regex("^${Regex.escape(spec.token)}$VERSION_SUFFIX")
        val quarkusJarRegex = Regex("^${Regex.escape("$groupId.${spec.token}")}$VERSION_SUFFIX")
        return jarBase == "${spec.token}.jar" || versionedJarRegex.matches(jarBase) || quarkusJarRegex.matches(jarBase)
    }

    fun isJdkOrSvmOwner(owner: String): Boolean =
        owner.startsWith("java/") ||
            owner.startsWith("javax/") ||
            owner.startsWith("jdk/") ||
            owner.startsWith("sun/") ||
            owner.startsWith("com/sun/") ||
            owner.startsWith("com/oracle/svm/") ||
            owner.startsWith("org/graalvm/")

    fun isJdkOwner(owner: String): Boolean =
        owner.startsWith("java/") ||
            owner.startsWith("javax/") ||
            owner.startsWith("jdk/") ||
            owner.startsWith("sun/") ||
            owner.startsWith("com/sun/")

    fun loadClassModel(
        internalName: String,
        cache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
    ): ClassModel? {
        cache[internalName]?.let { return it }
        val bytes = universe?.findClassBytes(internalName) ?: return null
        return ClassFile.of().parse(bytes).also { cache[internalName] = it }
    }

    fun effectsForCallWithSupertypes(
        callee: MethodSignature,
        cache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
        exactLookup: (String) -> Set<JvmEffect>,
    ): Set<JvmEffect> {
        val direct = exactLookup(callee.toString())
        if (direct.isNotEmpty()) {
            return direct
        }
        val seen = HashSet<String>()
        val missing = HashSet<String>()
        val queue = ArrayDeque<String>()
        queue.addLast(callee.owner)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            if (!seen.add(current)) {
                continue
            }
            if (current != callee.owner) {
                val inherited = exactLookup(MethodSignature(current, callee.name, callee.descriptor).toString())
                if (inherited.isNotEmpty()) {
                    return inherited
                }
            }
            val model = loadClassModelWithJdk(current, cache, universe, missing) ?: continue
            model.superclass().ifPresent { queue.addLast(it.asInternalName()) }
            model.interfaces().forEach { queue.addLast(it.asInternalName()) }
        }
        return emptySet()
    }

    private fun loadClassModelWithJdk(
        internalName: String,
        cache: MutableMap<String, ClassModel>,
        universe: ClasspathUniverse?,
        missing: MutableSet<String>,
    ): ClassModel? {
        cache[internalName]?.let { return it }
        if (internalName in missing) {
            return null
        }
        val bytes =
            universe?.findClassBytes(internalName)
                ?: if (isJdkOwner(internalName)) {
                    ClassLoader.getPlatformClassLoader().getResourceAsStream("$internalName.class")?.use { it.readAllBytes() }
                } else {
                    null
                }
        return if (bytes == null) {
            missing.add(internalName)
            null
        } else {
            ClassFile.of().parse(bytes).also { cache[internalName] = it }
        }
    }

    private data class BuiltinJarSpec(
        val token: String,
        val primaryCoord: String,
        val allowedShadedCoords: Set<String> = emptySet(),
    )
}
