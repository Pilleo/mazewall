package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Modeled third-party JNI library catalog (Netty 4.2 Epoll, io_uring, unix-common, QUIC/BoringSSL,
 * macOS DNS resolver, and Tomcat 11 APR/OpenSSL wrapper) and waiver matching. Other native drivers
 * (sqlite-jdbc, DuckDB, RocksDB, ...) are onboarded through audited `JNI_NATIVE_SUMMARY` waivers rather
 * than unverified built-in models.
 */
internal object JniLibraryCatalog {
    data class JniModel(
        val catalogId: String,
        val classPrefix: String,
        val phase0Effects: Set<JvmEffect>,
        val steadyStateEffects: Set<JvmEffect>,
        val startupScratchUnpack: Boolean,
        val phase0PreInitClass: String?,
        val jniUpcallTargets: List<String> = emptyList(),
    )

    data class BuiltinFfiModel(
        val catalogId: String,
        val callerSignature: String,
        val phase0Effects: Set<JvmEffect>,
        val steadyStateEffects: Set<JvmEffect>,
    )

    val builtinFfiModels: List<BuiltinFfiModel> = listOf(
        BuiltinFfiModel(
            catalogId = "io.netty:netty-common:4.2:CleanerJava24Linker",
            callerSignature = "io/netty/util/internal/CleanerJava24Linker\$Holder#<clinit>()V",
            phase0Effects = emptySet(),
            steadyStateEffects = emptySet(),
        ),
    )

    fun findBuiltinFfi(callerSignature: String): BuiltinFfiModel? = builtinFfiModels.firstOrNull { it.callerSignature == callerSignature }

    val builtinModels: List<JniModel> = listOf(
        JniModel(
            catalogId = "io.netty:netty-transport-native-epoll:4.2",
            classPrefix = "io/netty/channel/epoll/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            ),
            startupScratchUnpack = true,
            phase0PreInitClass = "io/netty/channel/epoll/Epoll",
            jniUpcallTargets = listOf(
                "io/netty/channel/ChannelException",
                "io/netty/channel/DefaultFileRegion",
                "io/netty/channel/epoll/LinuxSocket",
                "io/netty/channel/epoll/Native",
                "io/netty/channel/epoll/NativeDatagramPacketArray\$NativeDatagramPacket",
                "io/netty/channel/epoll/NativeStaticallyReferencedJniMethods",
                "io/netty/channel/unix/Buffer",
                "io/netty/channel/unix/DatagramSocketAddress",
                "io/netty/channel/unix/DomainDatagramSocketAddress",
                "io/netty/channel/unix/ErrorsStaticallyReferencedJniMethods",
                "io/netty/channel/unix/FileDescriptor",
                "io/netty/channel/unix/LimitsStaticallyReferencedJniMethods",
                "io/netty/channel/unix/PeerCredentials",
                "io/netty/channel/unix/Socket",
            ),
        ),
        JniModel(
            catalogId = "io.netty:netty-transport-native-io_uring:4.2",
            classPrefix = "io/netty/channel/uring/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                JvmEffect.JVM_EFFECT_IO_URING,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                JvmEffect.JVM_EFFECT_IO_URING,
            ),
            startupScratchUnpack = true,
            phase0PreInitClass = "io/netty/channel/uring/IoUring",
        ),
        JniModel(
            catalogId = "io.netty:netty-transport-native-unix-common:4.2",
            classPrefix = "io/netty/channel/unix/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            ),
            startupScratchUnpack = false,
            phase0PreInitClass = null,
        ),
        JniModel(
            catalogId = "io.netty:netty-codec-native-quic:4.2",
            classPrefix = "io/netty/handler/codec/quic/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            ),
            startupScratchUnpack = false,
            phase0PreInitClass = null,
        ),
        JniModel(
            catalogId = "io.netty:netty-resolver-dns-native-macos:4.2",
            classPrefix = "io/netty/resolver/dns/macos/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            ),
            startupScratchUnpack = false,
            phase0PreInitClass = null,
        ),
        JniModel(
            catalogId = "org.apache.tomcat.embed:tomcat-embed-core:11",
            classPrefix = "org/apache/tomcat/jni/",
            phase0Effects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            ),
            steadyStateEffects = setOf(
                JvmEffect.JVM_EFFECT_FS_READ,
            ),
            startupScratchUnpack = false,
            phase0PreInitClass = null,
        ),
    )

    fun findBuiltinForClass(internalClassName: String): JniModel? = builtinModels.firstOrNull { model -> internalClassName.startsWith(model.classPrefix) }

    fun findMatchingCatalogId(entryPath: String): String {
        val lower = entryPath.lowercase(java.util.Locale.ROOT)
        return when {
            lower.contains("io_uring") || lower.contains("uring") -> "io.netty:netty-transport-native-io_uring:4.2"
            lower.contains("epoll") -> "io.netty:netty-transport-native-epoll:4.2"
            else -> "custom-jni"
        }
    }

    /**
     * Returns the most specific [EscapeKind.JNI_NATIVE_SUMMARY] waiver covering [methodSig]:
     * exact signature, then class-wide (`owner#*`), then the longest package prefix (`pkg/` + `**`).
     */
    fun resolveWaiver(
        methodSig: String,
        waivers: SbobWaivers,
    ): SbobWaivers.WaiverEntry? =
        waivers.waivers
            .filter { it.escapeKind == EscapeKind.JNI_NATIVE_SUMMARY && it.matchesCaller(methodSig) }
            .maxByOrNull(::specificity)

    fun resolveForNativeMethod(
        methodSig: String,
        waivers: SbobWaivers,
    ): JniModel? {
        val owner = methodSig.substringBefore('#')
        findBuiltinForClass(owner)?.let { return it }
        val waiver = resolveWaiver(methodSig, waivers) ?: return null
        return JniModel(
            catalogId = waiver.id,
            classPrefix = owner,
            phase0Effects = waiver.declaredEffects,
            steadyStateEffects = waiver.steadyStateEffects ?: waiver.declaredEffects,
            startupScratchUnpack = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in waiver.declaredEffects,
            phase0PreInitClass = waiver.phase0PreInitClass,
            jniUpcallTargets = waiver.allowedTargets,
        )
    }

    val phase0ClinitPreInitClasses: Set<String> =
        setOf(
            "io/netty/channel/epoll/Native",
            "io/netty/channel/uring/Native",
            "io/netty/util/NetUtil",
        )

    private val phase0StandalonePreInitClasses: Set<String> = setOf("io/netty/util/NetUtil")

    fun collectPhase0PreInitClasses(
        reachableClasses: Set<String>,
        nativeMethods: Set<MethodSignature>,
        waivers: SbobWaivers,
        splitOnly: Boolean = false,
    ): Set<String> {
        val result = sortedSetOf<String>()
        for (model in builtinModels) {
            val preInit = model.phase0PreInitClass ?: continue
            if (splitOnly && model.steadyStateEffects == model.phase0Effects) {
                continue
            }
            if (reachableClasses.any { it.startsWith(model.classPrefix) }) {
                result.add(preInit)
            }
        }
        if (!splitOnly) {
            result.addAll(phase0StandalonePreInitClasses.filter { it in reachableClasses })
        }
        for (native in nativeMethods) {
            val waiver = resolveWaiver(native.toString(), waivers) ?: continue
            if (!splitOnly || waiver.steadyStateEffects != null) {
                waiver.phase0PreInitClass?.let(result::add)
            }
        }
        return result
    }

    private val nettySteadyStateHandlers: List<String> =
        listOf(
            "io/netty/channel/nio/NioIoHandler",
            "io/netty/channel/epoll/EpollIoHandler",
            "io/netty/channel/uring/IoUringIoHandler",
        )

    fun collectNettySteadyStateEffects(
        reachableClasses: Set<String>,
        phaseAEffects: Set<JvmEffect>,
        hierarchy: HierarchyIndex,
    ): Set<JvmEffect> {
        val out = LinkedHashSet<JvmEffect>()
        for (handler in nettySteadyStateHandlers) {
            if (handler in reachableClasses && hierarchy.modelOf(handler) != null) {
                val model = findBuiltinForClass(handler)
                if (model != null) {
                    out.addAll(model.steadyStateEffects)
                } else if (JvmEffect.JVM_EFFECT_NET_ACCEPT in phaseAEffects) {
                    out.add(JvmEffect.JVM_EFFECT_NET_ACCEPT)
                }
            }
        }
        return out
    }

    /**
     * Exact waivers win; otherwise the longest pattern wins. A matching `owner#*` is always longer than any
     * matching `pkg/` + `**` (whose prefix is a strict prefix of `owner`), so length orders class-wide before prefix.
     */
    private fun specificity(waiver: SbobWaivers.WaiverEntry): Int = if (waiver.isWildcard) waiver.caller.length else Int.MAX_VALUE
}
