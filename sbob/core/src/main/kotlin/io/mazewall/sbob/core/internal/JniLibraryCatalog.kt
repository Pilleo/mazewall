package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import java.util.Locale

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
        val phase0PreInitClass: String?,
        val jniUpcallTargets: List<String> = emptyList(),
        val expectedJarTokens: List<String> = emptyList(),
        val auditedClasses: Set<String>? = null,
    )

    data class BuiltinFfiModel(
        val catalogId: String,
        val callerSignature: String,
        val phase0Effects: Set<JvmEffect>,
        val steadyStateEffects: Set<JvmEffect>,
        val expectedJarTokens: List<String> = emptyList(),
    )

    private val tomcat11AuditedJniClasses =
        setOf(
            "org/apache/tomcat/jni/Buffer",
            "org/apache/tomcat/jni/CertificateVerifier",
            "org/apache/tomcat/jni/Library",
            "org/apache/tomcat/jni/LibraryNotFoundError",
            "org/apache/tomcat/jni/Pool",
            "org/apache/tomcat/jni/SSL",
            "org/apache/tomcat/jni/SSLConf",
            "org/apache/tomcat/jni/SSLContext",
            "org/apache/tomcat/jni/SSLSocket",
        )

    private val ioUringCatalogPattern = Regex("(?:^|[/_-])libnetty_transport_native_io_uring(?:[._-]|$)")
    private val epollCatalogPattern = Regex("(?:^|[/_-])libnetty_transport_native_epoll(?:[._-]|$)")

    private val commonNettyUnixUpcallTargets =
        listOf(
            "io/netty/channel/ChannelException",
            "io/netty/channel/DefaultFileRegion",
            "io/netty/channel/unix/Buffer",
            "io/netty/channel/unix/DatagramSocketAddress",
            "io/netty/channel/unix/DomainDatagramSocketAddress",
            "io/netty/channel/unix/ErrorsStaticallyReferencedJniMethods",
            "io/netty/channel/unix/FileDescriptor",
            "io/netty/channel/unix/LimitsStaticallyReferencedJniMethods",
            "io/netty/channel/unix/PeerCredentials",
            "io/netty/channel/unix/Socket",
        )

    val builtinFfiModels: List<BuiltinFfiModel> =
        listOf(
            BuiltinFfiModel(
                catalogId = "io.netty:netty-common:4.2:CleanerJava24Linker",
                callerSignature = "io/netty/util/internal/CleanerJava24Linker\$Holder#<clinit>()V",
                phase0Effects = emptySet(),
                steadyStateEffects = emptySet(),
                expectedJarTokens = listOf("netty-common"),
            ),
        )

    fun findBuiltinFfi(
        callerSignature: String,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): BuiltinFfiModel? {
        val owner = callerSignature.substringBefore('#')
        val model = builtinFfiModels.firstOrNull { it.callerSignature == callerSignature } ?: return null
        return model.takeIf { hasValidJarProvenance(owner, it.expectedJarTokens, appClasses, classToLibraryJar) }
    }

    val builtinModels: List<JniModel> =
        listOf(
            JniModel(
                catalogId = "io.netty:netty-transport-native-epoll:4.2",
                classPrefix = "io/netty/channel/epoll/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
                phase0PreInitClass = "io/netty/channel/epoll/Epoll",
                jniUpcallTargets =
                    commonNettyUnixUpcallTargets +
                        listOf(
                            "io/netty/channel/epoll/LinuxSocket",
                            "io/netty/channel/epoll/Native",
                            "io/netty/channel/epoll/NativeDatagramPacketArray\$NativeDatagramPacket",
                            "io/netty/channel/epoll/NativeStaticallyReferencedJniMethods",
                        ),
                expectedJarTokens = listOf("netty-transport-native-epoll", "netty-transport-classes-epoll"),
            ),
            JniModel(
                catalogId = "io.netty:netty-transport-native-io_uring:4.2",
                classPrefix = "io/netty/channel/uring/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                        JvmEffect.JVM_EFFECT_IO_URING,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                        JvmEffect.JVM_EFFECT_IO_URING,
                    ),
                phase0PreInitClass = "io/netty/channel/uring/IoUring",
                jniUpcallTargets =
                    commonNettyUnixUpcallTargets +
                        listOf(
                            "io/netty/channel/uring/CompletionQueue",
                            "io/netty/channel/uring/IoUringBufferRing",
                            "io/netty/channel/uring/Linux",
                            "io/netty/channel/uring/Native",
                            "io/netty/channel/uring/NativeStaticallyReferencedJniMethods",
                            "io/netty/channel/uring/SubmissionQueue",
                        ),
                expectedJarTokens = listOf("netty-transport-native-io_uring", "netty-transport-classes-io_uring"),
            ),
            JniModel(
                catalogId = "io.netty:netty-transport-native-unix-common:4.2",
                classPrefix = "io/netty/channel/unix/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                    ),
                phase0PreInitClass = null,
                expectedJarTokens = listOf("netty-transport-native-unix-common", "netty-transport-classes-unix-common"),
            ),
            JniModel(
                catalogId = "io.netty:netty-codec-native-quic:4.2",
                classPrefix = "io/netty/handler/codec/quic/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                        JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NET_ACCEPT,
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                    ),
                phase0PreInitClass = "io/netty/handler/codec/quic/Quic",
                expectedJarTokens = listOf("netty-codec-native-quic", "netty-codec-classes-quic"),
            ),
            JniModel(
                catalogId = "io.netty:netty-resolver-dns-native-macos:4.2",
                classPrefix = "io/netty/resolver/dns/macos/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                    ),
                phase0PreInitClass = null,
                expectedJarTokens = listOf("netty-resolver-dns-native-macos", "netty-resolver-dns-classes-macos"),
            ),
            JniModel(
                catalogId = "org.apache.tomcat.embed:tomcat-embed-core:11",
                classPrefix = "org/apache/tomcat/jni/",
                phase0Effects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                        JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                    ),
                steadyStateEffects =
                    setOf(
                        JvmEffect.JVM_EFFECT_FS_READ,
                    ),
                phase0PreInitClass = null,
                expectedJarTokens = listOf("tomcat-embed-core", "tomcat-jni"),
                auditedClasses = tomcat11AuditedJniClasses,
            ),
        )

    fun findBuiltinForClass(
        internalName: String,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): JniModel? {
        val model = builtinModels.firstOrNull { internalName.startsWith(it.classPrefix) } ?: return null
        if (model.auditedClasses != null && internalName !in model.auditedClasses) {
            return null
        }
        return model.takeIf { hasValidJarProvenance(internalName, it.expectedJarTokens, appClasses, classToLibraryJar) }
    }

    fun findMatchingCatalogId(entryPath: String): String {
        val fileName = entryPath.substringAfterLast('/').lowercase(Locale.ROOT)
        return when {
            ioUringCatalogPattern.containsMatchIn(fileName) -> "io.netty:netty-transport-native-io_uring:4.2"
            epollCatalogPattern.containsMatchIn(fileName) -> "io.netty:netty-transport-native-epoll:4.2"
            else -> "custom-jni"
        }
    }

    /**
     * Returns the most specific [EscapeKind.JNI_NATIVE_SUMMARY] waiver covering [methodSig]:
     * exact signature, then class-wide (`owner#*`), then the longest package prefix (`pkg/` + `**`).
     * Fails closed on tied/duplicate waivers at the maximum specificity.
     */
    fun resolveWaiver(
        methodSig: String,
        waivers: SbobWaivers,
    ): SbobWaivers.WaiverEntry? {
        val matches =
            waivers.waivers.filter {
                it.escapeKind == EscapeKind.JNI_NATIVE_SUMMARY && it.matchesCaller(methodSig)
            }
        if (matches.isEmpty()) return null
        val maxSpec = matches.maxOf(::specificity)
        val best = matches.filter { specificity(it) == maxSpec }
        if (best.size > 1) {
            val ids = best.map { it.id }.sorted()
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Ambiguous duplicate JNI_NATIVE_SUMMARY waivers $ids match '$methodSig'",
            )
        }
        return best.single()
    }

    fun resolveForNativeMethod(
        signature: String,
        waivers: SbobWaivers,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): JniModel? {
        val owner = signature.substringBefore('#')
        findBuiltinForClass(owner, appClasses, classToLibraryJar)?.let { return it }
        val waiver = resolveWaiver(signature, waivers) ?: return null
        return JniModel(
            catalogId = waiver.id,
            classPrefix = owner,
            phase0Effects = waiver.declaredEffects,
            steadyStateEffects = waiver.steadyStateEffects ?: waiver.declaredEffects,
            phase0PreInitClass = waiver.phase0PreInitClass,
            jniUpcallTargets = waiver.allowedTargets,
        )
    }

    private val phase0ClinitTokensByClass: Map<String, List<String>> =
        mapOf(
            "io/netty/channel/epoll/Native" to listOf("netty-transport-native-epoll", "netty-transport-classes-epoll"),
            "io/netty/channel/uring/Native" to listOf("netty-transport-native-io_uring", "netty-transport-classes-io_uring"),
            "io/netty/util/NetUtil" to listOf("netty-common"),
        )

    val phase0ClinitPreInitClasses: Set<String> = phase0ClinitTokensByClass.keys

    private val phase0StandaloneTokensByClass: Map<String, List<String>> =
        mapOf("io/netty/util/NetUtil" to listOf("netty-common"))

    fun collectPhase0ClinitPreInitClasses(
        reachableClasses: Set<String>,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): Set<String> =
        phase0ClinitTokensByClass
            .filter { (cls, tokens) -> cls in reachableClasses && hasValidJarProvenance(cls, tokens, appClasses, classToLibraryJar) }
            .keys
            .toSortedSet()

    fun collectPhase0PreInitClasses(
        reachableClasses: Set<String>,
        nativeMethods: Set<MethodSignature>,
        waivers: SbobWaivers,
        splitOnly: Boolean = false,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): Set<String> {
        val result = sortedSetOf<String>()
        builtinModels
            .filter { !splitOnly || it.steadyStateEffects != it.phase0Effects }
            .mapNotNullTo(result) { verifiedPreInitClass(it, reachableClasses, appClasses, classToLibraryJar) }
        if (!splitOnly) {
            phase0StandaloneTokensByClass.forEach { (cls, tokens) ->
                if (cls in reachableClasses && hasValidJarProvenance(cls, tokens, appClasses, classToLibraryJar)) {
                    result.add(cls)
                }
            }
        }
        nativeMethods
            .mapNotNull { resolveWaiver(it.toString(), waivers) }
            .filter { !splitOnly || it.steadyStateEffects != null }
            .mapNotNullTo(result) { it.phase0PreInitClass }
        return result
    }

    private fun verifiedPreInitClass(
        model: JniModel,
        reachableClasses: Set<String>,
        appClasses: Set<String>,
        classToLibraryJar: Map<String, String>,
    ): String? {
        val preInit = model.phase0PreInitClass ?: return null
        val preInitValid = hasValidJarProvenance(preInit, model.expectedJarTokens, appClasses, classToLibraryJar)
        val reachableValid =
            reachableClasses.any { cls ->
                cls.startsWith(model.classPrefix) && hasValidJarProvenance(cls, model.expectedJarTokens, appClasses, classToLibraryJar)
            }
        return preInit.takeIf { preInitValid && reachableValid }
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
        librarySummaries: LibraryCapabilityResolver.ResolvedLibrarySummaries = LibraryCapabilityResolver.ResolvedLibrarySummaries.EMPTY,
        appClasses: Set<String> = emptySet(),
        classToLibraryJar: Map<String, String> = emptyMap(),
    ): Set<JvmEffect> {
        val out = LinkedHashSet<JvmEffect>()
        for (handler in nettySteadyStateHandlers) {
            if (handler in reachableClasses && hierarchy.modelOf(handler) != null) {
                val model = findBuiltinForClass(handler, appClasses, classToLibraryJar)
                val isVerifiedNio =
                    handler == "io/netty/channel/nio/NioIoHandler" &&
                        hasValidJarProvenance(handler, listOf("netty-transport"), appClasses, classToLibraryJar)
                val raw =
                    when {
                        model != null -> model.steadyStateEffects
                        isVerifiedNio && JvmEffect.JVM_EFFECT_NET_ACCEPT in phaseAEffects -> setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT)
                        else -> emptySet()
                    }
                val capped = librarySummaries.capEffects(handler, raw, steadyState = true)
                capped.filterTo(out) { it in phaseAEffects }
            }
        }
        return out
    }

    private fun hasValidJarProvenance(
        internalClassName: String,
        expectedJarTokens: List<String>,
        appClasses: Set<String>,
        classToLibraryJar: Map<String, String>,
    ): Boolean =
        when {
            internalClassName in appClasses -> false
            classToLibraryJar.isEmpty() || expectedJarTokens.isEmpty() -> true
            else -> {
                val jarBase = classToLibraryJar[internalClassName]?.lowercase(Locale.ROOT)?.substringAfterLast('/')
                jarBase != null &&
                    expectedJarTokens.any { token ->
                        jarBase == "$token.jar" || jarBase.startsWith("$token-") || jarBase.startsWith("$token.")
                    }
            }
        }

    /**
     * Exact waivers win; otherwise the longest pattern wins. A matching `owner#*` is always longer than any
     * matching `pkg/` + `**` (whose prefix is a strict prefix of `owner`), so length orders class-wide before prefix.
     */
    private fun specificity(waiver: SbobWaivers.WaiverEntry): Int = if (waiver.isWildcard) waiver.caller.length else Int.MAX_VALUE
}
