package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobWaivers

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Modeled third-party JNI library catalog (Netty 4.2 Epoll, Netty 4.2 io_uring, Tomcat 11 APR/OpenSSL wrapper)
 * and waiver matching. Other native drivers (sqlite-jdbc, DuckDB, RocksDB, ...) are onboarded through
 * audited `JNI_NATIVE_SUMMARY` waivers rather than unverified built-in models.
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
        val lower = entryPath.lowercase()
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
        for (native in nativeMethods) {
            val waiver = resolveWaiver(native.toString(), waivers) ?: continue
            if (!splitOnly || waiver.steadyStateEffects != null) {
                waiver.phase0PreInitClass?.let(result::add)
            }
        }
        return result
    }

    /**
     * Exact waivers win; otherwise the longest pattern wins. A matching `owner#*` is always longer than any
     * matching `pkg/` + `**` (whose prefix is a strict prefix of `owner`), so length orders class-wide before prefix.
     */
    private fun specificity(waiver: SbobWaivers.WaiverEntry): Int = if (waiver.isWildcard) waiver.caller.length else Int.MAX_VALUE
}
