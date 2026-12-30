@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.sbob.core.ControlReadinessTier
import io.mazewall.sbob.core.EnforcementControl
import io.mazewall.sbob.core.XrayEnforcementReadiness
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobLibraryManifest
import org.jetbrains.annotations.ApiStatus
import java.util.concurrent.Callable
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Compiles kernel-enforced [IoBoundarySpec] ceilings from static SBoB effect sets, library
 * manifests ([SbobLibraryManifest]), and Dependency X-Ray readiness verdicts
 * ([XrayEnforcementReadiness]).
 */
@MazewallExperimental
@ApiStatus.Experimental
public object SbobTestProfiler {
    /**
     * Compiles an [IoBoundarySpec] from [allowedEffects], forbidding every kernel-observable
     * effect omitted from [allowedEffects]:
     *
     * - [JvmEffect.JVM_EFFECT_PROCESS_EXEC] absent -> `forbidProcessExec(true)`
     * - [JvmEffect.JVM_EFFECT_NET_BIND_LISTEN] absent -> `forbidBindListen(true)`
     * - [JvmEffect.JVM_EFFECT_NET_ACCEPT] absent -> `forbidAccept(true)`
     * - [JvmEffect.JVM_EFFECT_NET_CONNECT_TCP] absent -> `forbidExternalNetwork(true)`
     * - [JvmEffect.JVM_EFFECT_NET_CONNECT_TCP] and [JvmEffect.JVM_EFFECT_NET_DATAGRAM] both absent ->
     *   `forbidDnsLookups(true)` (keeping UDP/TCP port 53 lookups aligned with whichever transport is allowed)
     * - [JvmEffect.JVM_EFFECT_NET_DATAGRAM] absent -> `forbidDatagramSockets(true)`
     * - [JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET] absent -> `forbidUnixDomainSockets(true)`
     * - [JvmEffect.JVM_EFFECT_FS_READ] and [JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE] both absent ->
     *   `forbidDiskIo(enabled = true, ignoreClasspathJars = true)`
     * - [JvmEffect.JVM_EFFECT_FS_READ] present and [JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE] absent ->
     *   `forbidDiskWritesOnly(true)`
     * - [JvmEffect.JVM_EFFECT_FS_READ] absent and [JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE] present ->
     *   kernel asymmetry: [IoBoundarySpec] cannot forbid reads independently of writes, so neither
     *   disk flag is enabled to avoid silently forbidding allowed writes
     * - [JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD] absent -> `forbidNativeLibraryLoads(true)`
     * - [JvmEffect.JVM_EFFECT_FFI_DOWNCALL] -> pure FFM downcalls are kernel-unobservable unless they
     *   issue a trapped syscall
     * - [JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX] -> attach sockets use `AF_UNIX` and JMX listeners use
     *   `bind`/`listen`, enforced when [JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET] or
     *   [JvmEffect.JVM_EFFECT_NET_BIND_LISTEN] are absent
     * - [JvmEffect.JVM_EFFECT_IO_URING] absent -> `allowIoUring(false)` (explicit fail-closed default);
     *   present -> `allowIoUring(true)` (disables `UNOBSERVABLE_IO_URING_BYPASS` blind-spot failure for
     *   the scope unless overridden in [configure])
     *
     * [configure] runs after all derived defaults so callers can customize `scopeName`, `dbPorts`,
     * `allowReadOnlyPathPrefixes`, `onUnsupportedPlatform`, or individual rules.
     */
    @JvmStatic
    @JvmOverloads
    public fun specFromAllowedEffects(
        allowedEffects: Set<JvmEffect>,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        val builder = applyAllowedEffects(IoBoundarySpec.builder().scopeName("sbob-allowed-effects"), allowedEffects)
        configure.accept(builder)
        return builder.build()
    }

    /**
     * Compiles an [IoBoundarySpec] from [manifest].
     *
     * - When [entrypointMethod] is non-null, selects the exact matching entry in
     *   [SbobLibraryManifest.entrypointEffects] and fails closed with [IllegalArgumentException] if absent.
     * - Otherwise, when [steadyState] is `true`, uses `steadyStateEffects ∩ ceilingEffects`
     *   (matching [SbobLibraryManifest.toCapabilitySummary]).
     * - Otherwise, uses [SbobLibraryManifest.ceilingEffects].
     *
     * [configure] runs after all derived defaults so callers can add `dbPorts`,
     * `allowReadOnlyPathPrefixes`, `scopeName`, or `onUnsupportedPlatform`.
     */
    @JvmStatic
    @JvmOverloads
    public fun specFromLibraryManifest(
        manifest: SbobLibraryManifest,
        entrypointMethod: String? = null,
        steadyState: Boolean = true,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        val allowedEffects = resolveManifestEffects(manifest, entrypointMethod, steadyState)
        val initial = IoBoundarySpec.builder().scopeName(defaultManifestScopeName(manifest, entrypointMethod))
        val builder = applyAllowedEffects(initial, allowedEffects)
        configure.accept(builder)
        return builder.build()
    }

    /**
     * Compiles an [IoBoundarySpec] from Dependency X-Ray [readiness], enabling each
     * [EnforcementControl] whose [ControlReadinessTier.rank] is `<= maxAllowedTier.rank`.
     *
     * Fails closed via [XrayEnforcementReadiness.statusFor] if any [EnforcementControl] entry is
     * missing. Always sets `allowIoUring(false)` unless overridden in [configure].
     */
    @JvmStatic
    @JvmOverloads
    public fun specFromXrayReadiness(
        readiness: XrayEnforcementReadiness,
        maxAllowedTier: ControlReadinessTier = ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        var builder = IoBoundarySpec.builder().scopeName("xray-readiness")
        for (control in EnforcementControl.entries) {
            val status = readiness.statusFor(control)
            if (status.tier.rank > maxAllowedTier.rank) continue
            builder =
                when (control) {
                    EnforcementControl.NO_EXEC -> builder.forbidProcessExec(true)
                    EnforcementControl.NO_NETWORK ->
                        builder
                            .forbidExternalNetwork(true)
                            .forbidDnsLookups(true)
                            .forbidBindListen(true)
                            .forbidAccept(true)
                            .forbidDatagramSockets(true)
                            .forbidUnixDomainSockets(true)

                    EnforcementControl.READ_ONLY_FS -> builder.forbidDiskWritesOnly(true)
                    EnforcementControl.NO_NATIVE_FFI -> builder.forbidNativeLibraryLoads(true)
                }
        }
        val configured = builder.allowIoUring(false)
        configure.accept(configured)
        return configured.build()
    }

    /**
     * Asserts that [block] stays within the kernel-observable ceiling compiled from [allowedEffects].
     * Returns `null` only if skipped via [OnUnsupportedPlatform].
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> assertAllowedEffects(
        allowedEffects: Set<JvmEffect>,
        block: Callable<T>,
    ): T? = TestProfiler.assertIoBoundaryValue(specFromAllowedEffects(allowedEffects), block)

    /**
     * Asserts that [block] stays within the kernel-observable ceiling compiled from [manifest]
     * (failing closed with [IllegalArgumentException] before starting the supervisor if
     * [entrypointMethod] is unknown). Returns `null` only if skipped via [OnUnsupportedPlatform].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun <T> assertLibraryManifest(
        manifest: SbobLibraryManifest,
        entrypointMethod: String? = null,
        steadyState: Boolean = true,
        block: Callable<T>,
    ): T? =
        TestProfiler.assertIoBoundaryValue(
            specFromLibraryManifest(
                manifest = manifest,
                entrypointMethod = entrypointMethod,
                steadyState = steadyState,
            ),
            block,
        )

    private fun applyAllowedEffects(
        initialBuilder: IoBoundarySpec.Builder,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder {
        var builder = initialBuilder
        for (effect in JvmEffect.entries) {
            if (effect !in allowedEffects) {
                builder = applyMissingEffect(builder, effect, allowedEffects)
            }
        }
        return builder.allowIoUring(JvmEffect.JVM_EFFECT_IO_URING in allowedEffects)
    }

    private fun applyMissingEffect(
        builder: IoBoundarySpec.Builder,
        effect: JvmEffect,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder =
        when (effect) {
            JvmEffect.JVM_EFFECT_PROCESS_EXEC -> builder.forbidProcessExec(true)
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN -> builder.forbidBindListen(true)
            JvmEffect.JVM_EFFECT_NET_ACCEPT -> builder.forbidAccept(true)
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP -> applyMissingTcpConnect(builder, allowedEffects)
            JvmEffect.JVM_EFFECT_NET_DATAGRAM -> builder.forbidDatagramSockets(true)
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET -> builder.forbidUnixDomainSockets(true)
            JvmEffect.JVM_EFFECT_FS_READ -> applyMissingFsRead(builder, allowedEffects)
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE -> applyMissingFsWrite(builder, allowedEffects)
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD -> builder.forbidNativeLibraryLoads(true)
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL -> builder
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX -> builder
            JvmEffect.JVM_EFFECT_IO_URING -> builder.allowIoUring(false)
        }

    private fun applyMissingTcpConnect(
        builder: IoBoundarySpec.Builder,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder {
        val withNetwork = builder.forbidExternalNetwork(true)
        return if (JvmEffect.JVM_EFFECT_NET_DATAGRAM !in allowedEffects) {
            withNetwork.forbidDnsLookups(true)
        } else {
            withNetwork
        }
    }

    private fun applyMissingFsRead(
        builder: IoBoundarySpec.Builder,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder =
        if (JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE !in allowedEffects) {
            // Kernel asymmetry: when FS_READ is absent and FS_WRITE_MUTATE is present,
            // IoBoundarySpec cannot forbid reads without forbidding allowed writes.
            builder.forbidDiskIo(enabled = true, ignoreClasspathJars = true)
        } else {
            builder
        }

    private fun applyMissingFsWrite(
        builder: IoBoundarySpec.Builder,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder =
        if (JvmEffect.JVM_EFFECT_FS_READ in allowedEffects) {
            builder.forbidDiskWritesOnly(true)
        } else {
            builder
        }

    private fun resolveManifestEffects(
        manifest: SbobLibraryManifest,
        entrypointMethod: String?,
        steadyState: Boolean,
    ): Set<JvmEffect> {
        if (entrypointMethod != null) {
            val entry =
                manifest.entrypointEffects.firstOrNull { it.method == entrypointMethod }
                    ?: throw IllegalArgumentException(
                        "Unknown entrypointMethod '$entrypointMethod' in library manifest '${manifest.module}'",
                    )
            return entry.effects.toSet()
        }
        val ceiling = manifest.ceilingEffects.toSet()
        return if (steadyState) {
            manifest.steadyStateEffects.filter { it in ceiling }.toSet()
        } else {
            ceiling
        }
    }

    private fun defaultManifestScopeName(
        manifest: SbobLibraryManifest,
        entrypointMethod: String?,
    ): String {
        val base =
            if (manifest.module.isNotBlank()) {
                "sbob:${manifest.module}"
            } else {
                "sbob-library-manifest"
            }
        return if (entrypointMethod != null && entrypointMethod.isNotBlank()) "$base#$entrypointMethod" else base
    }
}
