@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.sbob.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.BridgeAssertionError
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.sbob.internal.SbobReconciliationEnforcer
import dev.mazewall.kernelhound.sbob.internal.TestObservationRecorder
import dev.mazewall.kernelhound.spi.KernelHoundBridgeSpi
import dev.mazewall.sbob.core.ControlReadinessTier
import dev.mazewall.sbob.core.EnforcementControl
import dev.mazewall.sbob.core.RuntimeObservation
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.core.XrayEnforcementReadiness
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobLibraryManifest
import org.jetbrains.annotations.ApiStatus
import java.util.concurrent.Callable
import java.util.function.Consumer

// @ref: docs/architecture/proposal-testing-profiler.md

/** Assertion failure raised when live kernel observations escape or fail coverage against a static SBoB manifest. */
@MazewallExperimental
@ApiStatus.Experimental
public class SbobEscapeAssertionError(
    message: String,
    public val report: SinkSiteReconciliationReport,
) : BridgeAssertionError(message)

/** Result of executing a test block under [SbobKernelHound.captureAndReconcile]. */
@MazewallExperimental
@ApiStatus.Experimental
public data class SbobCapturedExecution<T>(
    public val value: T?,
    public val skipped: Boolean,
    public val observations: List<RuntimeObservation>,
    public val profileDocumentJson: String,
    public val reconciliationReport: SinkSiteReconciliationReport?,
)

/**
 * Compiles kernel-enforced [IoBoundarySpec] ceilings from static SBoB effect sets, library
 * manifests ([SbobLibraryManifest]), and Dependency X-Ray readiness verdicts
 * ([XrayEnforcementReadiness]), and reconciles live kernel observations against [SinkSiteManifest]s.
 */
@MazewallExperimental
@ApiStatus.Experimental
public object SbobKernelHound {
    private const val MAX_COVERAGE_PERCENT = 100.0

    /**
     * Compiles an [IoBoundarySpec] from [allowedEffects], forbidding every kernel-observable
     * effect omitted from [allowedEffects] using closed Policy ADTs.
     *
     * Always sets `allowIoUring(false)` unless overridden via [configure], because [KernelHound]
     * has no Linux 7.0+ `IORING_REGISTER_RESTRICTIONS` enforcement.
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
     * - When [entrypointMethod] is non-null, selects the exact unique matching entry in
     *   [SbobLibraryManifest.entrypointEffects] (taking precedence over [steadyState]) and fails
     *   closed with [IllegalArgumentException] if blank, absent, or duplicated.
     * - Otherwise, when [steadyState] is `true`, uses `steadyStateEffects ∩ ceilingEffects`.
     * - Otherwise, uses [SbobLibraryManifest.ceilingEffects].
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
     */
    @JvmStatic
    @JvmOverloads
    public fun specFromXrayReadiness(
        readiness: XrayEnforcementReadiness,
        maxAllowedTier: ControlReadinessTier = ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED,
        configure: Consumer<IoBoundarySpec.Builder> = Consumer {},
    ): IoBoundarySpec {
        var builder = IoBoundarySpec.builder().scopeName("xray-readiness")
        var netBuilder: NetworkPolicy.Builder? = null
        for (control in EnforcementControl.entries) {
            val status = readiness.statusFor(control)
            if (status.tier.rank > maxAllowedTier.rank) continue
            when (control) {
                EnforcementControl.NO_EXEC -> builder = builder.descendantPolicy(DescendantPolicy.ForbidExec)
                EnforcementControl.NO_NETWORK -> {
                    netBuilder =
                        NetworkPolicy
                            .builder()
                            .forbidExternalTcp(true)
                            .forbidDns(true)
                            .forbidBindListen(true)
                            .forbidAccept(true)
                            .forbidDatagrams(true)
                            .forbidUnixSockets(true)
                }
                EnforcementControl.READ_ONLY_FS -> builder = builder.diskPolicy(DiskPolicy.ReadOnly())
                EnforcementControl.NO_NATIVE_FFI -> builder = builder.forbidNativeLibraryLoads(true)
            }
        }
        netBuilder?.let { builder = builder.networkPolicy(it.build()) }
        val configured = builder.allowIoUring(false)
        configure.accept(configured)
        return configured.build()
    }

    /**
     * Asserts that [block] stays within the kernel-observable ceiling compiled from [allowedEffects].
     * Returns `null` only if skipped via [dev.mazewall.kernelhound.api.OnUnsupportedPlatform].
     */
    @JvmStatic
    @Throws(Exception::class)
    public fun <T> assertAllowedEffects(
        allowedEffects: Set<JvmEffect>,
        block: Callable<T>,
    ): T? = KernelHound.assertIoBoundaryValue(specFromAllowedEffects(allowedEffects), block)

    /**
     * Asserts that [block] stays within the kernel-observable ceiling compiled from [manifest].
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
        KernelHound.assertIoBoundaryValue(
            specFromLibraryManifest(
                manifest = manifest,
                entrypointMethod = entrypointMethod,
                steadyState = steadyState,
            ),
            block,
        )

    /**
     * Executes [block] under [KernelHound]'s `RULE_IO_BOUNDARY` trap, records scope-attributed
     * kernel syscall observations into a `ProfileDocument` v1 payload, parses them via
     * [SinkSiteReconciler.parseProfileDocumentJson], and reconciles them against [manifest].
     */
    @JvmStatic
    @JvmOverloads
    @Throws(Exception::class)
    public fun <T> captureAndReconcile(
        manifest: SinkSiteManifest,
        spec: IoBoundarySpec = IoBoundarySpec.builder().build(),
        failOnOutOfModelEscape: Boolean = true,
        minPrimaryCoveragePercent: Double = 0.0,
        block: Callable<T>,
    ): SbobCapturedExecution<T> {
        require(!minPrimaryCoveragePercent.isNaN() && minPrimaryCoveragePercent in 0.0..MAX_COVERAGE_PERCENT) {
            "minPrimaryCoveragePercent must be in 0.0..100.0, got $minPrimaryCoveragePercent"
        }
        val platformSupported =
            KernelHoundBridgeSpi.checkPlatformGate(spec.onUnsupportedPlatform) &&
                (spec.maxDbBytesTransferred == null || KernelHoundBridgeSpi.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform))
        if (!platformSupported) {
            return SbobCapturedExecution(
                value = null,
                skipped = true,
                observations = emptyList(),
                profileDocumentJson = "",
                reconciliationReport = null,
            )
        }
        val recorder = TestObservationRecorder()
        val value = KernelHoundBridgeSpi.executeWithObservationSink(spec, recorder) { block.call() }
        val profileJson = recorder.toProfileDocumentJson()
        val observations = SinkSiteReconciler.parseProfileDocumentJson(profileJson)
        val report = SinkSiteReconciler.reconcile(manifest, observations)
        SbobReconciliationEnforcer.enforceOrThrow(
            report = report,
            failOnOutOfModelEscape = failOnOutOfModelEscape,
            minPrimaryCoveragePercent = minPrimaryCoveragePercent,
        )
        return SbobCapturedExecution(
            value = value,
            skipped = false,
            observations = observations,
            profileDocumentJson = profileJson,
            reconciliationReport = report,
        )
    }

    private fun applyAllowedEffects(
        initialBuilder: IoBoundarySpec.Builder,
        allowedEffects: Set<JvmEffect>,
    ): IoBoundarySpec.Builder {
        var builder = initialBuilder
        val netMissing =
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN !in allowedEffects ||
                JvmEffect.JVM_EFFECT_NET_ACCEPT !in allowedEffects ||
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in allowedEffects ||
                JvmEffect.JVM_EFFECT_NET_DATAGRAM !in allowedEffects ||
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET !in allowedEffects
        if (netMissing) {
            val noTcp = JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in allowedEffects
            builder =
                builder.networkPolicy(
                    NetworkPolicy.Restricted(
                        forbidExternalTcp = noTcp,
                        forbidDns = noTcp,
                        forbidDatagrams = JvmEffect.JVM_EFFECT_NET_DATAGRAM !in allowedEffects,
                        forbidUnixSockets = JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET !in allowedEffects,
                        forbidBindListen = JvmEffect.JVM_EFFECT_NET_BIND_LISTEN !in allowedEffects,
                        forbidAccept = JvmEffect.JVM_EFFECT_NET_ACCEPT !in allowedEffects,
                    ),
                )
        }
        val hasRead = JvmEffect.JVM_EFFECT_FS_READ in allowedEffects
        val hasWrite = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in allowedEffects
        builder =
            when {
                !hasRead && !hasWrite -> builder.diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                hasRead && !hasWrite -> builder.diskPolicy(DiskPolicy.ReadOnly())
                else -> builder
            }
        if (JvmEffect.JVM_EFFECT_PROCESS_EXEC !in allowedEffects) {
            builder = builder.descendantPolicy(DescendantPolicy.ForbidExec)
        }
        if (JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD !in allowedEffects) {
            builder = builder.forbidNativeLibraryLoads(true)
        }
        // Always fail closed on io_uring: KernelHound has no IORING_REGISTER_RESTRICTIONS enforcement.
        return builder.allowIoUring(false)
    }

    private fun resolveManifestEffects(
        manifest: SbobLibraryManifest,
        entrypointMethod: String?,
        steadyState: Boolean,
    ): Set<JvmEffect> {
        if (entrypointMethod != null) {
            require(entrypointMethod.isNotBlank()) {
                "entrypointMethod must not be blank for library manifest '${manifest.module}'"
            }
            val matches = manifest.entrypointEffects.filter { it.method == entrypointMethod }
            require(matches.isNotEmpty()) {
                "Unknown entrypointMethod '$entrypointMethod' in library manifest '${manifest.module}'"
            }
            require(matches.size == 1) {
                "Duplicate entrypointMethod '$entrypointMethod' in library manifest '${manifest.module}' (${matches.size} entries)"
            }
            return matches.single().effects.toSet()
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
