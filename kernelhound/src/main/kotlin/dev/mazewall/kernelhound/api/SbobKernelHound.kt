@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.internal.sbob.SbobReconciliationEnforcer
import dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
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
) : AssertionError(message)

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
     * effect omitted from [allowedEffects]:
     *
     * - [JvmEffect.JVM_EFFECT_PROCESS_EXEC] absent -> `forbidProcessExec(true)`
     * - [JvmEffect.JVM_EFFECT_NET_BIND_LISTEN] absent -> `forbidBindListen(true)`
     * - [JvmEffect.JVM_EFFECT_NET_ACCEPT] absent -> `forbidAccept(true)`
     * - [JvmEffect.JVM_EFFECT_NET_CONNECT_TCP] absent -> `forbidExternalNetwork(true)` and
     *   `forbidDnsLookups(true)` (conservatively enabled even when [JvmEffect.JVM_EFFECT_NET_DATAGRAM]
     *   is present, because `IoBoundarySpec.forbidDnsLookups` covers both TCP and UDP port 53 and
     *   omitting it would allow TCP port 53 `connect()` to bypass both rules; callers allowing
     *   [JvmEffect.JVM_EFFECT_NET_DATAGRAM] without [JvmEffect.JVM_EFFECT_NET_CONNECT_TCP] who
     *   specifically permit UDP DNS must override via `configure { it.forbidDnsLookups(false) }`)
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
     * - [JvmEffect.JVM_EFFECT_IO_URING] -> always sets `allowIoUring(false)` (even when present in
     *   [allowedEffects]), because [KernelHound] has no Linux 7.0+ `IORING_REGISTER_RESTRICTIONS`
     *   enforcement and `allowIoUring(true)` blinds all other `forbid*` rules on `io_uring` SQEs;
     *   callers intentionally disabling `io_uring` detection must explicitly opt in via
     *   `configure { it.allowIoUring(true) }`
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
     * - When [entrypointMethod] is non-null, selects the exact unique matching entry in
     *   [SbobLibraryManifest.entrypointEffects] (taking precedence over [steadyState]) and fails
     *   closed with [IllegalArgumentException] if blank, absent, or duplicated.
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
     * missing. Always sets `allowIoUring(false)` unless overridden in [configure]. Note that
     * [EnforcementControl.NO_NATIVE_FFI] maps only to `forbidNativeLibraryLoads(true)` because pure
     * FFM downcalls without loading a `.so` outside `${java.home}` are kernel-unobservable.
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
    ): T? = KernelHound.assertIoBoundaryValue(specFromAllowedEffects(allowedEffects), block)

    /**
     * Asserts that [block] stays within the kernel-observable ceiling compiled from [manifest]
     * (failing closed with [IllegalArgumentException] before starting the supervisor if
     * [entrypointMethod] is blank, unknown, or duplicated). Returns `null` only if skipped via
     * [OnUnsupportedPlatform].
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
     *
     * Note: the default `IoBoundarySpec.builder().build()` keeps `allowIoUring = false` and
     * `allowFileBackedMmap = false`; exceptions thrown by [block] or boundary
     * [MazewallAssertionError] failures take precedence over reconciliation.
     *
     * Throws [SbobEscapeAssertionError] when [failOnOutOfModelEscape] is enabled and any
     * out-of-model escape is observed, or when [SinkSiteReconciliationReport.primaryObservedCoveragePercent]
     * falls below [minPrimaryCoveragePercent].
     *
     * Returns a skipped [SbobCapturedExecution] (`skipped = true`) when skipped via
     * [OnUnsupportedPlatform] without `org.opentest4j` on the classpath.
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
            TestProfilerRuntime.checkPlatformGate(spec.onUnsupportedPlatform) &&
                (spec.maxDbBytesTransferred == null || TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform))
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
        val value = IoBoundaryEvaluator.execute(spec, recorder) { block.call() }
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
        for (effect in JvmEffect.entries) {
            if (effect !in allowedEffects) {
                builder = applyMissingEffect(builder, effect, allowedEffects)
            }
        }
        // Always fail closed on io_uring: KernelHound has no IORING_REGISTER_RESTRICTIONS
        // enforcement, so allowIoUring(true) blinds all other forbid* rules on io_uring SQEs.
        return builder.allowIoUring(false)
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
            // Conservative: forbidDnsLookups covers both TCP and UDP port 53, so omitting it when
            // NET_CONNECT_TCP is absent would let TCP port 53 connect() bypass both rules.
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP -> builder.forbidExternalNetwork(true).forbidDnsLookups(true)
            JvmEffect.JVM_EFFECT_NET_DATAGRAM -> builder.forbidDatagramSockets(true)
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET -> builder.forbidUnixDomainSockets(true)
            JvmEffect.JVM_EFFECT_FS_READ -> applyMissingFsRead(builder, allowedEffects)
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE -> applyMissingFsWrite(builder, allowedEffects)
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD -> builder.forbidNativeLibraryLoads(true)
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL -> builder
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX -> builder
            JvmEffect.JVM_EFFECT_IO_URING -> builder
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
