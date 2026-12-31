package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.runtime.internal.MazewallKernelEnforcementBackend
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Pluggable kernel enforcement SPI allowing deterministic host-safe verification alongside Linux native runs. */
public interface KernelEnforcementBackend {
    public fun probeCapabilities(): KernelFeatureMatrix

    public fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>)

    public fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
    )

    public fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
        denyExecute: Boolean,
        denyTcpBind: Boolean,
    ) {
        if (denyExecute || denyTcpBind) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "KernelEnforcementBackend must implement 4-arg applyProcessLandlockWriteAllowlist when denyExecute=$denyExecute or denyTcpBind=$denyTcpBind",
            )
        }
        applyProcessLandlockWriteAllowlist(writablePaths, tsync)
    }

    public fun applyPerTaskIoUringRestriction(allowConnect: Boolean)

    public fun hasActiveIoUringSqPollThread(): Boolean
}

/** Inputs to Stage K0 (`premain` / early GraalVM native startup) lockdown. */
public data class StageK0Request(
    public val profile: SbobJvmProfile,
    public val flagInput: StartupFlagCheckInput,
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val tempDir: Path = Path.of(System.getProperty("java.io.tmpdir", "/tmp")),
)

/** Ordered receipt emitted after Stage K0 finishes. */
public data class StageK0Receipt(
    public val plan: StageK0Plan,
    public val landlockApplied: Boolean,
    public val ioUringRestricted: Boolean,
    public val seccompApplied: Boolean,
)

/** Inputs to Stage K1 (`ApplicationReadyEvent` ratchet) lockdown. */
public data class StageK1Request(
    public val profile: SbobJvmProfile,
    public val activeProfiles: List<String> = emptyList(),
    public val environmentProperties: Map<String, String> = emptyMap(),
    public val envVars: Map<String, String> = emptyMap(),
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val procFdInfoDir: Path? = null,
    public val phase0ClassInitializer: (String) -> Unit = {},
)

/** Ordered receipt emitted after Stage K1 completes. */
public data class StageK1Receipt(
    public val plan: StageK1Plan,
    public val preInitializedClasses: List<String>,
    public val landlockTsyncApplied: Boolean,
    public val seccompTsyncApplied: Boolean,
)

/**
 * Shared Stage K0 & Stage K1 kernel lockdown coordinator enforcing ADR-001 ordering
 * (`Landlock -> PR_SET_NO_NEW_PRIVS / io_uring restrict -> Seccomp TSYNC`) across
 * both HotSpot `-javaagent` and GraalVM native binaries.
 */
public object SbobKernelLockdown {
    /** Returns the default live Linux [KernelEnforcementBackend]. */
    @JvmStatic
    @JvmOverloads
    public fun defaultBackend(procFdInfoDir: Path = Path.of("/proc/self/fdinfo")): KernelEnforcementBackend = MazewallKernelEnforcementBackend(procFdInfoDir)

    /** Engages Stage K0 fail-closed validation and process lockdown prior to `main()`. */
    @JvmStatic
    @JvmOverloads
    public fun engageStageK0(
        request: StageK0Request,
        backend: KernelEnforcementBackend = defaultBackend(),
    ): StageK0Receipt {
        rejectVirtualThread("Stage K0")
        JvmRuntimeFlagValidator.validateStartup(request.profile, request.flagInput)
        val plan = SbobPolicyCompiler.compileStageK0(request.profile, request.writableOverridePaths, request.tempDir)
        if (backend is MazewallKernelEnforcementBackend) {
            requireWxSupported(plan.seccompPolicy.allowMmapExec, "Stage K0")
        }
        val caps = backend.probeCapabilities()
        requireBaselineKernel(caps, request.profile, plan.requiresIoUringPerTaskRestriction)

        val denyExecute = dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_PROCESS_EXEC in request.profile.processEffects.absentAndDenied
        val denyTcpBind = dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in request.profile.processEffects.absentAndDenied
        val writePaths = plan.landlockWritePaths
        val applyLandlock = writePaths != null
        if (writePaths != null) {
            if (!caps.landlockSupported || caps.landlockAbiVersion < 1) {
                throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Landlock ABI v1+ is required for Stage K0 write-allowlist confinement " +
                        "(detected supported=${caps.landlockSupported}, abi=${caps.landlockAbiVersion})",
                )
            }
            // Seccomp already denies BIND/LISTEN on all kernels; Landlock NET_BIND_TCP is defense-in-depth on ABI v4+.
            val landlockDenyTcpBind = denyTcpBind && caps.landlockAbiVersion >= 4
            // Stage K0 runs with TSYNC on Landlock ABI v8+ (Linux 7.0+) so existing HotSpot threads are confined.
            backend.applyProcessLandlockWriteAllowlist(
                writablePaths = writePaths,
                tsync = caps.landlockTsyncSupported,
                denyExecute = denyExecute,
                denyTcpBind = landlockDenyTcpBind,
            )
        }
        if (plan.requiresIoUringPerTaskRestriction) {
            backend.applyPerTaskIoUringRestriction(plan.allowIoUringConnect)
        }
        backend.installProcessSeccomp(plan.seccompPolicy)
        return StageK0Receipt(
            plan = plan,
            landlockApplied = applyLandlock,
            ioUringRestricted = plan.requiresIoUringPerTaskRestriction,
            seccompApplied = true,
        )
    }

    /** Engages Stage K1 steady-state ratchet strictly after Phase-0 class pre-initialization. */
    @JvmStatic
    @JvmOverloads
    public fun engageStageK1(
        request: StageK1Request,
        backend: KernelEnforcementBackend = defaultBackend(request.procFdInfoDir ?: Path.of("/proc/self/fdinfo")),
    ): StageK1Receipt {
        rejectVirtualThread("Stage K1")
        JvmRuntimeFlagValidator.validateEnvironment(
            profile = request.profile,
            activeProfiles = request.activeProfiles,
            properties = request.environmentProperties,
            envVars = request.envVars,
            writableOverridePaths = request.writableOverridePaths,
        )
        val plan = SbobPolicyCompiler.compileStageK1(request.profile, request.writableOverridePaths)
        if (backend is MazewallKernelEnforcementBackend) {
            requireWxSupported(plan.seccompPolicy.allowMmapExec, "Stage K1")
        }
        for (internalClass in plan.phase0PreInitClasses) {
            request.phase0ClassInitializer(internalClass)
        }
        if (plan.verifyNoIoUringSqThread && detectSqThread(request.procFdInfoDir, backend)) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Active IORING_SETUP_SQPOLL kernel thread detected in /proc/self/fdinfo at Stage K1",
            )
        }
        val caps = backend.probeCapabilities()
        requireBaselineKernel(caps, request.profile, requiresAbiV8 = plan.verifyNoIoUringSqThread)
        val deniedOrDropped =
            request.profile.processEffects.absentAndDenied +
                request.profile.processEffects.steadyStatePostStartupDrop
        val denyExecute = dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_PROCESS_EXEC in deniedOrDropped
        val denyTcpBind = dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in deniedOrDropped
        val landlockTsync =
            applyStageK1Landlock(
                plan,
                request.profile.runtimeInvariants.landlockTsyncPolicy,
                caps,
                backend,
                denyExecute,
                denyTcpBind,
            )
        NativeLibraryLoadGuard.markSteadyState()
        backend.installProcessSeccomp(plan.seccompPolicy)
        return StageK1Receipt(
            plan = plan,
            preInitializedClasses = plan.phase0PreInitClasses,
            landlockTsyncApplied = landlockTsync,
            seccompTsyncApplied = true,
        )
    }

    private fun applyStageK1Landlock(
        plan: StageK1Plan,
        tsyncPolicy: LandlockTsyncPolicy,
        caps: KernelFeatureMatrix,
        backend: KernelEnforcementBackend,
        denyExecute: Boolean,
        denyTcpBind: Boolean,
    ): Boolean {
        val narrowed = plan.landlockNarrowedWritePaths ?: return false
        if (caps.landlockTsyncSupported) {
            backend.applyProcessLandlockWriteAllowlist(
                writablePaths = narrowed,
                tsync = true,
                denyExecute = denyExecute,
                denyTcpBind = denyTcpBind,
            )
            return true
        }
        return when (tsyncPolicy) {
            LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC ->
                throw SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Stage K1 Landlock TSYNC unavailable on ABI ${caps.landlockAbiVersion} under policy $tsyncPolicy",
                )
            LandlockTsyncPolicy.REQUIRE_TSYNC_FOR_PATH_SCOPED_K1 ->
                if (plan.requiresPathScopedLandlockTsync) {
                    throw SbobFailureException(
                        ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                        "Stage K1 Landlock TSYNC unavailable on ABI ${caps.landlockAbiVersion} under policy $tsyncPolicy",
                    )
                } else {
                    false
                }
            LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8 -> false
        }
    }

    private fun detectSqThread(
        overrideDir: Path?,
        backend: KernelEnforcementBackend,
    ): Boolean =
        if (overrideDir != null) {
            MazewallKernelEnforcementBackend.scanFdInfoDirForSqThread(overrideDir)
        } else {
            backend.hasActiveIoUringSqPollThread()
        }

    private fun isSubstrateVm(): Boolean =
        "runtime" == System.getProperty("org.graalvm.nativeimage.imagecode") &&
            "Substrate VM" == System.getProperty("java.vm.name")

    private fun requireWxSupported(
        allowMmapExec: Boolean,
        stageName: String,
    ) {
        if (!allowMmapExec && !isSubstrateVm()) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Refusing $stageName strict W^X (allowMmapExec = false) on HotSpot JVM; " +
                    "use allowMmapExec = true or GraalVM Native Image (Substrate VM)",
            )
        }
    }

    private fun rejectVirtualThread(stageName: String) {
        if (Thread.currentThread().isVirtual) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Refusing $stageName kernel installation on a virtual thread; call from a platform thread",
            )
        }
    }

    private fun requireBaselineKernel(
        caps: KernelFeatureMatrix,
        profile: SbobJvmProfile,
        requiresAbiV8: Boolean,
    ) {
        if (!caps.seccompSupported || !caps.seccompTsyncSupported) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Linux kernel with Seccomp-BPF and SECCOMP_FILTER_FLAG_TSYNC is required for SBoB enforcement",
            )
        }
        val needV8 =
            requiresAbiV8 ||
                profile.runtimeInvariants.landlockTsyncPolicy == LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC
        if (needV8 && !caps.landlockTsyncSupported) {
            throw SbobFailureException(
                ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                "Landlock ABI v8+ TSYNC is required (detected ABI ${caps.landlockAbiVersion})",
            )
        }
    }
}
