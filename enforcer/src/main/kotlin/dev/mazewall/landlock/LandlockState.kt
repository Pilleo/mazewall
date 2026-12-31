package dev.mazewall.landlock

import dev.mazewall.enforcer.api.KernelCapability
import dev.mazewall.enforcer.api.KernelFeatureSnapshot
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.CleanupFailures
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close

/**
 * States representing the configuration and application of a Landlock ruleset.
 */
internal sealed interface LandlockState {
    /** The Landlock ruleset configuration session has not started. */
    data object Uninitialized : LandlockState

    /** Creating the ruleset file descriptor via landlock_create_ruleset. */
    data class CreatingRuleset(
        val abi: Int,
    ) : LandlockState

    /** Ruleset FD created, adding classpath and user-defined path rules. */
    data class ConfiguringRuleset(
        val rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
        val abi: Int,
    ) : LandlockState

    /** Enabling no_new_privs and restricting the thread. */
    data class Enforcing(
        val rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
    ) : LandlockState

    /** Ruleset applied successfully to the thread. */
    data object Applied : LandlockState

    /**
     * Sandboxing session failed; stores the error that occurred.
     * Specifically handles all [Throwable] types to ensure native FFM and
     * unexpected JVM errors are strictly recorded.
     */
    data class Failed(
        val error: Throwable,
        /** Last successfully entered lifecycle phase before this failure. */
        val previous: LandlockState? = null,
    ) : LandlockState
}

/**
 * Marker interfaces representing compile-time mutability states of a Landlock ruleset.
 */
internal sealed interface RulesetState {
    public interface Building : RulesetState

    public interface Sealed : RulesetState
}

/**
 * A type-safe wrapper for a Landlock ruleset file descriptor, parameterized
 * by its mutability state [S] to prevent post-enforcement rule modifications.
 */
internal class LandlockRuleset<out S : RulesetState> internal constructor(
    public val fd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
    val native: NativeEngine = LinuxNative.snapshot(),
)

/**
 * Compiler-enforced type-state lifecycle for Landlock sandboxing.
 */
internal sealed interface LandlockLifecycle {
    val diagnosticState: LandlockState

    /** Ruleset FD created, ready to add classpath and user rules. */
    class RulesetCreated(
        val ruleset: LandlockRuleset<RulesetState.Building>,
        val abi: Int,
        val policy: PolicyDefinition<*>?,
    ) : LandlockLifecycle {
        override val diagnosticState: LandlockState = LandlockState.ConfiguringRuleset(ruleset.fd, abi)

        fun addRules(arena: NativeArena): RulesAdded {
            val allFsRead = Landlock.LANDLOCK_ACCESS_FS_READ_FILE or Landlock.LANDLOCK_ACCESS_FS_READ_DIR
            val classpathFlags = allFsRead or Landlock.LANDLOCK_ACCESS_FS_EXECUTE
            with(arena) {
                if (policy == null || LandlockRules.handlesFilesystemWhenApplied(policy)) {
                    Landlock.addJvmClasspathRules(ruleset, classpathFlags)
                }
                if (policy != null) {
                    Landlock.applyUserRules(ruleset, policy, abi, allFsRead)
                }
            }
            return RulesAdded(ruleset)
        }
    }

    /** Rules added, ready to restrict the thread. */
    class RulesAdded(
        val ruleset: LandlockRuleset<RulesetState.Building>,
    ) : LandlockLifecycle {
        override val diagnosticState: LandlockState = LandlockState.Enforcing(ruleset.fd)

        fun tryRestrictSelf(
            processWide: Boolean = false,
            onRestrictionApplied: () -> Unit = {},
        ): LandlockRestrictOutcome = Landlock.tryEnforceRuleset(ruleset, processWide, onRestrictionApplied)

        fun restrictSelf(processWide: Boolean = false): Restricted {
            val _ = Landlock.enforceRuleset(ruleset, processWide)
            return Restricted
        }
    }

    /** Ruleset successfully enforced and thread restricted. */
    data object Restricted : LandlockLifecycle {
        override val diagnosticState: LandlockState = LandlockState.Applied
    }
}

internal enum class LandlockIpcScope(
    val kernelMask: Long,
) {
    NONE(0L),
    ABSTRACT_UNIX_SOCKET(1L shl 0), // LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
    SIGNALS(1L shl 1), // LANDLOCK_SCOPE_SIGNAL
    SIGNALS_AND_ABSTRACT_UNIX((1L shl 0) or (1L shl 1)),
}

internal class LandlockSession(
    private val policy: PolicyDefinition<*>? = null,
    private val processWide: Boolean = false,
    private val onRestrictionApplied: () -> Unit = {},
    private val fallback: Platform.FallbackBehavior = Platform.configuredFallback(),
    private val native: NativeEngine = LinuxNative.snapshot(),
    private val capabilities: KernelFeatureSnapshot = Platform.featureSnapshot,
    private val ipcScope: LandlockIpcScope = LandlockIpcScope.NONE,
    private val allowThreadLocalIpcScope: Boolean = false,
) {
    init {
        require(
            ipcScope == LandlockIpcScope.NONE ||
                (fallback == Platform.FallbackBehavior.FAIL && (processWide || allowThreadLocalIpcScope)),
        ) {
            "Landlock IPC scoping requires failure-closed fallback and process-wide or explicit thread-local application"
        }
    }

    var state: LandlockState = LandlockState.Uninitialized
        private set

    fun applyRuleset() {
        tryApplyRuleset().orThrow()
    }

    @IgnorableReturnValue
    private fun closeActiveRuleset(primary: Throwable? = null): Boolean {
        val fd =
            when (val current = state) {
                is LandlockState.ConfiguringRuleset -> current.rulesetFd
                is LandlockState.Enforcing -> current.rulesetFd
                LandlockState.Uninitialized,
                is LandlockState.CreatingRuleset,
                LandlockState.Applied,
                is LandlockState.Failed,
                -> return false
            }
        val cleanup = ResourceRetirement()
        cleanup.attempt { fd.close(native.fileSystem) }
        val closeFailure = cleanup.finishFailure() ?: return false
        if (primary == null) throw closeFailure
        val merged = CleanupFailures.merge(primary, closeFailure)
        if (merged !== primary) throw merged
        return true
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record LandlockState.Failed and close ruleset FD on any Throwable; rethrow fatal Error.
    fun tryApplyRuleset(): LandlockApplyResult {
        try {
            return when (val capability = capabilities.landlockCapability) {
                is KernelCapability.Available -> applyAvailableAbi(capability.value)
                KernelCapability.Unsupported -> applyUnsupportedAbi()
                is KernelCapability.Rejected -> rejectCapability(capability.errno)
                is KernelCapability.ProbeFailed -> rejectInstallFailure(capability.cause)
            }
        } catch (expectedInstallFailure: Exception) {
            return rejectInstallFailure(expectedInstallFailure)
        } catch (expectedFatalFailure: Error) {
            val _ = rejectInstallFailure(expectedFatalFailure)
            throw expectedFatalFailure
        }
    }

    private fun handleNetAbiUnsupported(abi: Int): LandlockApplyResult {
        val msg = "Landlock TCP port rules require Landlock ABI 4+ (Linux 6.7+); kernel supports ABI v$abi."
        val outcome = Landlock.handleUnsupportedLandlockOutcome(fallback, msg)
        when (outcome) {
            is LandlockApplyResult.Rejected -> throw UnsupportedKernelFeatureException(outcome.reason)
            is LandlockApplyResult.Bypassed, is LandlockApplyResult.Applied -> state = LandlockState.Applied
        }
        return outcome
    }

    private fun applyAvailableAbi(abi: Int): LandlockApplyResult {
        if (processWide && !capabilities.matrix.landlockTsyncSupported) handleProcessWideUnsupported()
        val profile = LandlockAbiProfile(abi)
        if (!profile.isSupported) return applyUnsupportedAbi()
        if (policy?.requiresLandlockNet == true && !profile.supportsNet) return handleNetAbiUnsupported(abi)
        val effectiveProcessWide = processWide && capabilities.matrix.landlockTsyncSupported
        return applySupportedRuleset(profile, effectiveProcessWide)
    }

    private fun rejectCapability(errno: Int): LandlockApplyResult {
        val outcome = LandlockApplyResult.Rejected("Landlock capability probe rejected with errno=$errno", errno = errno)
        val previous = state
        closeActiveRuleset()
        state = LandlockState.Failed(outcome.toFailure(), previous)
        return outcome
    }

    private fun rejectInstallFailure(failure: Throwable): LandlockApplyResult {
        val previous = state
        closeActiveRuleset(failure)
        state = LandlockState.Failed(failure, previous)
        return LandlockApplyResult.Rejected(
            failure.message ?: failure.javaClass.name,
            cause = failure,
            unsupportedFeature = failure is UnsupportedKernelFeatureException,
        )
    }

    private fun applyUnsupportedAbi(): LandlockApplyResult {
        val outcome = Landlock.handleUnsupportedLandlockOutcome(fallback)
        state =
            when (outcome) {
                is LandlockApplyResult.Rejected ->
                    LandlockState.Failed(UnsupportedKernelFeatureException(outcome.reason), state)
                is LandlockApplyResult.Applied,
                is LandlockApplyResult.Bypassed,
                -> LandlockState.Applied
            }
        return outcome
    }

    private fun applySupportedRuleset(
        profile: LandlockAbiProfile,
        effectiveProcessWide: Boolean,
    ): LandlockApplyResult {
        val (filesystemAccess, networkAccess) = accessMasks(profile)
        check(state == LandlockState.Uninitialized) {
            "Landlock installation can only begin from Uninitialized"
        }
        state = LandlockState.CreatingRuleset(profile.abi)
        NativeArena.ofConfined().use { arena ->
            val created = with(arena) {
                LandlockApplier.createRuleset(profile, filesystemAccess, networkAccess, ipcScope, native)
            }
            return when (created) {
                is LandlockFdOutcome.Err -> failNativeStep("landlock_create_ruleset", created.errno)
                is LandlockFdOutcome.Ok -> applyRulesAndRestrict(created.fd, profile, effectiveProcessWide, arena)
            }
        }
    }

    private fun applyRulesAndRestrict(
        rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
        profile: LandlockAbiProfile,
        effectiveProcessWide: Boolean,
        arena: NativeArena,
    ): LandlockApplyResult {
        val ruleset = LandlockRuleset<RulesetState.Building>(rulesetFd, native)
        state = LandlockState.ConfiguringRuleset(ruleset.fd, profile.abi)
        val added = LandlockLifecycle.RulesetCreated(ruleset, profile.abi, policy).addRules(arena)
        state = LandlockState.Enforcing(added.ruleset.fd)
        return when (val restricted = added.tryRestrictSelf(effectiveProcessWide, onRestrictionApplied)) {
            is LandlockRestrictOutcome.Err -> failNativeStep("landlock_restrict_self", restricted.errno)
            is LandlockRestrictOutcome.Ok -> {
                closeActiveRuleset()
                state = LandlockState.Applied
                LandlockApplyResult.Applied
            }
        }
    }

    private fun failNativeStep(
        operation: String,
        errno: Int,
    ): LandlockApplyResult {
        val outcome = Landlock.classifyLandlockErrno(operation, errno, fallback)
        val primary = outcome.toFailure()
        val previous = state
        return when (outcome) {
            is LandlockApplyResult.Rejected -> {
                val attached = closeActiveRuleset(primary)
                state = LandlockState.Failed(primary, previous)
                if (attached) outcome.copy(cause = primary) else outcome
            }
            is LandlockApplyResult.Applied,
            is LandlockApplyResult.Bypassed,
            -> {
                closeActiveRuleset()
                state = LandlockState.Failed(primary, previous)
                outcome
            }
        }
    }

    private fun handleProcessWideUnsupported() {
        val msg = "Process-wide Landlock requires ABI v${LandlockAbiProfile.ABI_TSYNC} with LANDLOCK_RESTRICT_SELF_TSYNC. " +
            "This kernel supports ABI v${capabilities.matrix.landlockAbiVersion}."
        when (fallback) {
            Platform.FallbackBehavior.FAIL -> throw UnsupportedKernelFeatureException(msg)
            Platform.FallbackBehavior.WARN_AND_BYPASS ->
                java.util.logging.Logger
                    .getLogger(Landlock::class.java.name)
                    .warning("$msg Rules will only be applied to the current thread and its descendants.")
            Platform.FallbackBehavior.SILENT_BYPASS -> Unit
        }
    }

    private fun accessMasks(profile: LandlockAbiProfile): Pair<Long, Long> =
        policy?.let {
            Landlock.getAccessMask(profile.abi, it, fallback) to Landlock.getNetAccessMask(profile.abi, it)
        } ?: (profile.fullFsAccessMask() to profile.fullNetAccessMask())
}
