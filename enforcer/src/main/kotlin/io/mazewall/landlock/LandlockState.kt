package io.mazewall.landlock

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close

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

/** A pure state transition produced by the Landlock installation evaluator. */
internal data class LandlockInstallTransition(
    val state: LandlockState,
    val effects: List<LandlockInstallEffect>,
)

/** Inputs returned to the installation evaluator by the session or native-effect interpreter. */
internal sealed interface LandlockInstallEvent {
    data class Begin(
        val abi: Int,
        val filesystemAccess: Long,
        val networkAccess: Long,
    ) : LandlockInstallEvent

    data class RulesetCreated(
        val ruleset: LandlockRuleset<RulesetState.Building>,
        val abi: Int,
        val policy: PolicyDefinition<*>?,
    ) : LandlockInstallEvent

    data class RulesAdded(
        val ruleset: LandlockRuleset<RulesetState.Building>,
        val processWide: Boolean,
    ) : LandlockInstallEvent

    data object RestrictionApplied : LandlockInstallEvent

    data object Bypassed : LandlockInstallEvent

    data class Failed(
        val error: Throwable,
    ) : LandlockInstallEvent
}

/** Native work requested by the installation evaluator. */
internal sealed interface LandlockInstallEffect {
    data class CreateRuleset(
        val filesystemAccess: Long,
        val networkAccess: Long,
        val abi: Int,
    ) : LandlockInstallEffect

    data class AddRules(
        val ruleset: LandlockRuleset<RulesetState.Building>,
        val abi: Int,
        val policy: PolicyDefinition<*>?,
    ) : LandlockInstallEffect

    data class RestrictSelf(
        val ruleset: LandlockRuleset<RulesetState.Building>,
        val processWide: Boolean,
    ) : LandlockInstallEffect

    data class CloseFd(
        val rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
    ) : LandlockInstallEffect
}

/**
 * Pure Landlock installation state machine. Native calls are interpreted by
 * [LandlockSession], never performed while evaluating a transition.
 */
internal object LandlockInstall {
    fun evaluate(
        state: LandlockState,
        event: LandlockInstallEvent,
    ): LandlockInstallTransition =
        when (event) {
        is LandlockInstallEvent.Begin -> {
            require(state == LandlockState.Uninitialized) {
                "Landlock installation can only begin from Uninitialized"
            }
            LandlockInstallTransition(
                state = LandlockState.CreatingRuleset(event.abi),
                effects = listOf(
                    LandlockInstallEffect.CreateRuleset(
                        event.filesystemAccess,
                        event.networkAccess,
                        event.abi,
                    ),
                ),
            )
        }

        is LandlockInstallEvent.RulesetCreated -> {
            require(state == LandlockState.CreatingRuleset(event.abi)) {
                "Landlock ruleset creation must follow the matching creation phase"
            }
            LandlockInstallTransition(
                state = LandlockState.ConfiguringRuleset(event.ruleset.fd, event.abi),
                effects = listOf(
                    LandlockInstallEffect.AddRules(event.ruleset, event.abi, event.policy),
                ),
            )
        }

        is LandlockInstallEvent.RulesAdded -> {
            require(state is LandlockState.ConfiguringRuleset && state.rulesetFd == event.ruleset.fd) {
                "Landlock rules must be added from the matching configuration phase"
            }
            LandlockInstallTransition(
                state = LandlockState.Enforcing(event.ruleset.fd),
                effects = listOf(LandlockInstallEffect.RestrictSelf(event.ruleset, event.processWide)),
            )
        }

        LandlockInstallEvent.RestrictionApplied -> {
            require(state is LandlockState.Enforcing) {
                "Landlock restriction can only complete from Enforcing"
            }
            LandlockInstallTransition(
                LandlockState.Applied,
                listOf(LandlockInstallEffect.CloseFd(state.rulesetFd)),
            )
        }

        LandlockInstallEvent.Bypassed -> {
            require(state == LandlockState.Uninitialized) {
                "Landlock bypass can only occur from Uninitialized"
            }
            LandlockInstallTransition(LandlockState.Applied, emptyList())
        }

        is LandlockInstallEvent.Failed ->
            LandlockInstallTransition(
                LandlockState.Failed(event.error, state),
                when (state) {
                    is LandlockState.ConfiguringRuleset -> listOf(LandlockInstallEffect.CloseFd(state.rulesetFd))
                    is LandlockState.Enforcing -> listOf(LandlockInstallEffect.CloseFd(state.rulesetFd))
                    LandlockState.Uninitialized,
                    is LandlockState.CreatingRuleset,
                    LandlockState.Applied,
                    is LandlockState.Failed,
                    -> emptyList()
                },
            )
    }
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
    private fun transition(event: LandlockInstallEvent): List<LandlockInstallEffect> {
        val transition = LandlockInstall.evaluate(state, event)
        state = transition.state
        return transition.effects
    }

    @IgnorableReturnValue
    private fun interpretTerminalEffects(
        effects: List<LandlockInstallEffect>,
        primary: Throwable? = null,
    ): Boolean {
        val closeEffects = effects.filterIsInstance<LandlockInstallEffect.CloseFd>()
        if (closeEffects.isEmpty()) return false
        val cleanup = io.mazewall.platform.fd
            .ResourceRetirement()
        closeEffects.forEach { effect ->
            cleanup.attempt { effect.rulesetFd.close(native.fileSystem) }
        }
        val closeFailure = cleanup.finishFailure() ?: return false
        val kept = primary ?: throw closeFailure
        kept.addSuppressed(closeFailure)
        return true
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Record LandlockState.Failed and close ruleset FD on any Throwable before returning Rejected.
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
            return rejectInstallFailure(expectedFatalFailure)
        }
    }

    private fun handleNetAbiUnsupported(abi: Int): LandlockApplyResult {
        val msg = "Landlock TCP port rules require Landlock ABI 4+ (Linux 6.7+); kernel supports ABI v$abi."
        val outcome = Landlock.handleUnsupportedLandlockOutcome(fallback, msg)
        when (outcome) {
            is LandlockApplyResult.Rejected -> throw UnsupportedKernelFeatureException(outcome.reason)
            is LandlockApplyResult.Bypassed, is LandlockApplyResult.Applied -> transition(LandlockInstallEvent.Bypassed)
        }
        return outcome
    }

    private fun applyAvailableAbi(abi: Int): LandlockApplyResult {
        if (processWide && !capabilities.matrix.landlockTsyncSupported) handleProcessWideUnsupported()
        if (abi < 1) return applyUnsupportedAbi()
        if (policy?.requiresLandlockNet == true && abi < LandlockRules.ABI_NET) return handleNetAbiUnsupported(abi)
        val effectiveProcessWide = processWide && capabilities.matrix.landlockTsyncSupported
        return applySupportedRuleset(abi, effectiveProcessWide)
    }

    private fun rejectCapability(errno: Int): LandlockApplyResult {
        val outcome = LandlockApplyResult.Rejected("Landlock capability probe rejected with errno=$errno", errno = errno)
        interpretTerminalEffects(transition(LandlockInstallEvent.Failed(outcome.toFailure())))
        return outcome
    }

    private fun rejectInstallFailure(failure: Throwable): LandlockApplyResult {
        interpretTerminalEffects(transition(LandlockInstallEvent.Failed(failure)), failure)
        return LandlockApplyResult.Rejected(
            failure.message ?: failure.javaClass.name,
            cause = failure,
            unsupportedFeature = failure is UnsupportedKernelFeatureException,
        )
    }

    private fun applyUnsupportedAbi(): LandlockApplyResult {
        val outcome = Landlock.handleUnsupportedLandlockOutcome(fallback)
        val event = when (outcome) {
            is LandlockApplyResult.Rejected -> LandlockInstallEvent.Failed(UnsupportedKernelFeatureException(outcome.reason))
            is LandlockApplyResult.Applied,
            is LandlockApplyResult.Bypassed,
            -> LandlockInstallEvent.Bypassed
        }
        transition(event)
        return outcome
    }

    private fun applySupportedRuleset(
        abi: Int,
        effectiveProcessWide: Boolean,
    ): LandlockApplyResult {
        val (filesystemAccess, networkAccess) = accessMasks(abi)
        val createRuleset =
            when (val effect = transition(LandlockInstallEvent.Begin(abi, filesystemAccess, networkAccess)).single()) {
                is LandlockInstallEffect.CreateRuleset -> effect
                is LandlockInstallEffect.AddRules,
                is LandlockInstallEffect.RestrictSelf,
                is LandlockInstallEffect.CloseFd,
                -> error("Unexpected Landlock install effect: $effect")
            }
        NativeArena.ofConfined().use { arena ->
            val created = with(arena) {
                Landlock.tryCreateRuleset(createRuleset.filesystemAccess, createRuleset.networkAccess, createRuleset.abi, native, ipcScope)
            }
            return when (created) {
                is LandlockFdOutcome.Err -> failNativeStep("landlock_create_ruleset", created.errno)
                is LandlockFdOutcome.Ok -> applyRulesAndRestrict(created.fd, abi, effectiveProcessWide, arena)
            }
        }
    }

    private fun applyRulesAndRestrict(
        rulesetFd: FileDescriptor<FileDescriptorRole.Ruleset, FdState.Open, FdOwnership.Owned>,
        abi: Int,
        effectiveProcessWide: Boolean,
        arena: NativeArena,
    ): LandlockApplyResult {
        val ruleset = LandlockRuleset<RulesetState.Building>(rulesetFd, native)
        val addRules =
            when (val effect = transition(LandlockInstallEvent.RulesetCreated(ruleset, abi, policy)).single()) {
                is LandlockInstallEffect.AddRules -> effect
                is LandlockInstallEffect.CreateRuleset,
                is LandlockInstallEffect.RestrictSelf,
                is LandlockInstallEffect.CloseFd,
                -> error("Unexpected Landlock install effect: $effect")
            }
        val added = LandlockLifecycle.RulesetCreated(addRules.ruleset, addRules.abi, addRules.policy).addRules(arena)
        val restrictSelf =
            when (val effect = transition(LandlockInstallEvent.RulesAdded(added.ruleset, effectiveProcessWide)).single()) {
                is LandlockInstallEffect.RestrictSelf -> effect
                is LandlockInstallEffect.CreateRuleset,
                is LandlockInstallEffect.AddRules,
                is LandlockInstallEffect.CloseFd,
                -> error("Unexpected Landlock install effect: $effect")
            }
        return when (val restricted = added.tryRestrictSelf(restrictSelf.processWide, onRestrictionApplied)) {
            is LandlockRestrictOutcome.Err -> failNativeStep("landlock_restrict_self", restricted.errno)
            is LandlockRestrictOutcome.Ok -> {
                interpretTerminalEffects(transition(LandlockInstallEvent.RestrictionApplied))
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
        val effects = transition(LandlockInstallEvent.Failed(primary))
        return when (outcome) {
            is LandlockApplyResult.Rejected -> {
                val attached = interpretTerminalEffects(effects, primary)
                if (attached) outcome.copy(cause = primary) else outcome
            }
            is LandlockApplyResult.Applied,
            is LandlockApplyResult.Bypassed,
            -> {
                interpretTerminalEffects(effects)
                outcome
            }
        }
    }

    private fun handleProcessWideUnsupported() {
        val msg = "Process-wide Landlock requires ABI v8 with LANDLOCK_RESTRICT_SELF_TSYNC. " +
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

    private fun accessMasks(abi: Int): Pair<Long, Long> =
        policy?.let {
            Landlock.getAccessMask(abi, it, fallback) to Landlock.getNetAccessMask(abi, it)
        } ?: (Landlock.getFullAccessMask(abi) to Landlock.getFullNetAccessMask(abi))
}
