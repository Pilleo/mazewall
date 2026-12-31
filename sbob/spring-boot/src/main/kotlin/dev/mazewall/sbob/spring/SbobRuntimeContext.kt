package dev.mazewall.sbob.spring

import dev.mazewall.sbob.agent.AgentRuntimeState
import dev.mazewall.sbob.agent.KernelMode
import dev.mazewall.sbob.agent.SbobAgent
import dev.mazewall.sbob.core.VerifiedSealBundle
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import dev.mazewall.sbob.runtime.SbobKernelLockdown
import dev.mazewall.sbob.runtime.StageK0Receipt
import dev.mazewall.sbob.runtime.StageK1Receipt
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.spring.internal.DryRunSpringKernelBackend
import java.nio.file.Path
import java.util.Collections
import java.util.LinkedHashSet

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared Stage K0 -> Stage K1 state bridge held inside a Spring application context, carrying the
 * verified `sbob-jvm.yaml` profile, enforcement backend, and startup/steady-state lockdown receipts.
 */
public class SbobRuntimeContext(
    public val profile: SbobJvmProfile,
    public val bundle: VerifiedSealBundle? = null,
    writableOverridePaths: Set<Path> = emptySet(),
    public val procFdInfoDir: Path? = null,
    public val haltOnFailure: Boolean = true,
    public val backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    public val stageK0Receipt: StageK0Receipt? = null,
) {
    /** Immutable defensive copy of Stage K1 writable override paths. */
    public val writableOverridePaths: Set<Path> =
        Collections.unmodifiableSet(LinkedHashSet(writableOverridePaths))

    private val stageK1Lock = Any()

    @Volatile
    private var stageK1ReceiptRef: StageK1Receipt? = null

    @Volatile
    internal var agentState: AgentRuntimeState? = null

    /** Returns the completed Stage K1 ratchet receipt, or `null` if still in Phase 0. */
    public fun stageK1Receipt(): StageK1Receipt? = delegatingAgentStateOrNull()?.stageK1Receipt() ?: stageK1ReceiptRef

    internal fun delegatingAgentStateOrNull(): AgentRuntimeState? = agentState?.takeIf { procFdInfoDir == null && it === SbobAgent.activeState() }

    internal fun getOrEngageStageK1(engage: () -> StageK1Receipt): StageK1Receipt {
        stageK1ReceiptRef?.let { return it }
        synchronized(stageK1Lock) {
            stageK1ReceiptRef?.let { return it }
            val receipt = engage()
            stageK1ReceiptRef = receipt
            return receipt
        }
    }

    public companion object {
        /**
         * Builds a [SbobRuntimeContext] from an explicit [AgentRuntimeState].
         */
        public fun fromAgentState(
            state: AgentRuntimeState,
            backendOverride: KernelEnforcementBackend? = null,
        ): SbobRuntimeContext {
            val resolvedBackend =
                backendOverride
                    ?: when (state.options.kernelMode) {
                        KernelMode.ENFORCE -> SbobKernelLockdown.defaultBackend()
                        KernelMode.DRY_RUN, KernelMode.OBSERVE -> DryRunSpringKernelBackend()
                    }
            return SbobRuntimeContext(
                profile = state.bundle.jvmProfile,
                bundle = state.bundle,
                writableOverridePaths = state.options.writableOverridePaths,
                haltOnFailure = state.options.haltOnFailure,
                backend = resolvedBackend,
                stageK0Receipt = state.stageK0Receipt,
            ).also { ctx ->
                if (backendOverride == null && ctx.procFdInfoDir == null) {
                    ctx.agentState = state
                }
            }
        }

        /**
         * Builds a [SbobRuntimeContext] from the active HotSpot `-javaagent`, or returns `null`
         * when no agent is attached.
         */
        public fun fromActiveAgentOrNull(backendOverride: KernelEnforcementBackend? = null): SbobRuntimeContext? = SbobAgent.activeState()?.let { fromAgentState(it, backendOverride) }
    }
}
