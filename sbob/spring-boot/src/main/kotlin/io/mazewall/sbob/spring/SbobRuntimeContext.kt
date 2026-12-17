package io.mazewall.sbob.spring

import io.mazewall.sbob.agent.KernelMode
import io.mazewall.sbob.agent.SbobAgent
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.PreRatchetGateController
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.runtime.StageK0Receipt
import io.mazewall.sbob.runtime.StageK1Receipt
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.spring.internal.DryRunSpringKernelBackend
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared Stage K0 -> Stage K1 state bridge held inside a Spring application context, carrying the
 * verified `sbob-jvm.yaml` profile, [PreRatchetGateController], enforcement backend, and
 * startup/steady-state lockdown receipts.
 */
public class SbobRuntimeContext(
    public val profile: SbobJvmProfile,
    public val bundle: VerifiedSealBundle? = null,
    public val gateController: PreRatchetGateController = PreRatchetGateController(),
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val procFdInfoDir: Path? = null,
    public val haltOnFailure: Boolean = true,
    public val backend: KernelEnforcementBackend = SbobKernelLockdown.defaultBackend(),
    public val stageK0Receipt: StageK0Receipt? = null,
) {
    @Volatile
    private var stageK1ReceiptRef: StageK1Receipt? = null

    /** Returns the completed Stage K1 ratchet receipt, or `null` if still in Phase 0. */
    public fun stageK1Receipt(): StageK1Receipt? = stageK1ReceiptRef

    internal fun recordStageK1(receipt: StageK1Receipt) {
        stageK1ReceiptRef = receipt
    }

    public companion object {
        /**
         * Builds a [SbobRuntimeContext] from the active HotSpot `-javaagent`, or returns `null`
         * when no agent is attached.
         */
        public fun fromActiveAgentOrNull(backendOverride: KernelEnforcementBackend? = null): SbobRuntimeContext? {
            val active = SbobAgent.activeState() ?: return null
            val resolvedBackend =
                backendOverride
                    ?: when (active.options.kernelMode) {
                        KernelMode.ENFORCE -> SbobKernelLockdown.defaultBackend()
                        KernelMode.DRY_RUN -> DryRunSpringKernelBackend()
                    }
            return SbobRuntimeContext(
                profile = active.bundle.jvmProfile,
                bundle = active.bundle,
                gateController = active.gateController,
                writableOverridePaths = active.options.writableOverridePaths,
                haltOnFailure = active.options.haltOnFailure,
                backend = resolvedBackend,
                stageK0Receipt = active.stageK0Receipt,
            )
        }
    }
}
