package dev.mazewall.sbob.spring.internal

import dev.mazewall.enforcer.api.KernelFeatureMatrix
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.sbob.runtime.KernelEnforcementBackend
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Non-mutating verification backend used when the active `-javaagent` was launched with
 * `kernelMode=dry-run`.
 */
internal class DryRunSpringKernelBackend : KernelEnforcementBackend {
    override fun probeCapabilities(): KernelFeatureMatrix =
        KernelFeatureMatrix(
            seccompSupported = true,
            seccompTsyncSupported = true,
            seccompUserNotifSupported = false,
            landlockAbiVersion = DRY_RUN_LANDLOCK_ABI,
        )

    override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
        // Intentional no-op in dry-run mode.
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
    ) {
        // Intentional no-op in dry-run mode.
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
        denyExecute: Boolean,
        denyTcpBind: Boolean,
    ) {
        // Intentional no-op in dry-run mode.
    }

    override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
        // Intentional no-op in dry-run mode.
    }

    override fun hasActiveIoUringSqPollThread(): Boolean = false

    private companion object {
        const val DRY_RUN_LANDLOCK_ABI = 8
    }
}
