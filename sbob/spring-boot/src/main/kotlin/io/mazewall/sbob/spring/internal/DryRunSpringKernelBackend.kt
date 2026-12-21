package io.mazewall.sbob.spring.internal

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Non-mutating verification backend used when the active `-javaagent` was launched with
 * `kernelMode=dry-run`.
 */
internal class DryRunSpringKernelBackend : KernelEnforcementBackend {
    override fun probeCapabilities(): KernelCapabilities =
        KernelCapabilities(
            isLinux = true,
            seccompSupported = true,
            seccompTsyncSupported = true,
            landlockSupported = true,
            landlockAbiVersion = DRY_RUN_LANDLOCK_ABI,
            landlockTsyncSupported = true,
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
