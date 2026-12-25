package io.mazewall.sbob.micronaut.internal;

import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.PolicyScope;
import io.mazewall.enforcer.api.PolicyState;
import io.mazewall.sbob.runtime.KernelCapabilities;
import io.mazewall.sbob.runtime.KernelEnforcementBackend;
import java.nio.file.Path;
import java.util.Set;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Non-mutating backend used when running Micronaut Stage K1 checks in dry-run or observe mode. */
public final class DryRunMicronautKernelBackend implements KernelEnforcementBackend {
    private static final int DRY_RUN_LANDLOCK_ABI = 8;

    /** Creates a no-op dry-run kernel enforcement backend. */
    public DryRunMicronautKernelBackend() {}

    @Override
    public KernelCapabilities probeCapabilities() {
        return new KernelCapabilities(true, true, true, true, DRY_RUN_LANDLOCK_ABI, true);
    }

    @Override
    public void installProcessSeccomp(
            Policy<? extends PolicyScope.ProcessWideSafe, ? extends PolicyState.Uncompiled> policy) {
        // Intentional no-op in dry-run mode.
    }

    @Override
    public void applyProcessLandlockWriteAllowlist(Set<? extends Path> writablePaths, boolean tsync) {
        // Intentional no-op in dry-run mode.
    }

    @Override
    public void applyProcessLandlockWriteAllowlist(
            Set<? extends Path> writablePaths,
            boolean tsync,
            boolean denyExecute,
            boolean denyTcpBind) {
        // Intentional no-op in dry-run mode.
    }

    @Override
    public void applyPerTaskIoUringRestriction(boolean allowConnect) {
        // Intentional no-op in dry-run mode.
    }

    @Override
    public boolean hasActiveIoUringSqPollThread() {
        return false;
    }
}
