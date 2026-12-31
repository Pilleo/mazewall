package dev.mazewall.sbob.micronaut;

import dev.mazewall.sbob.agent.AgentRuntimeState;
import dev.mazewall.sbob.agent.KernelMode;
import dev.mazewall.sbob.agent.SbobAgent;
import dev.mazewall.sbob.core.VerifiedSealBundle;
import dev.mazewall.sbob.micronaut.internal.DryRunMicronautKernelBackend;
import dev.mazewall.sbob.runtime.KernelEnforcementBackend;
import dev.mazewall.sbob.runtime.SbobKernelLockdown;
import dev.mazewall.sbob.runtime.StageK0Receipt;
import dev.mazewall.sbob.runtime.StageK1Receipt;
import dev.mazewall.sbob.schema.SbobJvmProfile;
import io.micronaut.core.annotation.Nullable;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Callable;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared Stage K0 to Stage K1 state bridge held as a Micronaut {@link Singleton} bean, delegating to the
 * active {@link SbobAgent} when attached or holding an explicit profile/backend for tests.
 */
@Singleton
public class SbobMicronautRuntimeContext {
    private final SbobJvmProfile profile;
    private final VerifiedSealBundle bundle;
    private final Set<Path> writableOverridePaths;
    private final Path procFdInfoDir;
    private final boolean haltOnFailure;
    private final KernelEnforcementBackend backend;
    private final StageK0Receipt stageK0Receipt;
    private final boolean backedByAgent;
    private final Object stageK1Lock = new Object();
    private volatile StageK1Receipt stageK1ReceiptRef;

    /** Creates a default context bound to the active {@link SbobAgent}, or dormant when inactive. */
    @Inject
    public SbobMicronautRuntimeContext() {
        AgentRuntimeState active = SbobAgent.INSTANCE.activeState();
        if (active != null) {
            this.profile = active.getBundle().getJvmProfile();
            this.bundle = active.getBundle();
            this.writableOverridePaths = Set.copyOf(active.getOptions().getWritableOverridePaths());
            this.procFdInfoDir = null;
            this.haltOnFailure = active.getOptions().getHaltOnFailure();
            this.backend =
                    active.getOptions().getKernelMode() == KernelMode.ENFORCE
                            ? SbobKernelLockdown.defaultBackend(Path.of("/proc/self/fdinfo"))
                            : new DryRunMicronautKernelBackend();
            this.stageK0Receipt = active.getStageK0Receipt();
            this.backedByAgent = true;
        } else {
            this.profile = null;
            this.bundle = null;
            this.writableOverridePaths = Set.of();
            this.procFdInfoDir = null;
            this.haltOnFailure = true;
            this.backend = new DryRunMicronautKernelBackend();
            this.stageK0Receipt = null;
            this.backedByAgent = false;
        }
    }

    /** Creates an explicit context for standalone unit tests or programmatic Micronaut wiring. */
    public SbobMicronautRuntimeContext(
            @Nullable SbobJvmProfile profile,
            @Nullable VerifiedSealBundle bundle,
            Set<Path> writableOverridePaths,
            @Nullable Path procFdInfoDir,
            boolean haltOnFailure,
            @Nullable KernelEnforcementBackend backend,
            @Nullable StageK0Receipt stageK0Receipt) {
        this.profile = profile;
        this.bundle = bundle;
        this.writableOverridePaths = Set.copyOf(writableOverridePaths);
        this.procFdInfoDir = procFdInfoDir;
        this.haltOnFailure = haltOnFailure;
        this.backend =
                profile != null
                        ? Objects.requireNonNull(backend, "backend must not be null when profile is set")
                        : backend;
        this.stageK0Receipt = stageK0Receipt;
        this.backedByAgent = false;
    }

    /** Returns true when this context is attached to an active {@link SbobAgent} or explicit profile. */
    public boolean isActive() {
        return backedByAgent || profile != null;
    }

    /** Returns true when delegating directly to the HotSpot {@link SbobAgent}. */
    public boolean isBackedByAgent() {
        return backedByAgent;
    }

    /** Returns the active verified {@link SbobJvmProfile}, or {@code null} when dormant. */
    @Nullable
    public SbobJvmProfile profile() {
        return profile;
    }

    /** Returns the verified seal bundle when present, or {@code null}. */
    @Nullable
    public VerifiedSealBundle bundle() {
        return bundle;
    }

    /** Returns writable path overrides passed through to Stage K1 lockdown. */
    public Set<Path> writableOverridePaths() {
        return writableOverridePaths;
    }

    /** Returns optional {@code /proc/self/fdinfo} override directory. */
    @Nullable
    public Path procFdInfoDir() {
        return procFdInfoDir;
    }

    /** Returns true when Stage K1 failures must halt the JVM immediately. */
    public boolean haltOnFailure() {
        return haltOnFailure;
    }

    /** Returns the configured kernel enforcement backend, or {@code null} if dormant without one. */
    @Nullable
    public KernelEnforcementBackend backend() {
        return backend;
    }

    /** Returns the Stage K0 receipt when present, or {@code null}. */
    @Nullable
    public StageK0Receipt stageK0Receipt() {
        return stageK0Receipt;
    }

    /** Returns the completed Stage K1 steady-state receipt, or {@code null} if still in Phase 0. */
    @Nullable
    public StageK1Receipt stageK1Receipt() {
        return backedByAgent ? SbobAgent.stageK1Receipt() : stageK1ReceiptRef;
    }

    StageK1Receipt getOrEngageStageK1(Callable<StageK1Receipt> action) throws Exception {
        StageK1Receipt existing = stageK1ReceiptRef;
        if (existing != null) {
            return existing;
        }
        synchronized (stageK1Lock) {
            if (stageK1ReceiptRef != null) {
                return stageK1ReceiptRef;
            }
            StageK1Receipt engaged = action.call();
            stageK1ReceiptRef = engaged;
            return engaged;
        }
    }
}
