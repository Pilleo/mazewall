package io.mazewall.spring;

import io.mazewall.enforcer.api.ReviewedOperationArtifact;
import io.mazewall.enforcer.api.execution.DomainLimits;
import io.mazewall.enforcer.api.execution.DrainReport;
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticsSource;
import io.mazewall.enforcer.api.execution.ManagedRuntime;
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner;
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus;
import io.mazewall.enforcer.api.execution.PreparedOperationResources;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;
import org.springframework.context.SmartLifecycle;

/** Application-owned explicit preparation. The caller bootstraps the runtime beforehand. */
public final class DomainLifecycle implements SmartLifecycle, ExecutionDiagnosticsSource {
    /** Typed pre-entry refusal for application outcomes; remains compatible with IllegalStateException callers. */
    public static final class InactiveDomainException extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private InactiveDomainException(String state) { super("Required Spring domain is inactive: " + state); }
    }

    enum Phase { NEW, PREPARING, READY, DRAINING, CLOSED, FAILED }

    private final LegacyDomainDelegate legacy;
    private final OwnerBoundDomainDelegate ownerBound;
    private final ReviewedOperationArtifact artifact;
    private final PreparedOperationResources resources;
    private final List<Runnable> stopCallbacks = new ArrayList<>();
    private volatile Phase state = Phase.NEW;
    private volatile InvocationDispatcher dispatcher;

    /** A passive snapshot; constructing one does not grant lifecycle authority. */
    public sealed interface OwnerRetirementObservation {
        enum BeforeResult { NOT_ATTEMPTED, IN_FLIGHT }
        record Unobserved(BeforeResult phase) implements OwnerRetirementObservation {
            public Unobserved { Objects.requireNonNull(phase); }
        }
        record OwnerResult(ManagedRuntimeAcquisitionStatus status) implements OwnerRetirementObservation {
            public OwnerResult {
                Objects.requireNonNull(status);
                if (!(status instanceof ManagedRuntimeAcquisitionStatus.Pending)
                        && !(status instanceof ManagedRuntimeAcquisitionStatus.Unknown)
                        && !(status instanceof ManagedRuntimeAcquisitionStatus.Complete))
                    throw new IllegalArgumentException("Not a retirement result");
            }
        }
        record OpaqueFailure(Throwable failure) implements OwnerRetirementObservation {
            public OpaqueFailure { Objects.requireNonNull(failure); }
        }
    }

    /**
     * Associates the original active owner and its exact runtime. The caller must retain this lifecycle,
     * the original owner, the resolution owner and worker dependencies through pending retirement.
     * Release those dependencies only after confirmed retirement. Owner readiness is a snapshot, not a lease.
     */
    public DomainLifecycle(ManagedRuntime runtime, ManagedRuntimeAcquisitionOwner owner,
            ReviewedOperationArtifact artifact, DomainLimits limits, PreparedOperationResources resources,
            Duration timeout, InvocationContextBridge contexts) {
        this.legacy = null;
        this.ownerBound = new OwnerBoundDomainDelegate(this, runtime, owner, artifact, limits, resources,
                timeout, contexts);
        this.artifact = artifact;
        this.resources = resources;
    }

    static Duration validTimeout(Duration timeout) {
        Objects.requireNonNull(timeout);
        if (timeout.isNegative() || timeout.isZero() || timeout.toNanos() <= 0)
            throw new IllegalArgumentException("Positive bounded timeout required");
        return timeout;
    }

    /** Takes responsibility for the genuine owner after successful construction; no metadata-only fallback. */
    public DomainLifecycle(ManagedRuntime owner, ReviewedOperationArtifact artifact, DomainLimits limits,
                           PreparedOperationResources resources, Duration timeout) {
        this(owner, artifact, limits, resources, timeout, InvocationContextBridge.none());
    }

    /** Explicit optional context delegation; capture happens for each call before the owned-worker hop. */
    public DomainLifecycle(ManagedRuntime owner, ReviewedOperationArtifact artifact, DomainLimits limits,
                           PreparedOperationResources resources, Duration timeout, InvocationContextBridge contexts) {
        this(() -> new ManagedRuntimeDispatcher(owner, owner.prepare(artifact, limits, resources), contexts), owner::drain,
                timeout, Objects.requireNonNull(artifact), Objects.requireNonNull(resources));
        Objects.requireNonNull(owner);
        Objects.requireNonNull(limits);
        Objects.requireNonNull(contexts);
    }

    private DomainLifecycle(Supplier<InvocationDispatcher> prepare, Function<Duration, DrainReport> drain,
                            Duration timeout, ReviewedOperationArtifact artifact, PreparedOperationResources resources) {
        this.ownerBound = null;
        this.legacy = new LegacyDomainDelegate(this, prepare, drain, timeout, resources);
        this.artifact = artifact;
        this.resources = resources;
    }

    /** Unprotected lifecycle state characterization; not a production preparation capability. */
    static DomainLifecycle forTrustedHostCharacterization(Supplier<InvocationDispatcher> prepare,
            Function<Duration, DrainReport> drain, Duration timeout) {
        return new DomainLifecycle(prepare, drain, timeout, null, null);
    }

    @Override public void start() {
        if (ownerBound != null) { ownerBound.start(); return; }
        legacy.start();
    }

    @Override public void stop() {
        if (ownerBound != null) { ownerBound.stop(); return; }
        legacy.stop();
    }

    /** Returns an inert snapshot without dispatching retirement or waiting for physical completion. */
    public OwnerRetirementObservation retirement() {
        if (ownerBound == null) {
            synchronized (this) { throw new IllegalStateException("Not owner-bound"); }
        }
        return ownerBound.retirement();
    }

    /**
     * Requests one bounded pass through the original owner. An owner-reported Unknown may be retried
     * through that owner's guards; an opaque lifecycle failure forbids another dispatch.
     */
    public OwnerRetirementObservation retryRetirement(Duration budget) {
        validTimeout(budget);
        if (ownerBound == null) {
            synchronized (this) { throw new IllegalStateException("Retirement retry is not eligible"); }
        }
        return ownerBound.retryRetirement(budget);
    }

    /** Acknowledges Spring shutdown after physical retirement, including an explicit retry. */
    @Override public void stop(Runnable callback) {
        Objects.requireNonNull(callback);
        // Spring handles a thrown stop itself and does not wait for this callback.
        stop();
        synchronized (this) {
            if (state != Phase.CLOSED) {
                stopCallbacks.add(callback);
                return;
            }
        }
        callback.run();
    }

    void notifyStopCallbacks() {
        List<Runnable> callbacks;
        synchronized (this) {
            if (state != Phase.CLOSED || stopCallbacks.isEmpty()) return;
            callbacks = List.copyOf(stopCallbacks);
            stopCallbacks.clear();
        }
        Throwable failure = null;
        for (Runnable callback : callbacks) {
            try { callback.run(); }
            catch (RuntimeException | Error thrown) {
                failure = failure == null ? thrown : retainCleanup(failure, thrown);
            }
        }
        if (failure != null) throw DomainLifecycle.<RuntimeException>throwExact(failure);
    }

    /** Whether Spring still needs to account for this lifecycle during shutdown. */
    @Override public synchronized boolean isRunning() {
        return switch (state) {
            case NEW, CLOSED -> false;
            case PREPARING, READY, DRAINING -> true;
            case FAILED -> legacy == null || legacy.lastDrain() != DrainReport.Complete.INSTANCE;
        };
    }

    /** Whether the lifecycle currently admits new dispatches. */
    public boolean isReady() { return state == Phase.READY; }
    @Override public boolean isAutoStartup() { return false; }
    @Override public int getPhase() { return SmartLifecycle.DEFAULT_PHASE; }
    /** Returns the legacy drain report; owner-bound instances return null. */
    public synchronized DrainReport lastDrain() { return legacy == null ? null : legacy.lastDrain(); }

    @Override public String operationId() {
        return artifact == null ? "unprotected-host-characterization" : artifact.getBinding().getOperationId();
    }

    /** Never waits for preparation/drain, starts an owner, or treats host characterization as protection. */
    @Override public ExecutionDiagnostics diagnostics() {
        Phase observed = state;
        InvocationDispatcher current = dispatcher;
        return ownerBound != null ? ownerBound.diagnostics(observed, current) : legacy.diagnostics(observed, current);
    }

    InvocationDispatcher dispatcher() {
        Phase current = state;
        if (current != Phase.READY) throw new InactiveDomainException(current.name());
        InvocationDispatcher resolved = dispatcher;
        if (resolved == null) throw new InactiveDomainException(state.name());
        return resolved;
    }

    Phase phase() { return state; }
    void setPhase(Phase next) { state = next; }
    void setDispatcher(InvocationDispatcher next) { dispatcher = next; }
    ReviewedOperationArtifact artifact() { return artifact; }
    PreparedOperationResources resources() { return Objects.requireNonNull(resources, "Production requires actual prepared resources"); }
    synchronized boolean isRetirementInFlight() { return ownerBound != null && ownerBound.isRetirementInFlight(); }
    synchronized Throwable startupFailure() { return ownerBound == null ? null : ownerBound.startupFailure(); }

    // SUPPRESSION-RATIONALE: [host-boundary] Preserve the exact original checked or unchecked failure from Kotlin boundaries.
    @SuppressWarnings("unchecked")
    static <T extends Throwable> RuntimeException throwExact(Throwable failure) throws T {
        throw (T) failure;
    }

    static Throwable retainCleanup(Throwable primary, Throwable cleanup) {
        if (primary == cleanup) return primary;
        if (cleanup instanceof Error && !(primary instanceof Error)) {
            cleanup.addSuppressed(primary);
            return cleanup;
        }
        primary.addSuppressed(cleanup);
        return primary;
    }
}
