package dev.mazewall.spring;

import dev.mazewall.enforcer.api.ReviewedOperationArtifact;
import dev.mazewall.enforcer.api.execution.DomainLimits;
import dev.mazewall.enforcer.api.execution.DrainReport;
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState;
import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticsSource;
import dev.mazewall.enforcer.api.execution.InProcessDomain;
import dev.mazewall.enforcer.api.execution.InvocationContextBridge;
import dev.mazewall.enforcer.api.execution.ManagedRuntime;
import dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner;
import dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus;
import dev.mazewall.enforcer.api.execution.PreparedOperationResources;
import dev.mazewall.enforcer.api.execution.RuntimeAcquisitionPendingException;
import dev.mazewall.enforcer.api.execution.RuntimeAcquisitionUnknownException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;
import org.springframework.context.SmartLifecycle;

/**
 * Application-owned explicit preparation implementing {@link SmartLifecycle} directly on
 * {@link ManagedRuntime} / {@link InProcessDomain} without holding monitors across blocking I/O.
 */
public final class DomainLifecycle implements SmartLifecycle, ExecutionDiagnosticsSource {
    /** Typed pre-entry refusal for application outcomes; remains compatible with IllegalStateException callers. */
    public static final class InactiveDomainException extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private InactiveDomainException(String state) { super("Required Spring domain is inactive: " + state); }
    }

    enum Phase { NEW, PREPARING, READY, DRAINING, CLOSED, FAILED }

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
                        && !(status instanceof ManagedRuntimeAcquisitionStatus.Complete)) {
                    throw new IllegalArgumentException("Not a retirement result");
                }
            }
        }
        record OpaqueFailure(Throwable failure) implements OwnerRetirementObservation {
            public OpaqueFailure { Objects.requireNonNull(failure); }
        }
    }

    private final Object stateLock = new Object();
    private final ManagedRuntime runtime;
    private final ManagedRuntimeAcquisitionOwner acquisitionOwner;
    private final Supplier<InvocationDispatcher> directPrepare;
    private final Function<Duration, DrainReport> directDrain;
    private final ReviewedOperationArtifact artifact;
    private final DomainLimits limits;
    private final PreparedOperationResources resources;
    private final Duration timeout;
    private final InvocationContextBridge contexts;
    private final List<Runnable> stopCallbacks = new ArrayList<>();

    private volatile Phase state = Phase.NEW;
    private volatile InvocationDispatcher dispatcher;
    private volatile DrainReport lastDrain;

    // Short-lock-only coordination fields (never held across prepare/drain/retire/close I/O).
    private boolean effectInFlight;
    private boolean retirementRequested;
    private boolean retirementInFlight;
    private ManagedRuntimeAcquisitionStatus ownerResult;
    private Throwable startupFailure;
    private Throwable opaqueRetirementFailure;
    private Error lastDeliveredUnknownFatal;

    /**
     * Associates the original active owner and its exact runtime. The caller must retain this lifecycle,
     * the original owner, the resolution owner and worker dependencies through pending retirement.
     */
    public DomainLifecycle(ManagedRuntime runtime, ManagedRuntimeAcquisitionOwner owner,
            ReviewedOperationArtifact artifact, DomainLimits limits, PreparedOperationResources resources,
            Duration timeout, InvocationContextBridge contexts) {
        this.runtime = Objects.requireNonNull(runtime);
        this.acquisitionOwner = Objects.requireNonNull(owner);
        this.directPrepare = null;
        this.directDrain = null;
        this.artifact = Objects.requireNonNull(artifact);
        this.limits = Objects.requireNonNull(limits);
        this.resources = Objects.requireNonNull(resources);
        this.timeout = validTimeout(timeout);
        this.contexts = Objects.requireNonNull(contexts);
        if (!owner.ownsRuntime(runtime)
                || !(owner.status() instanceof ManagedRuntimeAcquisitionStatus.Active)) {
            throw new IllegalArgumentException("An active original owner and runtime are required");
        }
    }

    /** Takes responsibility for the genuine owner after successful construction; no metadata-only fallback. */
    public DomainLifecycle(ManagedRuntime owner, ReviewedOperationArtifact artifact, DomainLimits limits,
                           PreparedOperationResources resources, Duration timeout) {
        this(owner, artifact, limits, resources, timeout, ManagedRuntimeDispatcher.defaultClearBridge());
    }

    /** Explicit optional context delegation; capture happens for each call before the owned-worker hop. */
    public DomainLifecycle(ManagedRuntime owner, ReviewedOperationArtifact artifact, DomainLimits limits,
                           PreparedOperationResources resources, Duration timeout, InvocationContextBridge contexts) {
        Objects.requireNonNull(owner);
        Objects.requireNonNull(artifact);
        Objects.requireNonNull(limits);
        Objects.requireNonNull(resources);
        Objects.requireNonNull(contexts);
        this.runtime = owner;
        this.acquisitionOwner = null;
        this.directPrepare = () -> new ManagedRuntimeDispatcher(owner, owner.prepare(artifact, limits, resources), contexts);
        this.directDrain = owner::drain;
        this.artifact = artifact;
        this.limits = limits;
        this.resources = resources;
        this.timeout = validTimeout(timeout);
        this.contexts = contexts;
    }

    private DomainLifecycle(Supplier<InvocationDispatcher> prepare, Function<Duration, DrainReport> drain,
                            Duration timeout) {
        this.runtime = null;
        this.acquisitionOwner = null;
        this.directPrepare = Objects.requireNonNull(prepare);
        this.directDrain = Objects.requireNonNull(drain);
        this.artifact = null;
        this.limits = null;
        this.resources = null;
        this.timeout = validTimeout(timeout);
        this.contexts = null;
    }

    /** Unprotected lifecycle state characterization; not a production preparation capability. */
    static DomainLifecycle forTrustedHostCharacterization(Supplier<InvocationDispatcher> prepare,
            Function<Duration, DrainReport> drain, Duration timeout) {
        return new DomainLifecycle(prepare, drain, timeout);
    }

    static Duration validTimeout(Duration timeout) {
        Objects.requireNonNull(timeout);
        if (timeout.isNegative() || timeout.isZero() || timeout.toNanos() <= 0) {
            throw new IllegalArgumentException("Positive bounded timeout required");
        }
        return timeout;
    }

    @Override
    public void start() {
        synchronized (stateLock) {
            Phase current = state;
            if (current == Phase.READY) return;
            if (current != Phase.NEW) {
                throw new IllegalStateException("Explicit new owner required after retirement: " + current);
            }
            state = Phase.PREPARING;
            effectInFlight = true;
        }
        if (acquisitionOwner != null) {
            startOwnerBound();
        } else {
            startDirect();
        }
    }

    private void startDirect() {
        InvocationDispatcher prepared = null;
        Throwable failure = null;
        try {
            prepared = Objects.requireNonNull(directPrepare.get());
        } catch (Throwable thrown) {
            failure = thrown;
        }
        boolean stopAfterStart;
        synchronized (stateLock) {
            effectInFlight = false;
            if (failure != null) {
                startupFailure = failure;
                dispatcher = null;
                state = Phase.FAILED;
            } else {
                dispatcher = prepared;
                state = retirementRequested ? Phase.DRAINING : Phase.READY;
            }
            stopAfterStart = retirementRequested;
        }
        if (failure != null) {
            Throwable primary = failure;
            try {
                if (resources != null) resources.close();
            } catch (Throwable cleanup) {
                primary = retainCleanup(primary, cleanup);
            }
            try {
                DrainReport report = drainOutsideLock(timeout);
                if (report instanceof DrainReport.Incomplete incomplete) {
                    primary.addSuppressed(new dev.mazewall.enforcer.api.execution.IncompleteDrainException(incomplete));
                }
            } catch (Throwable cleanup) {
                primary = retainCleanup(primary, cleanup);
            }
            notifyStopCallbacks();
            throw DomainLifecycle.<RuntimeException>throwExact(primary);
        }
        if (stopAfterStart) {
            stop();
        }
    }

    private void startOwnerBound() {
        InvocationDispatcher prepared = null;
        Throwable failure = null;
        try {
            InProcessDomain domain = runtime.prepare(artifact, limits, resources);
            prepared = new ManagedRuntimeDispatcher(runtime, domain, contexts);
        } catch (Throwable thrown) {
            failure = thrown;
        }
        boolean ownerActive = false;
        if (failure == null) {
            try {
                ownerActive = acquisitionOwner.status() instanceof ManagedRuntimeAcquisitionStatus.Active;
            } catch (Throwable thrown) {
                failure = thrown;
            }
        }
        boolean externallyRetired = false;
        boolean stopAfterStart;
        synchronized (stateLock) {
            effectInFlight = false;
            startupFailure = failure;
            if (prepared != null) dispatcher = prepared;
            if (failure != null) {
                state = Phase.FAILED;
            } else if (retirementRequested) {
                state = Phase.DRAINING;
            } else if (ownerActive) {
                state = Phase.READY;
            } else {
                retirementRequested = true;
                state = Phase.DRAINING;
                externallyRetired = true;
            }
            stopAfterStart = retirementRequested;
        }
        if (externallyRetired) {
            stop();
            ManagedRuntimeAcquisitionStatus observed;
            synchronized (stateLock) { observed = ownerResult; }
            if (observed instanceof ManagedRuntimeAcquisitionStatus.Pending pending) {
                throw new RuntimeAcquisitionPendingException(pending);
            }
            throw new IllegalStateException("Original owner retired during preparation");
        }
        if (failure != null) {
            try {
                stop();
            } catch (Throwable cleanup) {
                failure = retainCleanup(failure, cleanup);
            }
            throw DomainLifecycle.<RuntimeException>throwExact(failure);
        }
        if (stopAfterStart) {
            stop();
        }
    }

    @Override
    public void stop() {
        if (acquisitionOwner != null) {
            stopOwnerBound();
        } else {
            stopDirect();
        }
    }

    private void stopDirect() {
        boolean wasNew;
        boolean shouldDrain = false;
        synchronized (stateLock) {
            retirementRequested = true;
            if (state == Phase.CLOSED) return;
            wasNew = state == Phase.NEW;
            if (effectInFlight || retirementInFlight) return;
            state = Phase.DRAINING;
            retirementInFlight = true;
            shouldDrain = true;
        }
        if (shouldDrain) {
            try {
                if (wasNew && resources != null) {
                    resources.close();
                }
                drainOutsideLock(timeout);
            } finally {
                synchronized (stateLock) { retirementInFlight = false; }
            }
            notifyStopCallbacks();
        }
    }

    private DrainReport drainOutsideLock(Duration budget) {
        DrainReport report = Objects.requireNonNull(directDrain.apply(budget));
        synchronized (stateLock) {
            lastDrain = report;
            if (report == DrainReport.Complete.INSTANCE && state != Phase.FAILED) {
                state = Phase.CLOSED;
            }
        }
        return report;
    }

    private void stopOwnerBound() {
        ManagedRuntimeAcquisitionStatus.Unknown unknown = null;
        Throwable opaque = null;
        boolean dispatch = false;
        synchronized (stateLock) {
            retirementRequested = true;
            if (state == Phase.CLOSED) return;
            if (state != Phase.FAILED) {
                state = Phase.DRAINING;
            }
            if (effectInFlight || retirementInFlight) return;
            opaque = opaqueRetirementFailure;
            if (ownerResult instanceof ManagedRuntimeAcquisitionStatus.Unknown value) unknown = value;
            if (opaque == null && unknown == null) {
                retirementInFlight = true;
                dispatch = true;
            }
        }
        if (opaque != null) throw new IllegalStateException("Retirement outcome is opaque", opaque);
        if (unknown != null) throwUnknown(unknown);
        if (dispatch) retireOwner(timeout, true);
    }

    private void retireOwner(Duration budget, boolean throwOnUnknown) {
        ManagedRuntimeAcquisitionStatus result;
        try {
            result = acquisitionOwner.retire(budget);
        } catch (Throwable failure) {
            synchronized (stateLock) {
                opaqueRetirementFailure = failure;
                retirementInFlight = false;
            }
            throw DomainLifecycle.<RuntimeException>throwExact(failure);
        }
        Error fatalToDeliver = null;
        Throwable opaque;
        synchronized (stateLock) {
            if (result instanceof ManagedRuntimeAcquisitionStatus.Pending
                    || result instanceof ManagedRuntimeAcquisitionStatus.Unknown
                    || result instanceof ManagedRuntimeAcquisitionStatus.Complete) {
                ownerResult = result;
                if (result instanceof ManagedRuntimeAcquisitionStatus.Complete) {
                    // A genuine Complete from the original owner closes cleanly regardless of prior retries.
                    opaqueRetirementFailure = null;
                    state = Phase.CLOSED;
                }
            } else {
                opaqueRetirementFailure = new IllegalStateException("Unexpected owner retirement result");
            }
            if (result instanceof ManagedRuntimeAcquisitionStatus.Unknown unknown
                    && unknown.getHistory() instanceof Error fatal
                    && fatal != lastDeliveredUnknownFatal
                    && fatal != startupFailure) {
                lastDeliveredUnknownFatal = fatal;
                fatalToDeliver = fatal;
            }
            opaque = opaqueRetirementFailure;
            retirementInFlight = false;
        }
        if (fatalToDeliver != null) throw fatalToDeliver;
        if (opaque != null) {
            throw new IllegalStateException("Retirement outcome is opaque", opaque);
        }
        if (throwOnUnknown && result instanceof ManagedRuntimeAcquisitionStatus.Unknown unknown) {
            throw new RuntimeAcquisitionUnknownException(unknown);
        }
        notifyStopCallbacks();
    }

    private void throwUnknown(ManagedRuntimeAcquisitionStatus.Unknown unknown) {
        Throwable history = unknown.getHistory();
        if (history instanceof Error fatal) {
            boolean deliver;
            synchronized (stateLock) {
                deliver = fatal != lastDeliveredUnknownFatal && fatal != startupFailure;
                if (deliver) lastDeliveredUnknownFatal = fatal;
            }
            if (deliver) throw fatal;
        }
        throw new RuntimeAcquisitionUnknownException(unknown);
    }

    /** Returns an inert snapshot without dispatching retirement or waiting for physical completion. */
    public OwnerRetirementObservation retirement() {
        if (acquisitionOwner == null) {
            throw new IllegalStateException("Not owner-bound");
        }
        Throwable failure;
        ManagedRuntimeAcquisitionStatus result;
        boolean inFlight;
        synchronized (stateLock) {
            failure = opaqueRetirementFailure;
            result = ownerResult;
            inFlight = effectInFlight || retirementInFlight;
        }
        if (failure != null) return new OwnerRetirementObservation.OpaqueFailure(failure);
        if (inFlight) return new OwnerRetirementObservation.Unobserved(OwnerRetirementObservation.BeforeResult.IN_FLIGHT);
        if (result != null) return new OwnerRetirementObservation.OwnerResult(result);
        return new OwnerRetirementObservation.Unobserved(OwnerRetirementObservation.BeforeResult.NOT_ATTEMPTED);
    }

    /**
     * Requests one bounded pass through the original owner. An owner-reported Unknown or Pending
     * may be retried repeatedly through that owner's guards without false opaque promotion.
     */
    public OwnerRetirementObservation retryRetirement(Duration budget) {
        validTimeout(budget);
        if (acquisitionOwner == null) {
            throw new IllegalStateException("Retirement retry is not eligible");
        }
        synchronized (stateLock) {
            if (!retirementRequested || effectInFlight || retirementInFlight
                    || opaqueRetirementFailure != null || state == Phase.CLOSED) {
                throw new IllegalStateException("Retirement retry is not eligible");
            }
            retirementInFlight = true;
        }
        retireOwner(budget, false);
        return retirement();
    }

    /** Acknowledges Spring shutdown after physical retirement, including an explicit retry. */
    @Override
    public void stop(Runnable callback) {
        Objects.requireNonNull(callback);
        // Spring handles a thrown stop itself and does not wait for this callback.
        stop();
        synchronized (stateLock) {
            if (state != Phase.CLOSED) {
                stopCallbacks.add(callback);
                return;
            }
        }
        callback.run();
    }

    private void notifyStopCallbacks() {
        List<Runnable> callbacks;
        synchronized (stateLock) {
            if (state != Phase.CLOSED || stopCallbacks.isEmpty()) return;
            callbacks = List.copyOf(stopCallbacks);
            stopCallbacks.clear();
        }
        Throwable failure = null;
        for (Runnable callback : callbacks) {
            try {
                callback.run();
            } catch (RuntimeException | Error thrown) {
                failure = failure == null ? thrown : retainCleanup(failure, thrown);
            }
        }
        if (failure != null) throw DomainLifecycle.<RuntimeException>throwExact(failure);
    }

    @Override
    public boolean isRunning() {
        synchronized (stateLock) {
            return switch (state) {
                case NEW, CLOSED -> false;
                case PREPARING, READY, DRAINING -> true;
                case FAILED -> acquisitionOwner != null || lastDrain != DrainReport.Complete.INSTANCE;
            };
        }
    }

    public boolean isReady() { return state == Phase.READY; }
    @Override public boolean isAutoStartup() { return false; }
    @Override public int getPhase() { return SmartLifecycle.DEFAULT_PHASE; }

    public DrainReport lastDrain() {
        synchronized (stateLock) {
            return acquisitionOwner == null ? lastDrain : null;
        }
    }

    @Override
    public String operationId() {
        return artifact == null ? "unprotected-host-characterization" : artifact.getBinding().getOperationId();
    }

    @Override
    public ExecutionDiagnostics diagnostics() {
        Phase observed = state;
        InvocationDispatcher current = dispatcher;
        ExecutionDiagnostics owned = current instanceof ManagedRuntimeDispatcher managed
                ? managed.diagnostics() : ExecutionDiagnostics.UNAVAILABLE;
        DrainReport report;
        boolean ownerComplete;
        synchronized (stateLock) {
            report = lastDrain;
            ownerComplete = ownerResult instanceof ManagedRuntimeAcquisitionStatus.Complete;
        }
        ExecutionDiagnosticState phase = switch (observed) {
            case NEW -> ExecutionDiagnosticState.UNKNOWN;
            case PREPARING -> ExecutionDiagnosticState.PREPARING;
            case READY -> owned.getState();
            case DRAINING -> owned.getState() == ExecutionDiagnosticState.FAILED
                    ? ExecutionDiagnosticState.FAILED : ExecutionDiagnosticState.DRAINING;
            case CLOSED -> owned.getState() == ExecutionDiagnosticState.FAILED
                    ? ExecutionDiagnosticState.FAILED : ExecutionDiagnosticState.CLOSED;
            case FAILED -> ExecutionDiagnosticState.FAILED;
        };
        if (acquisitionOwner == null && report instanceof DrainReport.Incomplete incomplete
                && incomplete.getCleanupFailure() != null) {
            phase = ExecutionDiagnosticState.FAILED;
        }
        boolean actual = current instanceof ManagedRuntimeDispatcher;
        int live = actual ? owned.getLiveWorkers()
                : report instanceof DrainReport.Incomplete incomplete ? incomplete.getLiveWorkers() : 0;
        int pending = actual ? owned.getUnfinishedInvocations()
                : report instanceof DrainReport.Incomplete incomplete ? incomplete.getUnfinishedInvocations() : 0;
        boolean retired = acquisitionOwner != null
                ? ownerComplete && owned.getRetirementComplete()
                : (phase == ExecutionDiagnosticState.CLOSED || phase == ExecutionDiagnosticState.FAILED)
                    && (actual ? owned.getRetirementComplete() : report == DrainReport.Complete.INSTANCE);
        return new ExecutionDiagnostics(phase, owned.getGeneration(), owned.getInvocations(), live, pending, retired);
    }

    InvocationDispatcher dispatcher() {
        Phase current = state;
        if (current != Phase.READY) throw new InactiveDomainException(current.name());
        InvocationDispatcher resolved = dispatcher;
        if (resolved == null) throw new InactiveDomainException(state.name());
        return resolved;
    }

    ReviewedOperationArtifact artifact() { return artifact; }
    PreparedOperationResources resources() { return Objects.requireNonNull(resources, "Production requires actual prepared resources"); }
    boolean isRetirementInFlight() { synchronized (stateLock) { return retirementInFlight; } }
    Throwable startupFailure() { synchronized (stateLock) { return startupFailure; } }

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
