package io.mazewall.spring;

import io.mazewall.enforcer.api.ReviewedOperationArtifact;
import io.mazewall.enforcer.api.execution.DomainLimits;
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState;
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import io.mazewall.enforcer.api.execution.InProcessDomain;
import io.mazewall.enforcer.api.execution.ManagedRuntime;
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionOwner;
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus;
import io.mazewall.enforcer.api.execution.PreparedOperationResources;
import io.mazewall.enforcer.api.execution.RuntimeAcquisitionPendingException;
import io.mazewall.enforcer.api.execution.RuntimeAcquisitionUnknownException;
import java.time.Duration;
import java.util.Objects;

/** Acquisition-owner-bound lifecycle delegate; never holds the lifecycle monitor across runtime I/O. */
final class OwnerBoundDomainDelegate {
    private final DomainLifecycle owner;
    private final ManagedRuntime runtime;
    private final ManagedRuntimeAcquisitionOwner acquisitionOwner;
    private final ReviewedOperationArtifact artifact;
    private final DomainLimits limits;
    private final PreparedOperationResources resources;
    private final Duration timeout;
    private final InvocationContextBridge contexts;
    private final BoundedFailureLedger failures = new BoundedFailureLedger();
    private Thread startActor;
    private InProcessDomain preparedDomain;
    private boolean effectInFlight;
    private boolean retirementRequested;
    private boolean retirementInFlight;
    private boolean automaticRetirementReserved;
    private ManagedRuntimeAcquisitionStatus ownerResult;

    OwnerBoundDomainDelegate(DomainLifecycle owner, ManagedRuntime runtime,
            ManagedRuntimeAcquisitionOwner acquisitionOwner, ReviewedOperationArtifact artifact,
            DomainLimits limits, PreparedOperationResources resources, Duration timeout,
            InvocationContextBridge contexts) {
        this.owner = owner;
        this.runtime = Objects.requireNonNull(runtime);
        this.acquisitionOwner = Objects.requireNonNull(acquisitionOwner);
        this.artifact = Objects.requireNonNull(artifact);
        this.limits = Objects.requireNonNull(limits);
        this.resources = Objects.requireNonNull(resources);
        this.timeout = DomainLifecycle.validTimeout(timeout);
        this.contexts = Objects.requireNonNull(contexts);
        if (!acquisitionOwner.ownsRuntime(runtime)
                || !(acquisitionOwner.status() instanceof ManagedRuntimeAcquisitionStatus.Active)) {
            throw new IllegalArgumentException("An active original owner and runtime are required");
        }
    }

    void start() {
        synchronized (owner) {
            DomainLifecycle.Phase current = owner.phase();
            if (current == DomainLifecycle.Phase.READY) return;
            if (current != DomainLifecycle.Phase.NEW) {
                throw new IllegalStateException("Explicit new owner required: " + current);
            }
            owner.setPhase(DomainLifecycle.Phase.PREPARING);
            effectInFlight = true;
            startActor = Thread.currentThread();
        }
        InProcessDomain domain = null;
        InvocationDispatcher result = null;
        Throwable failure = null;
        try {
            domain = runtime.prepare(artifact, limits, resources);
            synchronized (owner) {
                if (startActor != Thread.currentThread() || !effectInFlight) {
                    throw new IllegalStateException("Invalid preparation actor");
                }
                preparedDomain = domain;
            }
            result = new ManagedRuntimeDispatcher(runtime, domain, contexts);
        } catch (Throwable thrown) {
            failure = thrown;
        }
        boolean active = false;
        if (failure == null) {
            try { active = acquisitionOwner.status() instanceof ManagedRuntimeAcquisitionStatus.Active; }
            catch (Throwable thrown) { failure = thrown; }
        }
        boolean externallyRetired = false;
        synchronized (owner) {
            if (startActor != Thread.currentThread() || !effectInFlight) {
                throw new IllegalStateException("Invalid preparation actor");
            }
            failures.recordStartupFailure(failure);
            if (result != null) owner.setDispatcher(result);
            effectInFlight = false;
            if (failure != null) owner.setPhase(DomainLifecycle.Phase.FAILED);
            else if (retirementRequested) owner.setPhase(DomainLifecycle.Phase.DRAINING);
            else if (active) owner.setPhase(DomainLifecycle.Phase.READY);
            else {
                retirementRequested = true;
                owner.setPhase(DomainLifecycle.Phase.DRAINING);
                externallyRetired = true;
            }
        }
        if (externallyRetired) {
            stop();
            ManagedRuntimeAcquisitionStatus observed;
            synchronized (owner) { observed = ownerResult; }
            if (observed instanceof ManagedRuntimeAcquisitionStatus.Pending pending) {
                throw new RuntimeAcquisitionPendingException(pending);
            }
            throw new IllegalStateException("Original owner retired during preparation");
        }
        if (failure != null) {
            try { stop(); } catch (Throwable cleanup) {
                synchronized (owner) { failures.recordCleanupFailure(cleanup); }
                if (cleanup != failure) {
                    Throwable primary = cleanup instanceof Error && !(failure instanceof Error) ? cleanup : failure;
                    Throwable secondary = primary == cleanup ? failure : cleanup;
                    try { primary.addSuppressed(secondary); }
                    catch (Throwable metadata) { synchronized (owner) { failures.recordMetadataFailure(metadata); } }
                    failure = primary;
                }
            }
            throw DomainLifecycle.<RuntimeException>throwExact(failure);
        }
    }

    void stop() {
        ManagedRuntimeAcquisitionStatus.Unknown unknown = null;
        Throwable opaque = null;
        boolean dispatch = false;
        synchronized (owner) {
            retirementRequested = true;
            if (owner.phase() != DomainLifecycle.Phase.CLOSED) owner.setPhase(DomainLifecycle.Phase.DRAINING);
            if (effectInFlight) {
                automaticRetirementReserved = true;
                return;
            }
            if (retirementInFlight) return;
            opaque = failures.opaqueFailure();
            if (ownerResult instanceof ManagedRuntimeAcquisitionStatus.Unknown value) unknown = value;
            if (opaque == null && unknown == null && !automaticRetirementReserved) {
                automaticRetirementReserved = true;
                retirementInFlight = true;
                dispatch = true;
            }
        }
        if (opaque != null) throw new IllegalStateException("Retirement outcome is opaque", opaque);
        if (unknown != null) throwUnknown(unknown);
        if (dispatch) retire(timeout, true);
    }

    private void retire(Duration budget, boolean throwOnUnknown) {
        ManagedRuntimeAcquisitionStatus result;
        try {
            result = acquisitionOwner.retire(budget);
        } catch (Throwable failure) {
            synchronized (owner) {
                failures.recordRetirementFailure(failure);
                retirementInFlight = false;
            }
            throw DomainLifecycle.<RuntimeException>throwExact(failure);
        }
        Throwable history = result instanceof ManagedRuntimeAcquisitionStatus.Pending pending ? pending.getHistory()
                : result instanceof ManagedRuntimeAcquisitionStatus.Unknown unknown ? unknown.getHistory()
                : result instanceof ManagedRuntimeAcquisitionStatus.Complete complete ? complete.getHistory() : null;
        Error fatalToDeliver = null;
        synchronized (owner) {
            failures.recordOwnerHistory(history);
            if (result instanceof ManagedRuntimeAcquisitionStatus.Pending
                    || result instanceof ManagedRuntimeAcquisitionStatus.Unknown
                    || result instanceof ManagedRuntimeAcquisitionStatus.Complete) {
                ownerResult = result;
                if (result instanceof ManagedRuntimeAcquisitionStatus.Complete
                        && failures.retirementFailure() == null) {
                    owner.setPhase(DomainLifecycle.Phase.CLOSED);
                }
            } else {
                failures.recordUnexpectedOwnerResult(result);
            }
            if (result instanceof ManagedRuntimeAcquisitionStatus.Unknown && history instanceof Error fatal
                    && failures.claimUnknownFatal(fatal)) {
                fatalToDeliver = fatal;
            }
            retirementInFlight = false;
        }
        if (fatalToDeliver != null) throw fatalToDeliver;
        Throwable retirementFailure = failures.retirementFailure();
        if (retirementFailure != null) {
            throw new IllegalStateException("Retirement outcome is opaque", retirementFailure);
        }
        if (throwOnUnknown && result instanceof ManagedRuntimeAcquisitionStatus.Unknown unknown) {
            throw new RuntimeAcquisitionUnknownException(unknown);
        }
        owner.notifyStopCallbacks();
    }

    private void throwUnknown(ManagedRuntimeAcquisitionStatus.Unknown unknown) {
        Throwable history = unknown.getHistory();
        if (history instanceof Error fatal) {
            boolean deliver;
            synchronized (owner) { deliver = failures.claimUnknownFatal(fatal); }
            if (deliver) throw fatal;
        }
        throw new RuntimeAcquisitionUnknownException(unknown);
    }

    DomainLifecycle.OwnerRetirementObservation retirement() {
        Throwable failure;
        ManagedRuntimeAcquisitionStatus result;
        boolean inFlight;
        synchronized (owner) {
            failure = failures.opaqueFailure();
            result = ownerResult;
            inFlight = effectInFlight || retirementInFlight;
        }
        if (failure != null) return new DomainLifecycle.OwnerRetirementObservation.OpaqueFailure(failure);
        if (inFlight) {
            return new DomainLifecycle.OwnerRetirementObservation.Unobserved(
                    DomainLifecycle.OwnerRetirementObservation.BeforeResult.IN_FLIGHT);
        }
        if (result != null) return new DomainLifecycle.OwnerRetirementObservation.OwnerResult(result);
        return new DomainLifecycle.OwnerRetirementObservation.Unobserved(
                DomainLifecycle.OwnerRetirementObservation.BeforeResult.NOT_ATTEMPTED);
    }

    DomainLifecycle.OwnerRetirementObservation retryRetirement(Duration budget) {
        DomainLifecycle.validTimeout(budget);
        synchronized (owner) {
            if (!retirementRequested || effectInFlight || retirementInFlight
                    || failures.hasOpaqueFailure() || owner.phase() == DomainLifecycle.Phase.CLOSED) {
                throw new IllegalStateException("Retirement retry is not eligible");
            }
            retirementInFlight = true;
        }
        retire(budget, false);
        return retirement();
    }

    ExecutionDiagnostics diagnostics(DomainLifecycle.Phase observed, InvocationDispatcher current) {
        if (!(current instanceof ManagedRuntimeDispatcher managed)) return ExecutionDiagnostics.UNAVAILABLE;
        ExecutionDiagnostics owned = managed.diagnostics();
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
        boolean ownerComplete;
        synchronized (owner) { ownerComplete = ownerResult instanceof ManagedRuntimeAcquisitionStatus.Complete; }
        boolean retired = ownerComplete && owned.getRetirementComplete();
        return new ExecutionDiagnostics(phase, owned.getGeneration(), owned.getInvocations(),
                owned.getLiveWorkers(), owned.getUnfinishedInvocations(), retired);
    }

    boolean isRetirementInFlight() { return retirementInFlight; }
    Throwable startupFailure() { return failures.startupFailure(); }
}
