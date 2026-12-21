package io.mazewall.spring;

import io.mazewall.enforcer.api.execution.DrainReport;
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState;
import io.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import io.mazewall.enforcer.api.execution.IncompleteDrainException;
import io.mazewall.enforcer.api.execution.PreparedOperationResources;
import java.time.Duration;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

/** Legacy closure-backed lifecycle delegate used by the non-acquisition-owner constructors. */
final class LegacyDomainDelegate {
    private final DomainLifecycle owner;
    private final Supplier<InvocationDispatcher> prepare;
    private final Function<Duration, DrainReport> drain;
    private final Duration timeout;
    private final PreparedOperationResources resources;
    private volatile DrainReport lastDrain;

    LegacyDomainDelegate(DomainLifecycle owner, Supplier<InvocationDispatcher> prepare,
            Function<Duration, DrainReport> drain, Duration timeout, PreparedOperationResources resources) {
        this.owner = owner;
        this.prepare = Objects.requireNonNull(prepare);
        this.drain = Objects.requireNonNull(drain);
        this.timeout = Objects.requireNonNull(timeout);
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("Positive bounded drain required");
        }
        this.resources = resources;
    }

    void start() {
        synchronized (owner) {
            DomainLifecycle.Phase current = owner.phase();
            if (current == DomainLifecycle.Phase.READY) return;
            if (current != DomainLifecycle.Phase.NEW) {
                throw new IllegalStateException("Explicit new owner required after retirement: " + current);
            }
            owner.setPhase(DomainLifecycle.Phase.PREPARING);
            try {
                owner.setDispatcher(Objects.requireNonNull(prepare.get()));
                owner.setPhase(DomainLifecycle.Phase.READY);
            } catch (RuntimeException | Error failure) {
                owner.setPhase(DomainLifecycle.Phase.FAILED);
                Throwable primary = failure;
                try {
                    if (resources != null) resources.close(); // Unclaimed owner closes; transferred owner stays with runtime.
                } catch (RuntimeException | Error cleanup) {
                    primary = DomainLifecycle.retainCleanup(primary, cleanup);
                }
                try {
                    lastDrain = drain.apply(timeout);
                    if (lastDrain instanceof DrainReport.Incomplete incomplete) {
                        primary.addSuppressed(new IncompleteDrainException(incomplete));
                    }
                } catch (RuntimeException | Error cleanup) {
                    primary = DomainLifecycle.retainCleanup(primary, cleanup);
                }
                if (primary instanceof Error fatal) throw fatal;
                throw (RuntimeException) primary;
            }
        }
    }

    void stop() {
        synchronized (owner) {
            if (owner.phase() == DomainLifecycle.Phase.CLOSED) return;
            if (owner.phase() == DomainLifecycle.Phase.NEW && resources != null) resources.close();
            owner.setPhase(DomainLifecycle.Phase.DRAINING);
            // Retain prepare/drain closures (and their exact owner) even on timeout or failure.
            lastDrain = Objects.requireNonNull(drain.apply(timeout));
            if (lastDrain == DrainReport.Complete.INSTANCE) owner.setPhase(DomainLifecycle.Phase.CLOSED);
        }
        owner.notifyStopCallbacks();
    }

    DrainReport lastDrain() { return lastDrain; }

    ExecutionDiagnostics diagnostics(DomainLifecycle.Phase observed, InvocationDispatcher current) {
        ExecutionDiagnostics owned = current instanceof ManagedRuntimeDispatcher managed
                ? managed.diagnostics() : ExecutionDiagnostics.UNAVAILABLE;
        DrainReport report = lastDrain;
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
        if (report instanceof DrainReport.Incomplete incomplete && incomplete.getCleanupFailure() != null) {
            phase = ExecutionDiagnosticState.FAILED;
        }
        boolean actual = current instanceof ManagedRuntimeDispatcher;
        int live = actual ? owned.getLiveWorkers()
                : report instanceof DrainReport.Incomplete incomplete ? incomplete.getLiveWorkers() : 0;
        int pending = actual ? owned.getUnfinishedInvocations()
                : report instanceof DrainReport.Incomplete incomplete ? incomplete.getUnfinishedInvocations() : 0;
        boolean retired = (phase == ExecutionDiagnosticState.CLOSED || phase == ExecutionDiagnosticState.FAILED)
                && (actual ? owned.getRetirementComplete() : report == DrainReport.Complete.INSTANCE);
        return new ExecutionDiagnostics(phase, owned.getGeneration(), owned.getInvocations(), live, pending, retired);
    }
}
