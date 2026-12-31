package dev.mazewall.sbob.micronaut;

import dev.mazewall.enforcer.api.Policy;
import dev.mazewall.enforcer.api.PolicyScope;
import dev.mazewall.enforcer.api.PolicyState;
import dev.mazewall.sbob.agent.SbobAgent;
import dev.mazewall.sbob.micronaut.internal.DryRunMicronautKernelBackend;
import dev.mazewall.sbob.runtime.ContainedThreadEnclaveExecutor;
import dev.mazewall.sbob.runtime.DryRunEnclaveExecutor;
import dev.mazewall.sbob.runtime.SbobEnclaveExecutor;
import dev.mazewall.sbob.runtime.SbobEnclaveRunner;
import dev.mazewall.sbob.schema.ExitCode;
import dev.mazewall.sbob.schema.SbobFailureException;
import jakarta.inject.Singleton;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import kotlin.Unit;

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Micronaut-managed enclave dispatcher binding declared {@code @SbobScope} entrypoints from
 * {@link SbobMicronautRuntimeContext} to {@link SbobEnclaveRunner} (or {@link SbobAgent#executeEnclave}).
 */
@Singleton
public class SbobMicronautEnclaveDispatcher {
    private final SbobMicronautRuntimeContext runtimeContext;
    private final SbobEnclaveRunner localRunner;

    /** Creates a dispatcher bound to {@code runtimeContext}. */
    public SbobMicronautEnclaveDispatcher(SbobMicronautRuntimeContext runtimeContext) {
        this.runtimeContext = runtimeContext;
        if (!runtimeContext.isBackedByAgent() && runtimeContext.profile() != null) {
            SbobEnclaveExecutor executor =
                    runtimeContext.backend() instanceof DryRunMicronautKernelBackend
                            ? new DryRunEnclaveExecutor()
                            : new ContainedThreadEnclaveExecutor();
            this.localRunner =
                    new SbobEnclaveRunner(
                            runtimeContext.profile(),
                            executor,
                            () -> {
                                if (runtimeContext.stageK1Receipt() == null) {
                                    throw new SbobFailureException(
                                            ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                                            "Stage K1 steady-state ratchet has not completed; refusing scoped enclave dispatch",
                                            List.of(),
                                            null);
                                }
                                return Unit.INSTANCE;
                            });
        } else {
            this.localRunner = null;
        }
    }

    /** Returns all declared {@code ScopedEntrypoint} IDs when backed by an explicit profile. */
    public Set<String> declaredEntrypointIds() {
        if (localRunner != null) {
            return localRunner.declaredEntrypointIds();
        }
        if (runtimeContext.profile() != null) {
            return runtimeContext.profile().getScopedEntrypoints().stream()
                    .map(ep -> ep.getId())
                    .collect(java.util.stream.Collectors.toUnmodifiableSet());
        }
        return Set.of();
    }

    /** Returns the precompiled thread-local policy for {@code entrypointId} on an explicit local context. */
    public Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> policyFor(String entrypointId) {
        if (localRunner == null) {
            throw new SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "Local policy lookup requires an explicit non-agent SbobMicronautRuntimeContext",
                    List.of(),
                    null);
        }
        return localRunner.policyFor(entrypointId);
    }

    /** Executes {@code action} strictly inside the enclave declared for {@code entrypointId}. */
    public <T> T execute(String entrypointId, Callable<T> action) {
        if (runtimeContext.isBackedByAgent()) {
            return SbobAgent.executeEnclave(entrypointId, action);
        }
        if (localRunner == null) {
            throw new SbobFailureException(
                    ExitCode.ERR_KERNEL_CONFINEMENT_UNAVAILABLE,
                    "SbobMicronautRuntimeContext is dormant; refusing scoped enclave dispatch for '" + entrypointId + "'",
                    List.of(),
                    null);
        }
        return localRunner.execute(entrypointId, action);
    }
}
