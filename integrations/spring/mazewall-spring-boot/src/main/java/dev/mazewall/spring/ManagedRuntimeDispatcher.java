package dev.mazewall.spring;

import dev.mazewall.enforcer.api.execution.ExecutionDiagnostics;
import dev.mazewall.enforcer.api.execution.InProcessDomain;
import dev.mazewall.enforcer.api.execution.InvocationContextBridge;
import dev.mazewall.enforcer.api.execution.InvocationContextSnapshot;
import dev.mazewall.enforcer.api.execution.ManagedRuntime;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;

/** Uses an already explicitly bootstrapped runtime/domain; never installs a native baseline. */
public final class ManagedRuntimeDispatcher implements InvocationDispatcher {
    private static final InvocationContextBridge NO_OP_BRIDGE =
            () -> new InvocationContextSnapshot(Map.of(), ignored -> () -> {});
    private static final InvocationContextBridge DEFAULT_BRIDGE = createDefaultBridge();

    private final ManagedRuntime runtime;
    private final InProcessDomain domain;
    private final InvocationContextBridge contexts;
    private final boolean explicitSecurityBridge;

    public ManagedRuntimeDispatcher(ManagedRuntime runtime, InProcessDomain domain) {
        this(runtime, domain, DEFAULT_BRIDGE, false);
    }

    public ManagedRuntimeDispatcher(ManagedRuntime runtime, InProcessDomain domain, InvocationContextBridge contexts) {
        this(runtime, domain, Objects.requireNonNull(contexts), isSecurityBridge(contexts));
    }

    private ManagedRuntimeDispatcher(ManagedRuntime runtime, InProcessDomain domain,
                                     InvocationContextBridge contexts, boolean explicitSecurityBridge) {
        this.runtime = Objects.requireNonNull(runtime);
        this.domain = Objects.requireNonNull(domain);
        this.contexts = Objects.requireNonNull(contexts);
        this.explicitSecurityBridge = explicitSecurityBridge;
    }

    @Override
    public Object call(Body body) {
        InProcessDomain owned = domain.requireOwner(runtime);
        Callable<Object> captured = owned.captureInvocation(contexts, callable(body));
        return owned.call(captured);
    }

    long generation() { return domain.getGeneration(); }

    ExecutionDiagnostics diagnostics() { return domain.diagnostics(); }

    boolean hasExplicitSecurityBridge() { return explicitSecurityBridge; }

    InvocationContextBridge contexts() { return contexts; }

    /**
     * When Spring Security is on the classpath and no explicit bridge is supplied,
     * unconditionally clear and verify an empty SecurityContextHolder on worker entry/exit.
     */
    static InvocationContextBridge defaultClearBridge() {
        return DEFAULT_BRIDGE;
    }

    private static InvocationContextBridge createDefaultBridge() {
        try {
            Class.forName("org.springframework.security.core.context.SecurityContextHolder",
                    false, ManagedRuntimeDispatcher.class.getClassLoader());
            return SpringSecurityContextBridge.clearOnly();
        } catch (ClassNotFoundException absent) {
            return NO_OP_BRIDGE;
        }
    }

    private static boolean isSecurityBridge(InvocationContextBridge bridge) {
        if (bridge == DEFAULT_BRIDGE || bridge == NO_OP_BRIDGE) return false;
        return bridge.getClass().getName().equals("dev.mazewall.spring.SpringSecurityContextBridge");
    }

    // Shared Callable adaptation is directly host-characterizable without native runtime setup.
    static Callable<Object> callable(Body body) {
        return () -> {
            try {
                return body.proceed();
            } catch (Throwable failure) {
                throw DomainLifecycle.<RuntimeException>throwExact(failure);
            }
        };
    }
}
