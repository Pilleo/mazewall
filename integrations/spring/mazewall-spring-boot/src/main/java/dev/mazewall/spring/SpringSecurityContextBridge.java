package dev.mazewall.spring;

import dev.mazewall.enforcer.api.execution.InvocationContextBridge;
import dev.mazewall.enforcer.api.execution.InvocationContextSnapshot;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

/**
 * Optional supported Spring Security delegation implementing {@link InvocationContextBridge}.
 * Instantiate only when Spring Security is present and explicitly enabled.
 * Captures only the caller's {@link Authentication} snapshot without mutating empty caller
 * {@link ThreadLocal}s and wraps it in a fresh {@link SecurityContext} copy per worker call.
 */
public final class SpringSecurityContextBridge implements InvocationContextBridge {
    private final SecurityContextHolderStrategy strategy = SecurityContextHolder.getContextHolderStrategy();

    private record CapturedAuthentication(Authentication authentication) {}

    public SpringSecurityContextBridge() {
        verifyStrategy(strategy);
    }

    private static void verifyStrategy(SecurityContextHolderStrategy candidate) {
        try {
            Class<?> supported = Class.forName(
                    "org.springframework.security.core.context.ThreadLocalSecurityContextHolderStrategy",
                    false, SecurityContextHolder.class.getClassLoader());
            if (candidate.getClass() != supported) {
                throw new IllegalStateException(
                        "Supported Security delegation requires the standard thread-local holder strategy");
            }
        } catch (ClassNotFoundException unsupported) {
            throw new IllegalStateException(
                    "Supported Security thread-local holder strategy is unavailable", unsupported);
        }
    }

    @Override
    public InvocationContextSnapshot capture() {
        if (SecurityContextHolder.getContextHolderStrategy() != strategy) {
            throw new IllegalStateException(
                    "Security holder strategy changed after explicit bridge configuration");
        }
        Authentication captured = snapshotWithoutMutatingEmpty(strategy);
        // Bind the single-use snapshot to this returned InvocationContextSnapshot rather than a
        // bridge-level map so discarded snapshots never retain Authentication entries.
        AtomicReference<CapturedAuthentication> entryRef =
                new AtomicReference<>(new CapturedAuthentication(captured));
        return new InvocationContextSnapshot(Map.of(), ignored -> {
            CapturedAuthentication entry = entryRef.getAndSet(null);
            if (SecurityContextHolder.getContextHolderStrategy() != strategy) {
                throw new IllegalStateException(
                        "Security holder strategy changed before worker context install");
            }
            if (entry == null) {
                throw new IllegalStateException("Missing captured SecurityContext snapshot for invocation");
            }
            Authentication prior = snapshotWithoutMutatingEmpty(strategy);
            if (entry.authentication() != null) {
                SecurityContext freshCopy = strategy.createEmptyContext();
                freshCopy.setAuthentication(entry.authentication());
                strategy.setContext(freshCopy);
            } else {
                strategy.clearContext();
            }
            return () -> {
                if (SecurityContextHolder.getContextHolderStrategy() != strategy) {
                    throw new IllegalStateException(
                            "Security holder strategy changed before worker context restore");
                }
                if (prior != null) {
                    SecurityContext restored = strategy.createEmptyContext();
                    restored.setAuthentication(prior);
                    strategy.setContext(restored);
                } else {
                    strategy.clearContext();
                    Authentication residual = snapshotWithoutMutatingEmpty(strategy);
                    if (residual != null) {
                        throw new IllegalStateException(
                                "SecurityContextHolder was not empty after worker exit");
                    }
                }
            };
        });
    }

    /** Returns a bridge that unconditionally clears and verifies an empty SecurityContextHolder on worker entry/exit. */
    public static InvocationContextBridge clearOnly() {
        return () -> new InvocationContextSnapshot(Map.of(), ignored -> {
            SecurityContextHolderStrategy current = SecurityContextHolder.getContextHolderStrategy();
            verifyStrategy(current);
            current.clearContext();
            if (snapshotWithoutMutatingEmpty(current) != null) {
                throw new IllegalStateException("SecurityContextHolder was not empty on worker entry");
            }
            return () -> {
                SecurityContextHolderStrategy active = SecurityContextHolder.getContextHolderStrategy();
                active.clearContext();
                if (snapshotWithoutMutatingEmpty(active) != null) {
                    throw new IllegalStateException("SecurityContextHolder was not empty on worker exit");
                }
            };
        });
    }

    private static Authentication snapshotWithoutMutatingEmpty(SecurityContextHolderStrategy strategy) {
        SecurityContext existing = strategy.getContext();
        Authentication authentication = existing != null ? existing.getAuthentication() : null;
        if (authentication == null) {
            strategy.clearContext();
        }
        return authentication;
    }
}
