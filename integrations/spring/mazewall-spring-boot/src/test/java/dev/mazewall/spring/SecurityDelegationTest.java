package dev.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;

import dev.mazewall.enforcer.api.WorkerPolicyBuilder;
import dev.mazewall.enforcer.api.execution.DomainLimits;
import dev.mazewall.enforcer.api.execution.InProcessDomain;
import dev.mazewall.enforcer.api.execution.ManagedRuntime;
import dev.mazewall.testing.MockManagedRuntimeKt;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

/** Host characterization of supported SecurityContext delegation through InProcessDomain.captureInvocation. */
class SecurityDelegationTest {
    @AfterEach void clearCaller() { SecurityContextHolder.clearContext(); }

    static void principal(String name) {
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(name, null,
                List.of(new SimpleGrantedAuthority("ROLE_" + name.toUpperCase(java.util.Locale.ROOT)))));
        SecurityContextHolder.setContext(context);
    }

    private static InProcessDomain domain(ManagedRuntime runtime, int admissions) {
        return runtime.prepare(WorkerPolicyBuilder.denyList().build(), new DomainLimits(1, admissions));
    }

    @Test void globalAndInheritableStrategiesAndStrategyReplacementRejectRatherThanBleedWorkerContext() {
        var original = SecurityContextHolder.getContextHolderStrategy();
        var bridge = new SpringSecurityContextBridge();
        try {
            for (String mode : List.of(SecurityContextHolder.MODE_GLOBAL, SecurityContextHolder.MODE_INHERITABLETHREADLOCAL)) {
                SecurityContextHolder.setStrategyName(mode);
                assertThrows(IllegalStateException.class, SpringSecurityContextBridge::new);
                assertThrows(IllegalStateException.class, bridge::capture);
            }
        } finally {
            SecurityContextHolder.setContextHolderStrategy(original);
        }
    }

    @Test void capturesFreshSecurityContextCopyPerCallAndRestoresCleanWorker() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 4);
            var bridge = new SpringSecurityContextBridge();
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, bridge);
            var callerContext = SecurityContextHolder.createEmptyContext();
            callerContext.setAuthentication(UsernamePasswordAuthenticationToken.authenticated("alice", null,
                    List.of(new SimpleGrantedAuthority("ROLE_ALICE"))));
            SecurityContextHolder.setContext(callerContext);
            var workerContextRef = new AtomicReference<SecurityContext>();

            Object alice = dispatcher.call(() -> {
                SecurityContext workerCtx = SecurityContextHolder.getContext();
                workerContextRef.set(workerCtx);
                return workerCtx.getAuthentication().getName();
            });
            assertEquals("alice", alice);
            assertNotSame(callerContext, workerContextRef.get(), "Worker must receive a fresh SecurityContext copy");

            principal("bob");
            assertEquals("bob", dispatcher.call(() -> SecurityContextHolder.getContext().getAuthentication().getName()));

            SecurityContextHolder.clearContext();
            assertNull(dispatcher.call(() -> {
                SecurityContext ctx = SecurityContextHolder.getContext();
                var auth = ctx.getAuthentication();
                if (auth == null) SecurityContextHolder.clearContext();
                return auth;
            }));

            principal("bob");
            var fatal = new LinkageError("original delegated fatal");
            assertSame(fatal, assertThrows(LinkageError.class, () -> dispatcher.call(() -> {
                assertEquals("bob", SecurityContextHolder.getContext().getAuthentication().getName());
                throw fatal;
            })));
            return null;
        });
    }

    @Test void defaultDispatcherWithoutBridgeClearsAndVerifiesEmptySecurityContextHolder() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 2);
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain);
            principal("leaked-tenant");
            assertNull(dispatcher.call(() -> {
                SecurityContext ctx = SecurityContextHolder.getContext();
                var auth = ctx.getAuthentication();
                if (auth == null) SecurityContextHolder.clearContext();
                return auth;
            }), "Default bridge must never propagate caller Authentication");
            assertEquals("leaked-tenant", SecurityContextHolder.getContext().getAuthentication().getName());
            return null;
        });
    }

    @Test void cooperativeCancellationRestoresContextBeforeSameWorkerReuse() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 2);
            var bridge = new SpringSecurityContextBridge();
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, bridge);
            var entered = new CountDownLatch(1);
            var ended = new CountDownLatch(1);
            var caller = Thread.ofVirtual().start(() -> {
                principal("alice");
                try {
                    dispatcher.call(() -> {
                        assertEquals("alice", SecurityContextHolder.getContext().getAuthentication().getName());
                        entered.countDown();
                        try { new CountDownLatch(1).await(); return "unexpected"; }
                        finally { ended.countDown(); }
                    });
                } catch (Throwable ignored) {
                    // Expected cancellation.
                } finally {
                    SecurityContextHolder.clearContext();
                }
            });
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                caller.interrupt();
                caller.join(5_000);
                assertTrue(ended.await(5, TimeUnit.SECONDS));
                principal("bob");
                assertEquals("bob", dispatcher.call(() -> SecurityContextHolder.getContext().getAuthentication().getName()));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
            return null;
        });
    }
}
