package io.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;

import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.RuntimeProfile;
import io.mazewall.enforcer.api.WorkerPolicyBuilder;
import io.mazewall.enforcer.api.execution.DomainLimits;
import io.mazewall.enforcer.api.execution.DrainReport;
import io.mazewall.enforcer.api.execution.InProcessDomain;
import io.mazewall.enforcer.api.execution.ManagedRuntime;
import io.mazewall.testing.MockManagedRuntimeKt;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Real owned dispatch with native installation mocked, not kernel-enforcement evidence. */
@Timeout(15)
class ManagedRuntimeDispatcherTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    @Test void capturesEachInvocationOnCallerAndRunsBodyOnOwnedPlatformWorker() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 2);
            var caller = Thread.currentThread();
            var context = new ThreadLocal<String>();
            var captures = new AtomicInteger();
            var worker = new AtomicReference<Thread>();
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, invocation -> {
                assertSame(caller, Thread.currentThread());
                captures.incrementAndGet();
                String captured = context.get();
                return () -> {
                    assertNull(context.get());
                    context.set(captured);
                    try { return invocation.call(); }
                    finally { context.remove(); }
                };
            });
            try {
                context.set("first");
                assertEquals("first", dispatcher.call(() -> {
                    worker.set(Thread.currentThread());
                    return context.get();
                }));
                context.set("second");
                assertEquals("second", dispatcher.call(context::get));
                assertEquals("second", context.get());
                assertEquals(2, captures.get());
                assertNotSame(caller, worker.get());
                assertFalse(worker.get().isVirtual());
                assertEquals(2L, domain.diagnostics().getInvocations().getAdmitted());
            } finally { context.remove(); }
            return null;
        });
    }

    @Test void sameDomainNestedContinuationStaysOnExactWorkerWithoutReadmission() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain);
            var worker = new AtomicReference<Thread>();
            Object result = dispatcher.call(() -> {
                worker.set(Thread.currentThread());
                return dispatcher.call(() -> {
                    assertSame(worker.get(), Thread.currentThread());
                    return "nested";
                });
            });
            assertEquals("nested", result);
            assertEquals(1L, domain.diagnostics().getInvocations().getAdmitted());
            return null;
        });
    }

    @Test void checkedBodyFailureRetainsOriginalIdentityWithoutReplay() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain(runtime, 1));
            var failure = new Exception("body failure");
            var actions = new AtomicInteger();
            assertSame(failure, assertThrows(Exception.class, () -> dispatcher.call(() -> {
                actions.incrementAndGet();
                throw failure;
            })));
            assertEquals(1, actions.get());
            return null;
        });
    }

    @Test void wrongOwnerRejectsBeforeBody() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            try (var other = ManagedRuntime.open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, TIMEOUT, TIMEOUT)) {
                var dispatcher = new ManagedRuntimeDispatcher(other, domain);
                assertThrows(IllegalArgumentException.class,
                        () -> dispatcher.call(() -> { throw new AssertionError("wrong owner entered body"); }));
                assertEquals(0L, domain.diagnostics().getInvocations().getAdmitted());
            }
            return null;
        });
    }

    @Test void closedOwnerRejectsWithoutCallerFallback() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain);
            assertSame(DrainReport.Complete.INSTANCE, runtime.drain(TIMEOUT));
            assertThrows(RejectedExecutionException.class,
                    () -> dispatcher.call(() -> { throw new AssertionError("closed owner entered body"); }));
            assertEquals(0L, domain.diagnostics().getInvocations().getAdmitted());
            return null;
        });
    }

    @Test void callerInterruptionRequestsCancellationButCannotRetireHeldCleanup() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain);
            var entered = new CountDownLatch(1);
            var bodyRelease = new CountDownLatch(1);
            var cleanupEntered = new CountDownLatch(1);
            var cleanupRelease = new CountDownLatch(1);
            var observed = new CompletableFuture<Throwable>();
            var caller = Thread.ofPlatform().unstarted(() -> {
                try {
                    dispatcher.call(() -> {
                        entered.countDown();
                        try { bodyRelease.await(); return "released"; }
                        finally {
                            cleanupEntered.countDown();
                            assertTrue(cleanupRelease.await(5, TimeUnit.SECONDS));
                        }
                    });
                    observed.complete(new AssertionError("interrupted call returned normally"));
                } catch (Throwable failure) {
                    observed.complete(failure);
                }
            });
            try {
                caller.start();
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                caller.interrupt();
                assertInstanceOf(InterruptedException.class, observed.get(5, TimeUnit.SECONDS));
                assertTrue(cleanupEntered.await(5, TimeUnit.SECONDS));
                assertEquals(1L, domain.diagnostics().getInvocations().getCancellationRequests());
                assertEquals(1, domain.diagnostics().getUnfinishedInvocations());
                assertFalse(domain.diagnostics().getRetirementComplete());
                assertInstanceOf(DrainReport.Incomplete.class, runtime.drain(Duration.ofMillis(20)));
            } catch (Exception failure) {
                throw new AssertionError(failure);
            } finally {
                bodyRelease.countDown();
                cleanupRelease.countDown();
                try { caller.join(5_000); }
                catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
                assertFalse(caller.isAlive());
                assertSame(DrainReport.Complete.INSTANCE, runtime.drain(TIMEOUT));
                assertEquals(0, domain.diagnostics().getLiveWorkers());
                assertTrue(domain.diagnostics().getRetirementComplete());
            }
            return null;
        });
    }

    private static InProcessDomain domain(ManagedRuntime runtime, int admissions) {
        return runtime.prepare(WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build(), new DomainLimits(1, admissions));
    }

    @Test void virtualCallerComposesContextBridgesInLifoOrderOnOwnedPlatformWorkerAndCleansUpOnFailure() {
        assertThrows(NullPointerException.class, () -> InvocationContextBridge.none().andThen(null));
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 4);
            var trace = new ThreadLocal<String>();
            var tenant = new ThreadLocal<String>();
            var events = Collections.synchronizedList(new ArrayList<String>());
            InvocationContextBridge outerTrace = invocation -> {
                assertTrue(Thread.currentThread().isVirtual());
                String captured = trace.get();
                return () -> {
                    assertNull(trace.get());
                    events.add("enter-trace");
                    trace.set(captured);
                    try { return invocation.call(); }
                    finally {
                        trace.remove();
                        events.add("exit-trace");
                    }
                };
            };
            InvocationContextBridge innerTenant = invocation -> {
                assertTrue(Thread.currentThread().isVirtual());
                String captured = tenant.get();
                return () -> {
                    assertNull(tenant.get());
                    events.add("enter-tenant");
                    tenant.set(captured);
                    try { return invocation.call(); }
                    finally {
                        tenant.remove();
                        events.add("exit-tenant");
                    }
                };
            };
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, outerTrace.andThen(innerTenant));

            try {
                var success = new CompletableFuture<String>();
                var vt1 = Thread.ofVirtual().start(() -> {
                    trace.set("trace-123");
                    tenant.set("tenant-abc");
                    try {
                        success.complete((String) dispatcher.call(() -> {
                            assertFalse(Thread.currentThread().isVirtual());
                            return trace.get() + "|" + tenant.get();
                        }));
                    } catch (Throwable thrown) {
                        success.completeExceptionally(thrown);
                    } finally {
                        trace.remove();
                        tenant.remove();
                    }
                });
                vt1.join(5_000);
                assertFalse(vt1.isAlive());
                assertEquals("trace-123|tenant-abc", success.get(5, TimeUnit.SECONDS));
                assertEquals(List.of("enter-trace", "enter-tenant", "exit-tenant", "exit-trace"), events);

                events.clear();
                var checkedBoom = new Exception("checked-boom");
                var failure = new CompletableFuture<Throwable>();
                var vt2 = Thread.ofVirtual().start(() -> {
                    trace.set("trace-456");
                    tenant.set("tenant-def");
                    try {
                        dispatcher.call(() -> {
                            assertFalse(Thread.currentThread().isVirtual());
                            throw checkedBoom;
                        });
                        failure.complete(new AssertionError("expected checked failure"));
                    } catch (Throwable thrown) {
                        failure.complete(thrown);
                    } finally {
                        trace.remove();
                        tenant.remove();
                    }
                });
                vt2.join(5_000);
                assertFalse(vt2.isAlive());
                assertSame(checkedBoom, failure.get(5, TimeUnit.SECONDS));
                assertEquals(List.of("enter-trace", "enter-tenant", "exit-tenant", "exit-trace"), events);

                // Confirm next virtual caller observes an unpolluted worker.
                var clean = new CompletableFuture<String>();
                var vt3 = Thread.ofVirtual().start(() -> {
                    try {
                        clean.complete((String) dispatcher.call(() -> trace.get() + "|" + tenant.get()));
                    } catch (Throwable thrown) {
                        clean.completeExceptionally(thrown);
                    }
                });
                vt3.join(5_000);
                assertFalse(vt3.isAlive());
                assertEquals("null|null", clean.get(5, TimeUnit.SECONDS));
            } catch (Exception failure) {
                throw new AssertionError(failure);
            }
            return null;
        });
    }

    @Test void concurrentVirtualCallersDispatchWithoutPinningCarriers() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = runtime.prepare(WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build(), new DomainLimits(2, 32));
            var context = new ThreadLocal<Integer>();
            InvocationContextBridge bridge = invocation -> {
                Integer captured = context.get();
                return () -> {
                    context.set(captured);
                    try { return invocation.call(); }
                    finally { context.remove(); }
                };
            };
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, bridge.andThen(InvocationContextBridge.none()));
            Path jfrFile = null;
            try {
                jfrFile = Files.createTempFile("mazewall-vt-pin-", ".jfr");
                try (var recording = new Recording()) {
                    recording.enable("jdk.VirtualThreadPinned");
                    recording.start();
                    int callers = 32;
                    var barrier = new CountDownLatch(1);
                    var results = new ArrayList<CompletableFuture<Integer>>(callers);
                    var threads = new ArrayList<Thread>(callers);
                    for (int i = 0; i < callers; i++) {
                        int id = i;
                        var result = new CompletableFuture<Integer>();
                        results.add(result);
                        threads.add(Thread.ofVirtual().start(() -> {
                            context.set(id);
                            try {
                                barrier.await();
                                Integer value = (Integer) dispatcher.call(() -> {
                                    assertFalse(Thread.currentThread().isVirtual());
                                    return context.get();
                                });
                                result.complete(value);
                            } catch (Throwable thrown) {
                                result.completeExceptionally(thrown);
                            } finally {
                                context.remove();
                            }
                        }));
                    }
                    barrier.countDown();
                    for (Thread caller : threads) caller.join(10_000);
                    recording.stop();
                    recording.dump(jfrFile);
                    for (int i = 0; i < callers; i++) {
                        assertEquals(i, results.get(i).get(5, TimeUnit.SECONDS));
                    }
                    var pinned = RecordingFile.readAllEvents(jfrFile).stream()
                            .filter(event -> "jdk.VirtualThreadPinned".equals(event.getEventType().getName()))
                            .toList();
                    assertTrue(pinned.isEmpty(), () -> "Expected zero VirtualThreadPinned events, saw: " + pinned);
                }
            } catch (Exception failure) {
                throw new AssertionError(failure);
            } finally {
                if (jfrFile != null) {
                    try { Files.deleteIfExists(jfrFile); }
                    catch (Exception ignored) { }
                }
            }
            return null;
        });
    }

    @Test void virtualCallerCancellationRestoresBridgedContextBeforeWorkerReuse() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            var context = new ThreadLocal<String>();
            var cleanupDone = new CountDownLatch(1);
            InvocationContextBridge bridge = invocation -> {
                String captured = context.get();
                return () -> {
                    assertNull(context.get());
                    context.set(captured);
                    try { return invocation.call(); }
                    finally {
                        context.remove();
                        cleanupDone.countDown();
                    }
                };
            };
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain, bridge);
            var entered = new CountDownLatch(1);
            var bodyRelease = new CountDownLatch(1);
            var observed = new CompletableFuture<Throwable>();
            var virtualCaller = Thread.ofVirtual().start(() -> {
                context.set("vt-cancelled");
                try {
                    dispatcher.call(() -> {
                        entered.countDown();
                        try { bodyRelease.await(); return "released"; }
                        finally { assertEquals("vt-cancelled", context.get()); }
                    });
                    observed.complete(new AssertionError("expected cancellation"));
                } catch (Throwable thrown) {
                    observed.complete(thrown);
                } finally {
                    context.remove();
                }
            });
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                virtualCaller.interrupt();
                assertInstanceOf(InterruptedException.class, observed.get(5, TimeUnit.SECONDS));
            } catch (Exception failure) {
                throw new AssertionError(failure);
            } finally {
                bodyRelease.countDown();
                try {
                    virtualCaller.join(5_000);
                    assertFalse(virtualCaller.isAlive());
                    assertTrue(cleanupDone.await(5, TimeUnit.SECONDS));
                    long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                    while (domain.diagnostics().getUnfinishedInvocations() > 0 && System.nanoTime() < deadlineNanos) {
                        java.util.concurrent.locks.LockSupport.parkNanos(1_000_000L);
                    }
                    assertEquals(0, domain.diagnostics().getUnfinishedInvocations());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(interrupted);
                }
            }
            assertNull(dispatcher.call(context::get));
            return null;
        });
    }

    private static void awaitUnfinishedZero(InProcessDomain domain) {
        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (domain.diagnostics().getUnfinishedInvocations() > 0 && System.nanoTime() < deadlineNanos) {
            Thread.onSpinWait();
        }
        assertEquals(0, domain.diagnostics().getUnfinishedInvocations());
    }

    @Test void singleSlotDomainReleasesAdmissionPermitBeforeUnfinishedCountHitsZero() {
        MockManagedRuntimeKt.withMockManagedRuntime(runtime -> {
            var domain = domain(runtime, 1);
            var dispatcher = new ManagedRuntimeDispatcher(runtime, domain);
            for (int i = 0; i < 200; i++) {
                var entered = new CompletableFuture<Void>();
                var release = new CountDownLatch(1);
                var done = new CompletableFuture<Void>();
                var caller = Thread.ofPlatform().start(() -> {
                    try {
                        dispatcher.call(() -> {
                            entered.complete(null);
                            release.await();
                            return "ok";
                        });
                    } catch (Throwable thrown) {
                        entered.completeExceptionally(thrown);
                        done.completeExceptionally(thrown);
                        return;
                    }
                    done.complete(null);
                });
                try {
                    entered.get(5, TimeUnit.SECONDS);
                    release.countDown();
                    awaitUnfinishedZero(domain);
                    assertEquals("next", dispatcher.call(() -> "next"));
                    awaitUnfinishedZero(domain);
                    caller.join(5_000);
                    done.get(5, TimeUnit.SECONDS);
                } catch (Exception failure) {
                    throw new AssertionError("Iteration " + i + " failed", failure);
                }
            }
            return null;
        });
    }
}
