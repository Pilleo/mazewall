package dev.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;
import dev.mazewall.enforcer.api.execution.DrainReport;
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState;
import dev.mazewall.enforcer.api.execution.ExecutionGeneration;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.beans.BeansException;
import org.springframework.context.support.DefaultLifecycleProcessor;
import org.springframework.context.support.GenericApplicationContext;

class DomainLifecycleTest {
    @Test void aThrowingStopLeavesCompletionOfThatRequestToSpring() {
        var drains = new AtomicInteger();
        var callbacks = new AtomicInteger();
        var failure = new IllegalStateException("drain failed");
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(
                () -> body -> body.proceed(),
                timeout -> {
                    if (drains.incrementAndGet() == 1) throw failure;
                    return DrainReport.Complete.INSTANCE;
                },
                Duration.ofMillis(50));
        lifecycle.start();
        assertSame(failure, assertThrows(IllegalStateException.class, () -> lifecycle.stop(callbacks::incrementAndGet)));
        lifecycle.stop();
        assertSame(DrainReport.Complete.INSTANCE, lifecycle.lastDrain());
        assertEquals(0, callbacks.get(), "Spring has already handled the failed stop request");
    }

    @Test void applicationCanStopAnUnstartedOwnerAfterSpringRefreshFails() {
        var drains = new AtomicInteger();
        var releases = new AtomicInteger();
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(
                () -> fail("refresh must not start an explicitly owned lifecycle"),
                timeout -> { drains.incrementAndGet(); return DrainReport.Complete.INSTANCE; },
                Duration.ofMillis(50));
        try (var context = new GenericApplicationContext()) {
            context.getBeanFactory().registerSingleton("protectedDomain", lifecycle);
            context.registerBean("broken", Object.class, () -> { throw new IllegalStateException("refresh failure"); });
            assertThrows(BeansException.class, context::refresh);
        }
        assertEquals(0, drains.get());
        assertEquals(0, releases.get());
        lifecycle.stop(releases::incrementAndGet);
        assertEquals(1, drains.get());
        assertEquals(1, releases.get());
        assertFalse(lifecycle.isRunning());
    }

    @Test void springStillStopsAnExplicitlyDrainingLifecycleAndCallbackWaitsForRetirement() {
        var drains = new AtomicInteger();
        var callbacks = new AtomicInteger();
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(
                () -> body -> body.proceed(),
                timeout -> drains.incrementAndGet() <= 2
                        ? new DrainReport.Incomplete(1, 1, null) : DrainReport.Complete.INSTANCE,
                Duration.ofMillis(50));
        try (var context = new GenericApplicationContext()) {
            var processor = new DefaultLifecycleProcessor();
            processor.setTimeoutPerShutdownPhase(20);
            context.registerBean("lifecycleProcessor", DefaultLifecycleProcessor.class, () -> processor);
            context.getBeanFactory().registerSingleton("protectedDomain", lifecycle);
            context.refresh();
            lifecycle.start();
            lifecycle.stop(callbacks::incrementAndGet);
            assertInstanceOf(DrainReport.Incomplete.class, lifecycle.lastDrain());
            assertEquals(0, callbacks.get(), "bounded drain must not acknowledge physical retirement");
            assertThrows(DomainLifecycle.InactiveDomainException.class, lifecycle::dispatcher);
            context.close();
            assertEquals(2, drains.get(), "Spring must still see the explicitly draining lifecycle");
            assertEquals(0, callbacks.get());
            lifecycle.stop();
            assertSame(DrainReport.Complete.INSTANCE, lifecycle.lastDrain());
            assertEquals(1, callbacks.get());
            lifecycle.stop();
            assertEquals(1, callbacks.get());
        }
    }

    @Test void explicitPreparationAndIncompleteDrainRetainOwnerAndRejectNewAdmission() {
        AtomicInteger prepare = new AtomicInteger();
        AtomicInteger drains = new AtomicInteger();
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(
                () -> { prepare.incrementAndGet(); return body -> body.proceed(); },
                timeout -> drains.incrementAndGet() == 1 ? new DrainReport.Incomplete(1, 1, null) : DrainReport.Complete.INSTANCE,
                Duration.ofMillis(50));
        assertFalse(lifecycle.isAutoStartup());
        assertInstanceOf(DomainLifecycle.InactiveDomainException.class, assertThrows(IllegalStateException.class, lifecycle::dispatcher));
        lifecycle.start();
        assertTrue(lifecycle.isRunning());
        assertEquals(ExecutionDiagnosticState.UNKNOWN, lifecycle.diagnostics().getState(),
                "trusted uncontained characterization cannot invent protected readiness");
        lifecycle.stop();
        assertTrue(lifecycle.isRunning());
        assertFalse(lifecycle.isReady());
        assertInstanceOf(DrainReport.Incomplete.class, lifecycle.lastDrain());
        var pending = lifecycle.diagnostics();
        assertEquals(ExecutionDiagnosticState.DRAINING, pending.getState());
        assertEquals(1, pending.getLiveWorkers());
        assertEquals(1, pending.getUnfinishedInvocations());
        assertFalse(pending.getRetirementComplete());
        assertInstanceOf(DomainLifecycle.InactiveDomainException.class, assertThrows(IllegalStateException.class, lifecycle::dispatcher));
        assertThrows(IllegalStateException.class, lifecycle::start);
        lifecycle.stop();
        assertSame(DrainReport.Complete.INSTANCE, lifecycle.lastDrain());
        assertEquals(ExecutionDiagnosticState.CLOSED, lifecycle.diagnostics().getState());
        assertTrue(lifecycle.diagnostics().getRetirementComplete());
        assertFalse(pending.getRetirementComplete(), "a captured incomplete sample cannot become complete");
        assertEquals(1, prepare.get());
        assertEquals(2, drains.get());
    }

    @Test void passiveSnapshotDoesNotWaitForPreparationOrStartAnotherOwner() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var preparations = new AtomicInteger();
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(() -> {
            preparations.incrementAndGet();
            entered.countDown();
            try {
                if (!release.await(10, TimeUnit.SECONDS)) throw new AssertionError("held preparation was not released");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(interrupted);
            }
            return body -> body.proceed();
        }, timeout -> DrainReport.Complete.INSTANCE, Duration.ofSeconds(5));
        assertEquals(ExecutionDiagnosticState.UNKNOWN, lifecycle.diagnostics().getState());
        assertEquals(0, preparations.get());
        var starter = Thread.ofPlatform().unstarted(lifecycle::start);
        try {
            starter.start();
            assertTrue(entered.await(5, TimeUnit.SECONDS));
            var snapshot = CompletableFuture.supplyAsync(lifecycle::diagnostics).get(5, TimeUnit.SECONDS);
            assertEquals(ExecutionDiagnosticState.PREPARING, snapshot.getState());
            assertSame(ExecutionGeneration.Unavailable.INSTANCE, snapshot.getGeneration());
            assertEquals(1, preparations.get());
        } finally {
            release.countDown();
            starter.join(5_000);
            assertFalse(starter.isAlive());
            lifecycle.stop();
        }
    }

    @Test void preparationFailureRemainsInactiveAndDrainsRetainedOwner() {
        var failure = new IllegalStateException("required installation failed");
        AtomicInteger drains = new AtomicInteger();
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(() -> { throw failure; },
                timeout -> { drains.incrementAndGet(); return DrainReport.Complete.INSTANCE; }, Duration.ofMillis(50));
        assertSame(failure, assertThrows(IllegalStateException.class, lifecycle::start));
        assertFalse(lifecycle.isRunning());
        assertThrows(IllegalStateException.class, lifecycle::dispatcher);
        assertEquals(1, drains.get());
    }

    @Test void dispatcherDoesNotBlockWhileDrainHoldsMonitor() throws Exception {
        var drainEntered = new CountDownLatch(1);
        var drainRelease = new CountDownLatch(1);
        var lifecycle = DomainLifecycle.forTrustedHostCharacterization(() -> body -> body.proceed(),
                timeout -> {
                    drainEntered.countDown();
                    try {
                        if (!drainRelease.await(10, TimeUnit.SECONDS)) throw new AssertionError("held drain not released");
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException(interrupted);
                    }
                    return DrainReport.Complete.INSTANCE;
                }, Duration.ofSeconds(5));
        lifecycle.start();
        var stopper = Thread.ofPlatform().unstarted(lifecycle::stop);
        try {
            stopper.start();
            assertTrue(drainEntered.await(5, TimeUnit.SECONDS));
            var failure = new CompletableFuture<Throwable>();
            var vthread = Thread.ofVirtual().start(() -> {
                try {
                    lifecycle.dispatcher();
                    failure.complete(new AssertionError("expected InactiveDomainException"));
                } catch (Throwable thrown) {
                    failure.complete(thrown);
                }
            });
            assertInstanceOf(DomainLifecycle.InactiveDomainException.class, failure.get(5, TimeUnit.SECONDS));
            vthread.join(5_000);
            assertFalse(vthread.isAlive());
        } finally {
            drainRelease.countDown();
            stopper.join(5_000);
            assertFalse(stopper.isAlive());
        }
    }
}
