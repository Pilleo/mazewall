package io.mazewall.spring;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.mazewall.enforcer.api.*;
import io.mazewall.enforcer.api.execution.*;
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider;
import io.mazewall.platform.engine.LinuxNative;
import io.mazewall.testing.DelegatingNativeEngineFixture;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.context.support.DefaultLifecycleProcessor;
import org.springframework.context.support.GenericApplicationContext;

class OwnerBoundDomainLifecycleTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(15);

    @TempDir static Path sharedDir;
    private static Path workerJar;
    private static URLClassLoader workerLoader;
    private static Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> workerPolicy;
    private static KernelCapability<Integer> landlockCapability;

    private AtomicInteger closes;
    private AtomicReference<Error> closeFailure;
    private AtomicBoolean blockPrepare;
    private AtomicReference<CountDownLatch> activeReached;
    private AtomicReference<CountDownLatch> activeRelease;

    @BeforeAll static void compileSharedWorkerFixture() throws Exception {
        landlockCapability = RealPlatformProvider.INSTANCE.getLandlockCapability();
        var source = sharedDir.resolve("DirectWorker.java");
        Files.writeString(source, "package fixture; public class DirectWorker { public int call() { return 7; } }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", sharedDir.toString(), source.toString()));
        workerJar = sharedDir.resolve("worker.jar");
        try (var out = new JarOutputStream(Files.newOutputStream(workerJar))) {
            out.putNextEntry(new JarEntry("fixture/DirectWorker.class"));
            out.write(Files.readAllBytes(sharedDir.resolve("fixture/DirectWorker.class")));
            out.closeEntry();
        }
        workerLoader = new URLClassLoader(new URL[] { workerJar.toUri().toURL() }, ClassLoader.getPlatformClassLoader());
        workerPolicy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowFsRead(workerJar).build();
    }

    @AfterAll static void closeSharedWorkerLoader() throws Exception {
        if (workerLoader != null) workerLoader.close();
    }

    @BeforeEach void installNativeFixture() {
        assumeTrue(landlockCapability instanceof KernelCapability.Available<?> available
                && ((Number) available.getValue()).intValue() >= 3);
        closes = new AtomicInteger();
        closeFailure = new AtomicReference<>();
        blockPrepare = new AtomicBoolean();
        activeReached = new AtomicReference<>(new CountDownLatch(1));
        activeRelease = new AtomicReference<>(new CountDownLatch(1));
        DelegatingNativeEngineFixture.install(
                closes::incrementAndGet,
                () -> {
                    Error failure = closeFailure.getAndSet(null);
                    if (failure != null) throw failure;
                },
                this::awaitPrepareBarrierIfArmed);
        DelegatingNativeEngineFixture.installPlatformProvider(linuxPlatformProvider());
    }

    @AfterEach void resetNativeFixture() {
        if (closeFailure != null) closeFailure.set(null);
        if (activeRelease != null) activeRelease.get().countDown();
        DelegatingNativeEngineFixture.resetAll();
    }

    private void awaitPrepareBarrierIfArmed() {
        if (!blockPrepare.compareAndSet(true, false)) return;
        activeReached.get().countDown();
        boolean interrupted = false;
        try {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            for (;;) {
                try {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0 || !activeRelease.get().await(remaining, TimeUnit.NANOSECONDS)) {
                        throw new AssertionError("prepare barrier timed out");
                    }
                    break;
                } catch (InterruptedException ignored) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static MockPlatformProvider linuxPlatformProvider() {
        return new MockPlatformProvider() {
            @Override public String getOsName() { return "Linux"; }
            @Override public String getOsVersion() { return RealPlatformProvider.INSTANCE.getOsVersion(); }
            @Override public String getOsArch() { return RealPlatformProvider.INSTANCE.getOsArch(); }
            @Override public boolean hasKernelSeccompSupport() { return true; }
            @Override public SeccompMode getSeccompMode() { return RealPlatformProvider.INSTANCE.getSeccompMode(); }
            @Override public LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> checkSeccompSanity() {
                return DelegatingNativeEngineFixture.linuxError(22);
            }
            @Override public boolean isNoNewPrivsEnabled() { return RealPlatformProvider.INSTANCE.isNoNewPrivsEnabled(); }
            @Override public YamaPtraceScope getYamaPtraceScope() { return RealPlatformProvider.INSTANCE.getYamaPtraceScope(); }
            @Override public int getLandlockAbiVersion() { return RealPlatformProvider.INSTANCE.getLandlockAbiVersion(); }
            @Override public KernelCapability<Integer> getLandlockCapability() { return landlockCapability; }
            @Override public boolean probeSeccompTsync() { return true; }
            @Override public boolean probeSeccompUserNotif() { return true; }
            @Override public boolean probeCetSupported() { return false; }
            @Override public boolean isContainer() { return RealPlatformProvider.INSTANCE.isContainer(); }
        };
    }

    private static GenericApplicationContext contextWithBoundedShutdown(DomainLifecycle lifecycle) {
        var context = new GenericApplicationContext();
        context.registerBean("lifecycleProcessor", DefaultLifecycleProcessor.class, () -> {
            var processor = new DefaultLifecycleProcessor();
            processor.setTimeoutPerShutdownPhase(20);
            return processor;
        });
        context.getBeanFactory().registerSingleton("lifecycle", lifecycle);
        return context;
    }

    private static final class WorkerDependency implements DisposableBean {
        private final AtomicBoolean destroyed = new AtomicBoolean();

        void use() { assertFalse(destroyed.get(), "live worker lost its dependency"); }

        @Override public void destroy() { assertTrue(destroyed.compareAndSet(false, true)); }
    }

    private static final class OwnerScenario implements AutoCloseable {
        final ManagedRuntimeAcquisitionOwner owner = ManagedRuntimeAcquisitionOwner.create();
        final PreparedResolutionOwner resolution = PreparedResolutionOwner.create();
        final PreparedOperationResources resources;
        final ReviewedOperationArtifact reviewed;
        final ManagedRuntime runtime;

        OwnerScenario(String operationId, Duration drainTimeout) throws Exception {
            resources = resolution.resolve(
                    RuntimeProfile.HOTSPOT_JIT,
                    workerPolicy,
                    workerLoader.loadClass("fixture.DirectWorker"),
                    Set.of());
            var binding = new OperationBinding(
                    operationId,
                    OperationAdapter.CALLABLE,
                    resources.getImplementationSha256(),
                    resources.getResourceGeneration(),
                    Map.of("entryPoint", "call()I"));
            var document = new OperationPolicyDocument(
                    binding,
                    CanonicalPolicyArtifact.Companion.worker(RuntimeProfile.HOTSPOT_JIT, workerPolicy),
                    Set.of(),
                    Map.of());
            reviewed = ReviewedOperationArtifact.load(
                    document.toJson(),
                    new TrustedPolicyReview("test-only", document.sha256(), Set.of()),
                    binding);
            runtime = owner.start(drainTimeout, TIMEOUT);
        }

        DomainLifecycle lifecycle(Duration stopTimeout) {
            return new DomainLifecycle(
                    runtime, owner, reviewed, new DomainLimits(1, 1), resources,
                    stopTimeout, InvocationContextBridge.none());
        }

        @Override public void close() {
            try { owner.retire(TIMEOUT); }
            finally { resolution.close(); }
        }
    }

    @Test void rejectsMissingRuntimeBeforePreparation() {
        var owner = ManagedRuntimeAcquisitionOwner.create();
        try {
            assertThrows(NullPointerException.class, () -> new DomainLifecycle(
                    null, owner, null, null, null, null, null));
        } finally { owner.close(); }
    }

    @Test void mismatchedOwnerAndFailedRefreshLeaveOwnerActiveAndStopWinsDuringHeldPrepare() throws Exception {
        var reached = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var returned = new CountDownLatch(1);
        var callerRelease = new CountDownLatch(1);
        var failure = new AtomicReference<Throwable>();
        activeReached.set(reached);
        activeRelease.set(release);
        Thread caller = null;
        try (var scenario = new OwnerScenario("direct", TIMEOUT)) {
            var unrelated = ManagedRuntimeAcquisitionOwner.create();
            try {
                int beforeMismatch = closes.get();
                assertThrows(IllegalArgumentException.class, () -> new DomainLifecycle(
                        scenario.runtime, unrelated, scenario.reviewed, new DomainLimits(1, 1),
                        scenario.resources, TIMEOUT, InvocationContextBridge.none()));
                assertEquals(beforeMismatch, closes.get());
            } finally { unrelated.close(); }

            var lifecycle = scenario.lifecycle(TIMEOUT);
            int beforeFailedRefresh = closes.get();
            var failedContext = new GenericApplicationContext();
            failedContext.getBeanFactory().registerSingleton("lifecycle", lifecycle);
            var refreshFailure = new IllegalStateException("synthetic bean creation failure");
            failedContext.registerBean("failingBean", Object.class, () -> { throw refreshFailure; });
            var observedRefresh = assertThrows(BeansException.class, failedContext::refresh);
            assertSame(refreshFailure, observedRefresh.getMostSpecificCause());
            failedContext.close();
            assertFalse(lifecycle.isRunning());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Active.class, scenario.owner.status());
            assertEquals(beforeFailedRefresh, closes.get());

            var context = contextWithBoundedShutdown(lifecycle);
            context.refresh();
            blockPrepare.set(true);
            caller = Thread.ofPlatform().unstarted(() -> {
                try {
                    lifecycle.start();
                    returned.countDown();
                    callerRelease.await();
                } catch (Throwable thrown) {
                    failure.set(thrown);
                    returned.countDown();
                }
            });
            caller.start();
            assertTrue(reached.await(10, TimeUnit.SECONDS));
            assertTrue(lifecycle.isRunning());
            assertFalse(lifecycle.isReady());
            int beforeStopCloses = closes.get();
            var callbacks = new AtomicInteger();
            lifecycle.stop(callbacks::incrementAndGet);
            assertEquals(0, callbacks.get());
            assertEquals(beforeStopCloses, closes.get());
            context.close();
            assertEquals(beforeStopCloses, closes.get());
            assertTrue(lifecycle.isRunning());
            assertFalse(lifecycle.isReady());
            assertThrows(DomainLifecycle.InactiveDomainException.class, lifecycle::dispatcher);
            assertEquals(DomainLifecycle.OwnerRetirementObservation.BeforeResult.IN_FLIGHT,
                    ((DomainLifecycle.OwnerRetirementObservation.Unobserved) lifecycle.retirement()).phase());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Active.class, scenario.owner.status());
            assertThrows(IllegalStateException.class, () -> lifecycle.retryRetirement(TIMEOUT));
            release.countDown();
            assertTrue(returned.await(10, TimeUnit.SECONDS));
            assertNull(failure.get());
            assertTrue(caller.isAlive());
            assertFalse(lifecycle.isReady());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Complete.class,
                    ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) lifecycle.retryRetirement(TIMEOUT)).status());
            assertEquals(1, callbacks.get());
            assertFalse(lifecycle.isRunning());
            assertTrue(caller.isAlive());
        } finally {
            release.countDown();
            callerRelease.countDown();
            if (caller != null) caller.join(15_000);
        }
    }

    @Test void boundedShutdownWithInFlightWorkerStaysPendingAndCompletesOnRetry() throws Exception {
        var workerEntered = new CountDownLatch(1);
        var workerRelease = new CountDownLatch(1);
        var workerThread = new AtomicReference<Thread>();
        var workerFailure = new AtomicReference<Throwable>();
        var dependency = new WorkerDependency();
        Thread invocation = null;
        Thread retryCaller = null;
        try (var scenario = new OwnerScenario("second", TIMEOUT)) {
            var ready = scenario.lifecycle(Duration.ofMillis(20));
            var activeContext = contextWithBoundedShutdown(ready);
            // Expose the application-owned dependency without registering Spring destruction.
            activeContext.getBeanFactory().registerSingleton("workerDependency", dependency);
            activeContext.refresh();
            var workerDependency = activeContext.getBean(WorkerDependency.class);
            ready.start();
            assertTrue(ready.isRunning());
            invocation = Thread.ofPlatform().unstarted(() -> {
                try {
                    ready.dispatcher().call(() -> {
                        workerThread.set(Thread.currentThread());
                        workerDependency.use();
                        workerEntered.countDown();
                        assertTrue(workerRelease.await(10, TimeUnit.SECONDS));
                        workerDependency.use();
                        return null;
                    });
                } catch (Throwable thrown) { workerFailure.set(thrown); }
            });
            invocation.start();
            assertTrue(workerEntered.await(10, TimeUnit.SECONDS));
            activeContext.close();
            assertFalse(activeContext.isActive());
            assertTrue(ready.isRunning());
            assertFalse(ready.isReady());
            assertThrows(DomainLifecycle.InactiveDomainException.class, ready::dispatcher);
            assertFalse(dependency.destroyed.get());
            assertNull(ready.lastDrain());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Pending.class,
                    ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) ready.retirement()).status());
            assertTrue(workerThread.get().isAlive());
            var completed = new AtomicInteger();
            ready.stop(completed::incrementAndGet);
            assertEquals(0, completed.get());
            var retryResult = new AtomicReference<DomainLifecycle.OwnerRetirementObservation>();
            var retryFailure = new AtomicReference<Throwable>();
            retryCaller = Thread.ofPlatform().unstarted(() -> {
                try { retryResult.set(ready.retryRetirement(TIMEOUT)); }
                catch (Throwable thrown) { retryFailure.set(thrown); }
            });
            retryCaller.start();
            long waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            boolean observedInFlight = false;
            while (System.nanoTime() < waitDeadline) {
                observedInFlight = ready.isRetirementInFlight();
                if (observedInFlight) break;
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
            }
            assertTrue(observedInFlight, "original retry was not reserved");
            assertEquals(DomainLifecycle.OwnerRetirementObservation.BeforeResult.IN_FLIGHT,
                    ((DomainLifecycle.OwnerRetirementObservation.Unobserved) ready.retirement()).phase());
            assertThrows(IllegalStateException.class, () -> ready.retryRetirement(TIMEOUT));
            assertTrue(workerThread.get().isAlive());
            workerRelease.countDown();
            invocation.join(10_000);
            retryCaller.join(10_000);
            assertFalse(invocation.isAlive());
            assertFalse(retryCaller.isAlive());
            assertNull(workerFailure.get());
            assertNull(retryFailure.get());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Complete.class,
                    ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) retryResult.get()).status());
            assertFalse(workerThread.get().isAlive());
            assertTrue(ready.diagnostics().getRetirementComplete());
            assertFalse(ready.isRunning());
            assertEquals(1, completed.get());
            dependency.destroy();
            assertTrue(dependency.destroyed.get());
        } finally {
            workerRelease.countDown();
            if (invocation != null) invocation.join(15_000);
            if (retryCaller != null) retryCaller.join(15_000);
        }
    }

    @Test void fatalCloseErrorOnStopPropagatesOnceAndFailsClosed() throws Exception {
        try (var scenario = new OwnerScenario("third", TIMEOUT)) {
            var failing = scenario.lifecycle(TIMEOUT);
            failing.start();
            var fatal = new AssertionError("actual-close-then-error");
            closeFailure.set(fatal);
            assertSame(fatal, assertThrows(AssertionError.class, failing::stop));
            assertNull(closeFailure.get());
            assertFalse(failing.diagnostics().getRetirementComplete());
            int afterFailure = closes.get();
            assertThrows(io.mazewall.enforcer.api.execution.RuntimeAcquisitionUnknownException.class, failing::stop);
            assertEquals(afterFailure, closes.get());
        } finally {
            closeFailure.set(null);
            DelegatingNativeEngineFixture.cleanupFaultInjectedDescriptors();
        }
    }

    @Test void startupTimeoutAndFatalRetryCloseErrorTransitionToUnknownWithStartupFailurePreserved() throws Exception {
        var timedEntered = new CountDownLatch(1);
        var timedRelease = new CountDownLatch(1);
        activeReached.set(timedEntered);
        activeRelease.set(timedRelease);
        Thread timedCaller = null;
        try (var scenario = new OwnerScenario("fourth", Duration.ofMillis(500))) {
            var timed = scenario.lifecycle(Duration.ofMillis(20));
            blockPrepare.set(true);
            var timedFailure = new AtomicReference<Throwable>();
            timedCaller = Thread.ofPlatform().unstarted(() -> {
                try { timed.start(); }
                catch (Throwable thrown) { timedFailure.set(thrown); }
            });
            timedCaller.start();
            assertTrue(timedEntered.await(10, TimeUnit.SECONDS));
            timedCaller.join(5_000);
            assertFalse(timedCaller.isAlive());
            assertInstanceOf(TimeoutException.class, timedFailure.get());
            assertFalse(timed.isReady());
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Pending.class,
                    ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) timed.retirement()).status(),
                    "owner result=" + timed.retirement() + "; startup=" + timedFailure.get());
            var cleanupFatal = new AssertionError("timed-cleanup-close-error");
            closeFailure.set(cleanupFatal);
            timedRelease.countDown();
            assertSame(cleanupFatal, assertThrows(AssertionError.class, () -> timed.retryRetirement(TIMEOUT)));
            var timedAfter = ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) timed.retryRetirement(TIMEOUT)).status();
            var unknown = assertInstanceOf(ManagedRuntimeAcquisitionStatus.Unknown.class, timedAfter);
            assertSame(cleanupFatal, unknown.getHistory());
            assertNotSame(cleanupFatal, timedFailure.get());
            assertSame(timedFailure.get(), timed.startupFailure());
            int afterUnknown = closes.get();
            var repeated = (ManagedRuntimeAcquisitionStatus.Unknown)
                    ((DomainLifecycle.OwnerRetirementObservation.OwnerResult) timed.retryRetirement(TIMEOUT)).status();
            assertSame(cleanupFatal, repeated.getHistory());
            var unknownCallback = new AtomicInteger();
            var statusException = assertThrows(RuntimeAcquisitionUnknownException.class,
                    () -> timed.stop(unknownCallback::incrementAndGet));
            assertSame(cleanupFatal, statusException.getStatus().getHistory());
            assertEquals(0, unknownCallback.get());
            assertEquals(afterUnknown, closes.get());
        } finally {
            timedRelease.countDown();
            closeFailure.set(null);
            if (timedCaller != null) timedCaller.join(15_000);
            DelegatingNativeEngineFixture.cleanupFaultInjectedDescriptors();
        }
    }

    @Test void externalOwnerRetirementDuringPreparePreventsReadyState() throws Exception {
        var externalEntered = new CountDownLatch(1);
        var externalRelease = new CountDownLatch(1);
        var externalReturned = new CountDownLatch(1);
        activeReached.set(externalEntered);
        activeRelease.set(externalRelease);
        Thread externalCaller = null;
        try (var scenario = new OwnerScenario("fifth", TIMEOUT)) {
            var externallyRetired = scenario.lifecycle(Duration.ofMillis(20));
            blockPrepare.set(true);
            var externalFailure = new AtomicReference<Throwable>();
            externalCaller = Thread.ofPlatform().unstarted(() -> {
                try { externallyRetired.start(); }
                catch (Throwable thrown) { externalFailure.set(thrown); }
                finally { externalReturned.countDown(); }
            });
            externalCaller.start();
            assertTrue(externalEntered.await(10, TimeUnit.SECONDS));
            assertInstanceOf(ManagedRuntimeAcquisitionStatus.Pending.class, scenario.owner.retire(Duration.ofMillis(20)));
            externalRelease.countDown();
            assertTrue(externalReturned.await(10, TimeUnit.SECONDS));
            assertInstanceOf(RejectedExecutionException.class, externalFailure.get(),
                    "independent retirement must not produce normal READY");
            assertFalse(externallyRetired.isReady());
            assertThrows(DomainLifecycle.InactiveDomainException.class, externallyRetired::dispatcher);
        } finally {
            externalRelease.countDown();
            if (externalCaller != null) externalCaller.join(15_000);
        }
    }
}
