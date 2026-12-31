package dev.mazewall.profiler;

import dev.mazewall.enforcer.api.*;
import dev.mazewall.profiler.api.*;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProfilerJavaApiTest {

    @org.junit.jupiter.api.AfterEach
    void shutdownSharedProfiler() {
        ProfilerTestCleanup.shutdownAndStopDaemon();
    }

    @Test
    @EnabledIfLinuxAndSupported
    void shutdownNowReturnsQueuedTasksAndInterruptsOnlyItsDelegate() throws Exception {
        var first = Executors.newSingleThreadExecutor();
        var second = Executors.newSingleThreadExecutor();
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var interrupted = new CountDownLatch(1);
        try {
            var wrapped = MazewallProfiler.wrapExecutor(first);
            var other = MazewallProfiler.wrapExecutor(second);
            first.execute(() -> {
                started.countDown();
                try {
                    release.await();
                } catch (InterruptedException expected) {
                    interrupted.countDown();
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(started.await(5, TimeUnit.SECONDS));
            Runnable queued = () -> { throw new AssertionError("Queued task must be returned, not executed"); };
            first.execute(queued);

            List<Runnable> pending = wrapped.shutdownNow();

            assertEquals(1, pending.size());
            assertSame(queued, pending.getFirst());
            assertTrue(interrupted.await(5, TimeUnit.SECONDS));
            assertTrue(wrapped.isShutdown());
            assertTrue(wrapped.awaitTermination(5, TimeUnit.SECONDS));
            assertTrue(wrapped.shutdownNow().isEmpty());
            assertFalse(other.isShutdown());
            assertEquals(42, second.submit(() -> 42).get(5, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            first.shutdownNow();
            second.shutdownNow();
            assertTrue(first.awaitTermination(5, TimeUnit.SECONDS));
            assertTrue(second.awaitTermination(5, TimeUnit.SECONDS));
            ProfilerTestCleanup.shutdownAndStopDaemon();
        }
    }

    @Test
    void testProfilerJavaProfileRunnable() throws Exception {
        AtomicInteger counter = new AtomicInteger(0);
        try (var profiler = MazewallProfiler.open()) {
            ProfilingResult<Void> result = profiler.profile(() -> {
                counter.incrementAndGet();
            });

            assertNotNull(result);
            assertEquals(1, counter.get());
            assertNotNull(result.getBehavior());
        }
    }

    @Test
    void testProfilerJavaProfileCallable() throws Exception {
        try (var profiler = MazewallProfiler.open()) {
            ProfilingResult<String> result = profiler.profile(() -> "result-from-callable");

            assertNotNull(result);
            assertEquals("result-from-callable", result.getValue());
            assertNotNull(result.getBehavior());
        }
    }

    @Test
    void publicConversionOverloadsRequireCoverage() {
        var behavior = new BillOfBehavior();
        var base = dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build();
        var cwd = Path.of(".");
        assertThrows(IncompleteProfileException.class, behavior::toPolicy);
        assertThrows(dev.mazewall.platform.MazewallException.class, behavior::toPolicy);
        assertThrows(IncompleteProfileException.class, () -> behavior.toDsl(
                "ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()",
                ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build(),
                null,
                ProfilingCoverage.absent()
        ));

        var coverage = ProfilingCoverage.Companion.infer(
                ProfileStrategy.USER_NOTIF, "test", false, StackAttribution.SKIPPED,
                0, true, new ProfileEnvironment("test", new EbpfLoad.Denied("test"), null, null));
        assertNotNull(behavior.toPolicy(base, cwd, coverage));
        assertNotNull(behavior.toDsl("dev.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()", base, cwd, coverage));
    }

    @Test
    void testProfilerWrapExecutor() throws Exception {
        AtomicInteger counter = new AtomicInteger(0);
        var directExecutor = Executors.newSingleThreadExecutor();
        try {
            var wrapped = MazewallProfiler.wrapExecutor(directExecutor);
            wrapped.submit(() -> counter.incrementAndGet()).get();
            assertEquals(1, counter.get());
        } finally {
            directExecutor.shutdown();
            assertTrue(directExecutor.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void testProfilerJavaBoxedValueClassesAndStaticFactories() {
        var options = new ProfileOptions();
        try (var profiler = MazewallProfiler.open(options)) {
            assertNotNull(profiler);
        }
        try (var defaultProfiler = MazewallProfiler.open()) {
            assertNotNull(defaultProfiler);
        }

        var coverage = ProfilingCoverage.infer(
                ProfileStrategy.USER_NOTIF, "test", false, StackAttribution.SKIPPED,
                0, true, new ProfileEnvironment("test", new EbpfLoad.Denied("test"), null, null)
        );
        assertNotNull(coverage);
    }

    @SuppressWarnings("unused")
    private void verifyProfilerJavaOverloadsCompile(
            MazewallProfiler profiler,
            ProfilingResult<?> result
    ) throws Exception {
        ProfilingResult<String> value = profiler.profile(() -> "ok");
        ProfilingResult<Void> unit = profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new java.io.IOException("checked void lambda");
            }
        });
        ProfilingResult<String> checkedValue = profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new java.sql.SQLException("checked value lambda");
            }
            return "checked";
        });
        ProfileDocument.from(result);
    }
}
