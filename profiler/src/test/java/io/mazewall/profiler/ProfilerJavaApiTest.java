package io.mazewall.profiler;

import io.mazewall.enforcer.api.*;
import io.mazewall.profiler.api.*;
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

    @Test
    @EnabledIfLinuxAndSupported
    void shutdownNowReturnsQueuedTasksAndInterruptsOnlyItsDelegate() throws Exception {
        var first = Executors.newSingleThreadExecutor();
        var second = Executors.newSingleThreadExecutor();
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var interrupted = new CountDownLatch(1);
        try {
            var wrapped = Profiler.wrap(first);
            var other = Profiler.wrap(second);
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
            Profiler.shutdown();
        }
    }

    @Test
    void testProfilerJavaProfileRunnable() {
        AtomicInteger counter = new AtomicInteger(0);
        ProfilingResult<?> result = Profiler.profile(() -> {
            counter.incrementAndGet();
        });

        assertNotNull(result);
        assertEquals(1, counter.get());
        assertNotNull(result.getBehavior());
    }

    @Test
    void testProfilerJavaProfileCallable() {
        ProfilingResult<String> result = Profiler.profile(() -> "result-from-callable");

        assertNotNull(result);
        assertEquals("result-from-callable", result.getValue());
        assertNotNull(result.getBehavior());
    }

    @Test
    void publicConversionOverloadsRequireCoverage() {
        var behavior = new BillOfBehavior();
        var base = Policy.PURE_COMPUTE_UNSAFE;
        var cwd = Path.of(".");
        assertThrows(IncompleteProfileException.class, behavior::toPolicy);
        assertThrows(io.mazewall.platform.MazewallException.class, behavior::toPolicy);
        assertThrows(IncompleteProfileException.class, behavior::toDsl);

        var coverage = ProfilingCoverage.Companion.infer(
                ProfileStrategy.USER_NOTIF, "test", false, List.of(), StackAttribution.SKIPPED,
                0, true, new ProfileEnvironment("test", new EbpfLoad.Denied("test"), null, null));
        assertNotNull(behavior.toPolicy(base, cwd, coverage));
        assertNotNull(behavior.toDsl("Policy.PURE_COMPUTE_UNSAFE", base, cwd, coverage));
    }

    @Test
    void testProfilerWrapExecutor() throws Exception {
        AtomicInteger counter = new AtomicInteger(0);
        var directExecutor = Executors.newSingleThreadExecutor();
        try {
            var wrapped = Profiler.wrap(directExecutor);
            wrapped.submit(() -> counter.incrementAndGet()).get();
            assertEquals(1, counter.get());
        } finally {
            directExecutor.shutdown();
        }
    }

    @Test
    void scopedBillOfBehaviorJavaApiIsCallable() throws Exception {
        var options = ScopeOptions.builder()
                .vanishedSocketPolicy(VanishedSocketPolicy.FAIL_CLOSED)
                .excludeEndpoint(new NetworkEndpoint("127.0.0.1", 9999))
                .excludeInJvmListeningSockets(true)
                .detectEphemeralViaJfr(false)
                .build();
        assertEquals(VanishedSocketPolicy.FAIL_CLOSED, options.getVanishedSocketPolicy());
        assertEquals(1, options.getExcludedEndpoints().size());

        boolean supported = ScopedProfiler.isSupported(options);
        if (!supported) {
            return;
        }

        try (var handle = ScopedProfiler.beginScope("java-try-with-resources", options)) {
            handle.abort();
            handle.abort(); // Idempotent
        }

        var sbob = ScopedProfiler.captureScope("java-run", options, () -> {
            // Checked-exception lambda signature works cleanly from Java.
        });
        sbob.assertNoTcp()
                .assertOnly(effect -> true)
                .assertNone(effect -> false)
                .assertOnlyTcpTo("127.0.0.1", 5432);

        var valueResult = ScopedProfiler.captureScopeValue("java-val", options, () -> 42);
        assertEquals(42, valueResult.getValue());
        valueResult.getBehavior().assertNoTcp();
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
        assertNotNull(EbpfCapability.probe());
        assertNotNull(AddressFamily.fromRaw(2));
        assertNotNull(ObservedSyscall.parse("openat"));
        assertNotNull(UringOp.parse("openat"));
        assertNotNull(FsEffect.ofUring(UringOp.parse("openat"), List.of("/tmp/x")));

        var tid = new io.mazewall.platform.lifecycle.Tid(7);
        var socketEvent = new TraceEvent.Socket(tid, 2, 1, 6, null);
        assertEquals(7, socketEvent.getTid().getValue());
        assertEquals(1, socketEvent.getSocketType().getRaw());
        assertEquals(6, socketEvent.getIpProtocol().getRaw());

        var mmapEvent = new TraceEvent.Mmap(
                tid, 0L, 4096L, new MmapProtection(4), new MmapFlags(2), new MmapFileDescriptor(-1), 0L, null
        );
        assertEquals(7, mmapEvent.getTid().getValue());
        assertEquals(4, mmapEvent.getProtection().getBits());
        assertEquals(2, mmapEvent.getMappingFlags().getBits());
        assertEquals(-1, mmapEvent.getFileDescriptor().getValue());

        assertNotNull(ProfileObservation.fromTraceEvent(socketEvent));
        var syscallEvent = SyscallEvent.<SyscallEventState.Resolved>fromResolution(
                tid, "openat", List.of(), PathResolution.NotApplicable.INSTANCE
        );
        assertNotNull(syscallEvent);

        var coverage = ProfilingCoverage.infer(
                ProfileStrategy.USER_NOTIF, "test", false, List.of(), StackAttribution.SKIPPED,
                0, true, new ProfileEnvironment("test", new EbpfLoad.Denied("test"), null, null)
        );
        assertNotNull(coverage);
    }

    @SuppressWarnings("unused")
    private void verifyProfilerJavaOverloadsCompile(
            MazewallProfiler profiler,
            HotSpotObservationTarget target,
            HotSpotOptions hotSpotOptions,
            ProfilingResult<?> result
    ) {
        profiler.profile((java.util.concurrent.Callable<String>) () -> "ok");
        profiler.profile((Runnable) () -> {});
        profiler.attach(new io.mazewall.platform.lifecycle.Pid(1), hotSpotOptions);
        MazewallProfiler.observeHotSpot(target, hotSpotOptions);
        ProfileDocument.from(result);
    }
}
