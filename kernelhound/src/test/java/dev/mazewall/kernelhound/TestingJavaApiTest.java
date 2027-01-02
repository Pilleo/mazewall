package dev.mazewall.kernelhound;

import dev.mazewall.kernelhound.api.*;
import dev.mazewall.platform.NetworkEndpoint;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TestingJavaApiTest {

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

        try (var handle = ScopedProfiler.begin("java-try-with-resources", options)) {
            handle.abort();
            handle.abort(); // Idempotent
        }

        var sbob = ScopedProfiler.capture("java-run", options, () -> {
            // Checked-exception lambda signature works cleanly from Java.
        });
        sbob.assertNoTcp()
                .assertOnly(effect -> true)
                .assertNone(effect -> false)
                .assertOnlyTcpTo("127.0.0.1", 5432);

        var valueResult = ScopedProfiler.captureValue("java-val", options, () -> 42);
        assertEquals(42, valueResult.getValue());
        valueResult.getBehavior().assertNoTcp();
    }

    @Test
    void testProfilerJavaWrapOverloadsMatchersAndTaskHelpers() throws Exception {
        List<String> list = new ArrayList<>();
        AtomicLong observed = new AtomicLong(-1L);

        Executor direct = KernelHound.wrap(Runnable::run);
        direct.execute(() -> list.add("direct"));
        assertEquals(List.of("direct"), list);

        Executor pinnedDirect = KernelHound.wrap(Runnable::run, 42L);
        pinnedDirect.execute(() -> observed.set(KernelHound.currentScopeId()));
        assertEquals(42L, observed.get());
        assertEquals(0L, KernelHound.currentScopeId());

        try (ExecutorService wrappedPool = KernelHound.wrap(Executors.newSingleThreadExecutor())) {
            long dynamicSubmitted =
                    wrappedPool.submit((Callable<Long>) KernelHound::currentScopeId).get(5, TimeUnit.SECONDS);
            assertEquals(0L, dynamicSubmitted);
            ExecutorService pinnedPool = KernelHound.wrap(wrappedPool, 43L);
            long pinnedSubmitted =
                    pinnedPool.submit((Callable<Long>) KernelHound::currentScopeId).get(5, TimeUnit.SECONDS);
            assertEquals(43L, pinnedSubmitted);

            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrap(Runnable::run, 0L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrap(Runnable::run, -1L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrap(wrappedPool, 0L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrap(wrappedPool, -1L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapThreadFactory(Thread::new, 0L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapThreadFactory(Thread::new, -1L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapRunnable(() -> list.add("bad"), 0L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapRunnable(() -> list.add("bad"), -1L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapCallable(() -> "bad", 0L));
            assertThrows(IllegalArgumentException.class, () -> KernelHound.wrapCallable(() -> "bad", -1L));
        }

        ThreadFactory dynamicTf = KernelHound.wrapThreadFactory(Thread::new);
        AtomicLong tfSeen = new AtomicLong(-1L);
        Thread dynamicThread = dynamicTf.newThread(() -> tfSeen.set(KernelHound.currentScopeId()));
        dynamicThread.start();
        dynamicThread.join(5_000L);
        assertEquals(0L, tfSeen.get());

        ThreadFactory pinnedTf = KernelHound.wrapThreadFactory(Thread::new, 44L);
        Thread pinnedThread = pinnedTf.newThread(() -> tfSeen.set(KernelHound.currentScopeId()));
        pinnedThread.start();
        pinnedThread.join(5_000L);
        assertEquals(44L, tfSeen.get());

        Runnable wrappedRunnable = KernelHound.wrapRunnable(() -> list.add("a"));
        wrappedRunnable.run();
        assertTrue(list.contains("a"));

        Runnable pinnedRunnable = KernelHound.wrapRunnable(() -> observed.set(KernelHound.currentScopeId()), 45L);
        pinnedRunnable.run();
        assertEquals(45L, observed.get());

        Callable<String> wrappedCallable = KernelHound.wrapCallable(() -> "ok");
        assertEquals("ok", wrappedCallable.call());

        Callable<Long> pinnedCallable = KernelHound.wrapCallable(KernelHound::currentScopeId, 46L);
        assertEquals(46L, pinnedCallable.call());

        KernelHound.runInTask(55L, () -> observed.set(KernelHound.currentScopeId()));
        assertEquals(55L, observed.get());
        KernelHound.runInTask(() -> observed.set(KernelHound.currentScopeId()));
        assertEquals(0L, observed.get());
        long calledPinned = KernelHound.callInTask(66L, KernelHound::currentScopeId);
        assertEquals(66L, calledPinned);
        long calledDynamic = KernelHound.callInTask(KernelHound::currentScopeId);
        assertEquals(0L, calledDynamic);
        assertThrows(IllegalArgumentException.class, () -> KernelHound.runInTask(0L, () -> {}));
        assertThrows(IllegalArgumentException.class, () -> KernelHound.runInTask(-1L, () -> {}));
        assertThrows(IllegalArgumentException.class, () -> KernelHound.callInTask(0L, () -> 1));
        assertThrows(IllegalArgumentException.class, () -> KernelHound.callInTask(-1L, () -> 1));

        SyscallMatcher socketMatcherWithMethod = SyscallMatcher.on(
                new SyscallTarget.SocketWrite(5432),
                StackFrameFilter.Matching.of("com.acme.", "save"));
        SyscallMatcher socketMatcherClassOnly = SyscallMatcher.on(
                new SyscallTarget.SocketWrite(5432),
                StackFrameFilter.Matching.of("com.acme."));
        SyscallMatcher writeMatcherClassOnly = SyscallMatcher.on(
                new SyscallTarget.AnyWrite(),
                StackFrameFilter.Matching.of("com.acme."));
        SyscallMatcher nonStdioClassOnly = SyscallMatcher.on(
                new SyscallTarget.AnyWrite(null, true),
                StackFrameFilter.Matching.of("com.acme."));
        assertNotNull(socketMatcherClassOnly);
        assertNotNull(writeMatcherClassOnly);
        assertNotNull(nonStdioClassOnly);
        SyscallBarrier barrier = SyscallBarrier.builder()
                .parties(2)
                .timeout(Duration.ofSeconds(1))
                .matcher(socketMatcherWithMethod)
                .build();
        assertEquals(2, barrier.getParties());
        assertThrows(IllegalArgumentException.class, () -> StackFrameFilter.Matching.of("   "));
        assertThrows(IllegalArgumentException.class, () -> StackFrameFilter.Matching.of("com.acme.", "   "));
    }

    @Test
    void testProfilerJavaFaultApiBuildersMatchersAndSealedErrors() {
        assertEquals(104, FaultErrno.Standard.ECONNRESET.getCode());
        assertEquals(28, FaultErrno.Standard.ENOSPC.getCode());
        assertEquals(24, FaultErrno.Standard.EMFILE.getCode());
        assertSame(FaultErrno.Standard.ECONNRESET, FaultErrno.of(104));
        assertInstanceOf(FaultErrno.Raw.class, FaultErrno.of(999));

        SyscallMatcher fileWriteMatcher = SyscallMatcher.on(
                new SyscallTarget.FileWrite(),
                StackFrameFilter.Matching.of("com.acme.", "flush"));
        SyscallMatcher openMatcher = SyscallMatcher.on(
                new SyscallTarget.Open(),
                StackFrameFilter.Matching.of("com.acme.", "openStore"));

        SyscallFault built = SyscallFault.builder()
                .matcher(fileWriteMatcher)
                .errno(FaultErrno.Standard.ENOSPC)
                .skipOccurrences(1)
                .maxInjections(2)
                .requireMatched(true)
                .includeUnboundThreads(false)
                .ignoreJvmAndClasspathReads(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        assertEquals(FaultErrno.Standard.ENOSPC, built.getErrno());
        assertEquals("ENOSPC", built.getErrno().getDisplayName());
        assertEquals(1, built.getSkipOccurrences());
        assertEquals(2, built.getMaxInjections());
        assertTrue(built.getRequireMatched());
        assertTrue(built.getOnlyWithinScopeTasks());
        assertTrue(built.getIgnoreJvmAndClasspathReads());
        assertEquals(OnUnsupportedPlatform.SKIP_ALWAYS, built.getOnUnsupportedPlatform());

        SyscallFault raw = SyscallFault.builder()
                .matcher(openMatcher)
                .errno(FaultErrno.of(5))
                .includeUnboundThreads(true)
                .build();
        assertSame(FaultErrno.Standard.EIO, raw.getErrno());
        assertEquals("EIO", raw.getErrno().getDisplayName());
        assertFalse(raw.getOnlyWithinScopeTasks());
    }

    @SuppressWarnings("unused")
    private String verifyFaultAndSealedAssertionErrorsCompile(
            SyscallFault fault,
            FaultInjectionResult<String> result,
            FaultInjectionArrival arrival,
            ProfilerAssertionError error
    ) throws Exception {
        FaultInjectionResult<String> callRes = KernelHound.withFaultValue(fault, () -> "ok");
        List<FaultInjectionArrival> voidRes = KernelHound.withFault(fault, () -> {
            if (Boolean.FALSE) {
                throw new java.io.IOException("checked void fault lambda");
            }
        });
        String value = result.getValue();
        List<FaultInjectionArrival> injected = result.getInjected();
        int skipped = result.getSkippedOccurrences();
        int stale = result.getStaleDrops();
        FaultErrno errno = arrival.getErrno();

        // Java 25 exhaustive pattern switch over sealed ProfilerAssertionError hierarchy.
        return switch (error) {
            case SbobAssertionError sbob -> sbob.getMessage();
            case MazewallAssertionError mazewall -> mazewall.getScopeName();
            case BarrierTimeoutException timeout -> String.valueOf(timeout.getArrivedParties());
            case FaultNotTriggeredException notTriggered ->
                notTriggered.getSkippedOccurrences() + ":" + notTriggered.getStaleDrops();
            case BridgeAssertionError bridge -> bridge.getMessage();
        };
    }

    @Test
    void ioBoundaryPolicyAdtsWorkFromJava() {
        DiskPolicy disk = DiskPolicy.forbidden(Set.of("/opt/config", "/var/cache/ro"));
        NetworkPolicy net = NetworkPolicy.denyAll();
        DescendantPolicy desc = DescendantPolicy.inspect(true, false, true);
        ThreadLeakPolicy threads = ThreadLeakPolicy.forbidAll();

        IoBoundarySpec spec = IoBoundarySpec.builder()
                .scopeName("java-policy-adts")
                .diskPolicy(disk)
                .networkPolicy(net)
                .descendantPolicy(desc)
                .threadLeakPolicy(threads)
                .forbidNativeLibraryLoads()
                .build();

        assertEquals(disk, spec.getDiskPolicy());
        assertEquals(net, spec.getNetworkPolicy());
        assertEquals(desc, spec.getDescendantPolicy());
        assertEquals(threads, spec.getThreadLeakPolicy());
        assertTrue(spec.getForbidNativeLibraryLoads());
        assertThrows(
                IllegalArgumentException.class,
                () -> DiskPolicy.forbidden(Set.of("relative/path")));
        assertThrows(
                IllegalArgumentException.class,
                () -> DiskPolicy.forbidden(Set.of("/opt/../etc")));
    }

    @SuppressWarnings("unused")
    private void verifyBeginIoBoundaryAndResetToIdleCompile(IoBoundarySpec spec) {
        try (IoBoundaryHandle handle = KernelHound.beginIoBoundary(spec)) {
            if (handle.getScopeId() > 0L && !handle.isSkipped()) {
                handle.end();
            } else {
                handle.abort();
            }
        }
        try (IoBoundaryHandle configured = KernelHound.beginIoBoundary(builder -> builder
                .scopeName("java-begin-consumer")
                .diskPolicy(DiskPolicy.forbidden(Set.of("/opt/data")))
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS))) {
            configured.abort();
        }
        KernelHound.resetToIdle();
    }

    @Test
    void wave5DescendantConnectMatchersAndViolationRulesWorkFromJava() {
        SyscallMatcher connectClassOnly = SyscallMatcher.on(
                new SyscallTarget.Connect(),
                StackFrameFilter.Matching.of("com.acme."));
        SyscallMatcher connectMethod = SyscallMatcher.on(
                new SyscallTarget.Connect(),
                StackFrameFilter.Matching.of("com.acme.", "open"));
        SyscallMatcher connectPort = SyscallMatcher.on(
                new SyscallTarget.Connect(5432),
                StackFrameFilter.Matching.of("com.acme.", "open"));
        SyscallMatcher portOnly = SyscallMatcher.on(new SyscallTarget.Connect(5432));
        assertNotNull(connectClassOnly);
        assertNotNull(connectMethod);
        assertNotNull(connectPort);
        assertNotNull(portOnly);
        assertThrows(IllegalArgumentException.class, () -> StackFrameFilter.Matching.of("   "));
        assertThrows(IllegalArgumentException.class, () -> new SyscallTarget.Connect(0));

        assertEquals(ViolationRule.ORPHANED_SUBPROCESS, ViolationRule.valueOf("ORPHANED_SUBPROCESS"));
        assertEquals(ViolationRule.UNCLOSED_PORTAL_HANDLE, ViolationRule.valueOf("UNCLOSED_PORTAL_HANDLE"));
    }

    @SuppressWarnings("unused")
    private String verifyWave5BarrierControlCompile(SyscallBarrier barrier) throws Exception {
        String controlValue = KernelHound.withBarrierControlValue(barrier, control -> {
            int arrived = control.getArrivedCount();
            boolean released = control.isReleased();
            List<BarrierArrival> waitAll = control.awaitParties();
            List<BarrierArrival> waitTimed = control.awaitParties(Duration.ofSeconds(1));
            List<BarrierArrival> releasedArrivals = control.release();
            return arrived + ":" + released + ":" + waitAll.size() + ":" + waitTimed.size() + ":" + releasedArrivals.size();
        });
        KernelHound.withBarrierControl(barrier, control -> {
            control.awaitParties(Duration.ofMillis(500));
            control.release();
        });
        return controlValue;
    }
}
