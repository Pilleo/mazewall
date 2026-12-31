package dev.mazewall.testing;

import dev.mazewall.profiler.api.NetworkEndpoint;
import dev.mazewall.testing.api.*;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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

        Executor direct = TestProfiler.wrap(Runnable::run);
        direct.execute(() -> list.add("direct"));
        assertEquals(List.of("direct"), list);

        Executor pinnedDirect = TestProfiler.wrap(Runnable::run, 42L);
        pinnedDirect.execute(() -> observed.set(TestProfiler.currentScopeId()));
        assertEquals(42L, observed.get());
        assertEquals(0L, TestProfiler.currentScopeId());

        try (ExecutorService wrappedPool = TestProfiler.wrap(Executors.newSingleThreadExecutor())) {
            long dynamicSubmitted =
                    wrappedPool.submit((Callable<Long>) TestProfiler::currentScopeId).get(5, TimeUnit.SECONDS);
            assertEquals(0L, dynamicSubmitted);
            ExecutorService pinnedPool = TestProfiler.wrap(wrappedPool, 43L);
            long pinnedSubmitted =
                    pinnedPool.submit((Callable<Long>) TestProfiler::currentScopeId).get(5, TimeUnit.SECONDS);
            assertEquals(43L, pinnedSubmitted);

            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrap(Runnable::run, 0L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrap(Runnable::run, -1L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrap(wrappedPool, 0L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrap(wrappedPool, -1L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapThreadFactory(Thread::new, 0L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapThreadFactory(Thread::new, -1L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapRunnable(() -> list.add("bad"), 0L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapRunnable(() -> list.add("bad"), -1L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapCallable(() -> "bad", 0L));
            assertThrows(IllegalArgumentException.class, () -> TestProfiler.wrapCallable(() -> "bad", -1L));
        }

        ThreadFactory dynamicTf = TestProfiler.wrapThreadFactory(Thread::new);
        AtomicLong tfSeen = new AtomicLong(-1L);
        Thread dynamicThread = dynamicTf.newThread(() -> tfSeen.set(TestProfiler.currentScopeId()));
        dynamicThread.start();
        dynamicThread.join(5_000L);
        assertEquals(0L, tfSeen.get());

        ThreadFactory pinnedTf = TestProfiler.wrapThreadFactory(Thread::new, 44L);
        Thread pinnedThread = pinnedTf.newThread(() -> tfSeen.set(TestProfiler.currentScopeId()));
        pinnedThread.start();
        pinnedThread.join(5_000L);
        assertEquals(44L, tfSeen.get());

        // Statement expression returning non-void (boolean) must compile unambiguously via wrapRunnable.
        Runnable wrappedRunnable = TestProfiler.wrapRunnable(() -> list.add("a"));
        wrappedRunnable.run();
        assertTrue(list.contains("a"));

        Runnable pinnedRunnable = TestProfiler.wrapRunnable(() -> observed.set(TestProfiler.currentScopeId()), 45L);
        pinnedRunnable.run();
        assertEquals(45L, observed.get());

        Callable<String> wrappedCallable = TestProfiler.wrapCallable(() -> "ok");
        assertEquals("ok", wrappedCallable.call());

        Callable<Long> pinnedCallable = TestProfiler.wrapCallable(TestProfiler::currentScopeId, 46L);
        assertEquals(46L, pinnedCallable.call());

        TestProfiler.runInTask(55L, () -> observed.set(TestProfiler.currentScopeId()));
        assertEquals(55L, observed.get());
        TestProfiler.runInTask(() -> observed.set(TestProfiler.currentScopeId()));
        assertEquals(0L, observed.get());
        long calledPinned = TestProfiler.callInTask(66L, TestProfiler::currentScopeId);
        assertEquals(66L, calledPinned);
        long calledDynamic = TestProfiler.callInTask(TestProfiler::currentScopeId);
        assertEquals(0L, calledDynamic);
        assertThrows(IllegalArgumentException.class, () -> TestProfiler.runInTask(0L, () -> {}));
        assertThrows(IllegalArgumentException.class, () -> TestProfiler.runInTask(-1L, () -> {}));
        assertThrows(IllegalArgumentException.class, () -> TestProfiler.callInTask(0L, () -> 1));
        assertThrows(IllegalArgumentException.class, () -> TestProfiler.callInTask(-1L, () -> 1));

        SyscallMatcher socketMatcherWithMethod = SyscallMatchers.socketWriteFromStack(5432, "com.acme.", "save");
        SyscallMatcher socketMatcherClassOnly = SyscallMatchers.socketWriteFromStack(5432, "com.acme.");
        SyscallMatcher writeMatcherClassOnly = SyscallMatchers.writeFromStack("com.acme.");
        SyscallMatcher writeMatcherWithMethod = SyscallMatchers.writeFromStack("com.acme.", "save");
        SyscallMatcher nonStdioClassOnly = SyscallMatchers.nonStdioWriteFromStack("com.acme.");
        SyscallMatcher nonStdioWithMethod = SyscallMatchers.nonStdioWriteFromStack("com.acme.", "save");
        assertNotNull(socketMatcherClassOnly);
        assertNotNull(writeMatcherClassOnly);
        assertNotNull(writeMatcherWithMethod);
        assertNotNull(nonStdioClassOnly);
        assertNotNull(nonStdioWithMethod);
        SyscallBarrier barrier = SyscallBarrier.builder()
                .parties(2)
                .timeout(Duration.ofSeconds(1))
                .matcher(socketMatcherWithMethod)
                .build();
        assertEquals(2, barrier.getParties());
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.socketWriteFromStack(5432, "   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.writeFromStack("com.acme.", "   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.nonStdioWriteFromStack("   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.nonStdioWriteFromStack("com.acme.", "   "));
    }

    @SuppressWarnings("unused")
    private void verifyTestProfilerBarrierGettersCompile(
            BarrierArrival arrival,
            BarrierTimeoutException timeout
    ) {
        int partyIndex = arrival.getPartyIndex();
        long arrivalElapsed = arrival.getElapsedMillis();
        int tid = arrival.getTid();
        String threadName = arrival.getThreadName();
        boolean virtualThread = arrival.isVirtualThread();
        String syscallName = arrival.getSyscallName();
        String target = arrival.getTarget();
        String payloadSnippet = arrival.getPayloadSnippet();
        String matchedFrame = arrival.getMatchedFrame();

        int arrived = timeout.getArrivedParties();
        int expected = timeout.getExpectedParties();
        boolean tls = timeout.getObservedTlsCiphertext();
        List<BarrierArrival> arrivals = timeout.getArrivals();
        long timeoutElapsed = timeout.getElapsedMillis();
        boolean timedOut = timeout.getTimedOut();
    }

    @Test
    void testProfilerJavaFaultApiBuildersMatchersAndSealedErrors() throws Exception {
        assertEquals(104, KernelFaultErrno.ECONNRESET.getErrno());
        assertEquals(28, KernelFaultErrno.ENOSPC.getErrno());
        assertEquals(24, KernelFaultErrno.EMFILE.getErrno());
        assertSame(KernelFaultErrno.ECONNRESET, KernelFaultErrno.fromErrno(104));
        assertNull(KernelFaultErrno.fromErrno(9999));

        SyscallMatcher fileWriteMatcher = SyscallMatchers.fileWriteFromStack("com.acme.", "flush");
        SyscallMatcher fileWriteClassOnly = SyscallMatchers.fileWriteFromStack("com.acme.");
        SyscallMatcher openMatcher = SyscallMatchers.openFromStack("com.acme.", "openStore");
        SyscallMatcher openClassOnly = SyscallMatchers.openFromStack("com.acme.");
        assertNotNull(fileWriteClassOnly);
        assertNotNull(openClassOnly);
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.fileWriteFromStack("   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.openFromStack("com.acme.", "   "));

        SyscallFault built = SyscallFault.builder()
                .matcher(fileWriteMatcher)
                .errno(KernelFaultErrno.ENOSPC)
                .skipOccurrences(1)
                .maxInjections(2)
                .requireMatched(true)
                .includeUnboundThreads(false)
                .ignoreJvmAndClasspathReads(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        assertEquals(28, built.getErrno());
        assertEquals("ENOSPC", built.getErrnoName());
        assertEquals(1, built.getSkipOccurrences());
        assertEquals(2, built.getMaxInjections());
        assertTrue(built.getRequireMatched());
        assertTrue(built.getOnlyWithinScopeTasks());
        assertTrue(built.getIgnoreJvmAndClasspathReads());
        assertEquals(OnUnsupportedPlatform.SKIP_ALWAYS, built.getOnUnsupportedPlatform());

        SyscallFault raw = SyscallFault.builder()
                .matcher(openMatcher)
                .rawPositiveErrno(5)
                .includeUnboundThreads(true)
                .build();
        assertEquals(5, raw.getErrno());
        assertEquals("EIO", raw.getErrnoName());
        assertFalse(raw.getOnlyWithinScopeTasks());

        SyscallFault created = SyscallFault.create(openMatcher, KernelFaultErrno.EMFILE);
        assertEquals(24, created.getErrno());
        assertEquals("EMFILE", created.getErrnoName());
    }

    @SuppressWarnings("unused")
    private String verifyFaultAndSealedAssertionErrorsCompile(
            SyscallFault fault,
            FaultInjectionResult<String> result,
            FaultInjectionArrival arrival,
            ProfilerAssertionError error
    ) throws Exception {
        FaultInjectionResult<String> callRes = TestProfiler.withFault(fault, () -> "ok");
        List<FaultInjectionArrival> voidRes = TestProfiler.withFaultVoid(fault, () -> {
            if (Boolean.FALSE) {
                throw new java.io.IOException("checked void fault lambda");
            }
        });
        String value = result.getValue();
        List<FaultInjectionArrival> injected = result.getInjected();
        int skipped = result.getSkippedOccurrences();
        int stale = result.getStaleDrops();
        int index = arrival.getInjectionIndex();
        long elapsed = arrival.getElapsedMillis();
        int tid = arrival.getTid();
        String threadName = arrival.getThreadName();
        boolean virtualThread = arrival.isVirtualThread();
        String syscallName = arrival.getSyscallName();
        int errno = arrival.getErrno();
        String errnoName = arrival.getErrnoName();
        String target = arrival.getTarget();
        String matchedFrame = arrival.getMatchedFrame();

        // Java 25 exhaustive pattern switch over sealed ProfilerAssertionError hierarchy.
        return switch (error) {
            case SbobAssertionError sbob -> sbob.getMessage();
            case SbobEscapeAssertionError escape ->
                escape.getReport().getPrimaryTotalCount() + ":" + escape.getReport().getOutOfModelEscapes().size();
            case MazewallAssertionError mazewall -> mazewall.getScopeName();
            case BarrierTimeoutException timeout -> String.valueOf(timeout.getArrivedParties());
            case FaultNotTriggeredException notTriggered ->
                notTriggered.getSkippedOccurrences() + ":" + notTriggered.getStaleDrops();
        };
    }

    @Test
    void ioBoundaryReadOnlyPrefixesBuilderAcceptsVarargsAndCollection() {
        IoBoundarySpec varargSpec = IoBoundarySpec.builder()
                .scopeName("java-ro-varargs")
                .forbidDiskIo(true)
                .allowReadOnlyPathPrefixes("/opt/config/", "/var/cache/ro")
                .build();
        assertEquals(java.util.Set.of("/opt/config", "/var/cache/ro"), varargSpec.getAllowedReadOnlyPathPrefixes());

        IoBoundarySpec collectionSpec = IoBoundarySpec.builder()
                .scopeName("java-ro-collection")
                .forbidDiskIo(true)
                .allowReadOnlyPathPrefixes(List.of("/etc/app/", "/opt/static"))
                .build();
        assertEquals(java.util.Set.of("/etc/app", "/opt/static"), collectionSpec.getAllowedReadOnlyPathPrefixes());
        assertThrows(
                IllegalArgumentException.class,
                () -> IoBoundarySpec.builder().allowReadOnlyPathPrefixes("relative/path"));
        assertThrows(
                IllegalArgumentException.class,
                () -> IoBoundarySpec.builder().allowReadOnlyPathPrefixes("/opt/../etc"));
    }

    @SuppressWarnings("unused")
    private void verifyBeginIoBoundaryAndResetToIdleCompile(IoBoundarySpec spec) {
        try (IoBoundaryHandle handle = TestProfiler.beginIoBoundary(spec)) {
            if (handle.getScopeId() > 0L && !handle.isSkipped()) {
                handle.end();
            } else {
                handle.abort();
            }
        }
        try (IoBoundaryHandle configured = TestProfiler.beginIoBoundary(builder -> builder
                .scopeName("java-begin-consumer")
                .allowReadOnlyPathPrefixes("/opt/data")
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS))) {
            configured.abort();
        }
        TestProfiler.resetToIdle();
    }

    @Test
    void ioBoundaryJvmEffectParityBuilderMethodsWorkFromJava() {
        IoBoundarySpec spec = IoBoundarySpec.builder()
                .scopeName("java-effect-parity")
                .forbidDiskWritesOnly()
                .forbidProcessExec()
                .forbidLeakedExecFds()
                .forbidUnixDomainSockets()
                .forbidBindListen()
                .forbidAccept()
                .forbidDatagramSockets()
                .forbidNativeLibraryLoads()
                .build();
        assertTrue(spec.getForbidDiskWritesOnly());
        assertTrue(spec.getForbidProcessExec());
        assertTrue(spec.getForbidLeakedExecFds());
        assertTrue(spec.getForbidUnixDomainSockets());
        assertTrue(spec.getForbidBindListen());
        assertTrue(spec.getForbidAccept());
        assertTrue(spec.getForbidDatagramSockets());
        assertTrue(spec.getForbidNativeLibraryLoads());
    }

    @Test
    void wave5DescendantConnectMatchersAndViolationRulesWorkFromJava() {
        IoBoundarySpec descSpec = IoBoundarySpec.builder()
                .scopeName("java-wave5-descendants")
                .inspectDescendantProcesses(true, false)
                .forbidOrphanedSubprocesses(true)
                .build();
        assertTrue(descSpec.getInspectDescendantProcesses());
        assertFalse(descSpec.getIgnoreDescendantSystemRuntimeReads());
        assertTrue(descSpec.getForbidOrphanedSubprocesses());

        IoBoundarySpec defaultDescSpec = IoBoundarySpec.builder()
                .scopeName("java-wave5-descendants-default")
                .inspectDescendantProcesses()
                .forbidOrphanedSubprocesses()
                .build();
        assertTrue(defaultDescSpec.getInspectDescendantProcesses());
        assertTrue(defaultDescSpec.getIgnoreDescendantSystemRuntimeReads());
        assertTrue(defaultDescSpec.getForbidOrphanedSubprocesses());

        SyscallMatcher connectClassOnly = SyscallMatchers.connectFromStack("com.acme.");
        SyscallMatcher connectMethod = SyscallMatchers.connectFromStack("com.acme.", "open");
        SyscallMatcher connectPort = SyscallMatchers.connectFromStack("com.acme.", "open", 5432);
        SyscallMatcher portOnly = SyscallMatchers.connectToPort(5432);
        assertNotNull(connectClassOnly);
        assertNotNull(connectMethod);
        assertNotNull(connectPort);
        assertNotNull(portOnly);
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.connectFromStack("   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.connectToPort(0));

        assertEquals(ViolationRule.ORPHANED_SUBPROCESS, ViolationRule.valueOf("ORPHANED_SUBPROCESS"));
        assertEquals(ViolationRule.UNCLOSED_PORTAL_HANDLE, ViolationRule.valueOf("UNCLOSED_PORTAL_HANDLE"));
    }

    @FunctionalInterface
    interface JavaTestCallback {
        String lookup(String key);
    }

    interface JavaTestPortalContract {
        String invoke(JavaTestCallback callback);
    }

    @SuppressWarnings("unused")
    private String verifyWave5BarrierControlAndPortalTwoDomainCompile(
            SyscallBarrier barrier,
            dev.mazewall.portal.testing.PortalLoopbackHarness<JavaTestPortalContract> harness,
            IoBoundarySpec hostSpec
    ) throws Exception {
        String controlValue = TestProfiler.withBarrierControl(barrier, control -> {
            int arrived = control.getArrivedCount();
            boolean released = control.isReleased();
            List<BarrierArrival> waitAll = control.awaitParties();
            List<BarrierArrival> waitTimed = control.awaitParties(Duration.ofSeconds(1));
            List<BarrierArrival> releasedArrivals = control.release();
            return arrived + ":" + released + ":" + waitAll.size() + ":" + waitTimed.size() + ":" + releasedArrivals.size();
        });
        TestProfiler.withBarrierControlVoid(barrier, control -> {
            control.awaitParties(Duration.ofMillis(500));
            control.release();
        });
        JavaTestCallback wrapped = PortalTestProfiler.wrapCallback(JavaTestCallback.class, key -> "v:" + key);
        String twoDomainValue = PortalTestProfiler.assertTwoDomainIoBoundary(
                harness,
                hostSpec,
                List.of(),
                null,
                true,
                builder -> builder.orphanWindow(Duration.ZERO),
                () -> harness.getService().invoke(wrapped));
        PortalTestProfiler.assertTwoDomainIoBoundaryVoid(
                harness,
                hostSpec,
                List.of(),
                null,
                true,
                builder -> builder.orphanWindow(Duration.ZERO),
                () -> {
                    if (Boolean.FALSE) {
                        throw new java.io.IOException("checked portal two-domain void");
                    }
                });
        return controlValue + "|" + twoDomainValue;
    }
}
