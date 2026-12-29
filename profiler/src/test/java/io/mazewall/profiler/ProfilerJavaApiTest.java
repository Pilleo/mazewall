package io.mazewall.profiler;

import io.mazewall.enforcer.api.*;
import io.mazewall.profiler.api.*;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
        var base = io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build();
        var cwd = Path.of(".");
        assertThrows(IncompleteProfileException.class, behavior::toPolicy);
        assertThrows(io.mazewall.platform.MazewallException.class, behavior::toPolicy);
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
        assertNotNull(behavior.toDsl("io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList().blockNetwork().blockProcessCreation().build()", base, cwd, coverage));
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

    @Test
    void hotspotObservationTargetAndProfilingExceptionAreUnmangledInJava() {
        var pid = new io.mazewall.platform.lifecycle.Pid(123);
        var target = new HotSpotObservationTarget(pid, 456L, -1L, 42L);
        assertEquals(pid.getValue(), target.getPid().getValue());
        assertEquals(456L, target.getProcessStartTicks());
        assertEquals(-1L, target.getCgroupId());
        assertEquals("18446744073709551615", Long.toUnsignedString(target.getCgroupId()));
        assertEquals(42L, target.getMountNamespace());

        assertThrows(
                IllegalArgumentException.class,
                () -> new HotSpotObservationTarget(pid, 0L, 1L, 1L)
        );
    }

    @Test
    void structuredProfileEvidenceRoundTripsSignedUnsignedPrimitivesInJava() {
        String eventJson = "{"
                + "\"hotspot_identity\":{\"state\":\"stable\",\"epoch\":0,\"profile\":\"temurin25_xint_serial\"},"
                + "\"session_id\":\"java-interop-session\","
                + "\"event_id\":\"java-interop-session:0:1\","
                + "\"cpu\":0,\"sequence\":1,\"host_pid\":123,\"host_tid\":456,"
                + "\"process_start_ticks\":18446744073709551615,"
                + "\"cgroup_id\":789,"
                + "\"capture_boot_ns\":999,"
                + "\"clock_domain\":\"CLOCK_BOOTTIME\","
                + "\"event_kind\":\"openat_handler_entry\","
                + "\"correlation_id\":1000,"
                + "\"dirfd\":-100,\"flags\":18446744073709551615,\"mode\":0,"
                + "\"filename\":\"/tmp/x\","
                + "\"filename_bytes\":\"L3RtcC94\","
                + "\"register_read\":0,\"argument_read\":7,\"path_truncated\":false"
                + "}";
        String evidenceJson = "{"
                + "\"hotspot_identity\":{\"state\":\"safepoint_epoch_checked\",\"epoch\":0,\"profile\":\"temurin25_xint_serial\"},"
                + "\"attribution\":\"event_correlated\",\"walk\":\"returned\",\"scope_lookup\":\"mixed\","
                + "\"provider\":{\"name\":\"otel-ebpf-profiler-via-gadget\","
                + "\"gadget_revision\":\"7097db144ccd8dab15373f27ec98d2c3d22e4588\","
                + "\"profiler_revision\":\"ef6cf29492c8a980f889052903fa2dd0c0765cc0\","
                + "\"patch_sha256\":\"e908bb2689936481f8a696dd2347457cc44b6344c1fa78ca65b37772032703eb\"},"
                + "\"frames\":[{"
                + "\"provider_type\":5,\"frame_type\":\"jvm\","
                + "\"function_name\":\"void Example.leaf()\","
                + "\"function_offset\":4294967295,"
                + "\"source_file\":\"Example.java\","
                + "\"source_line\":9,\"source_column\":3,"
                + "\"native_address\":18446744073709551615,"
                + "\"bci\":5,\"raw_bci\":4294967295,"
                + "\"raw_position\":18446744073709551615,"
                + "\"position_domain\":\"provider_hotspot_bci_or_fallback\","
                + "\"error_frame\":false,"
                + "\"scope_lookup\":\"interpreter\",\"scope_walk\":\"unknown\","
                + "\"bci_state\":\"observed_in_range\""
                + "}]}";
        String summaryRawJson = "{"
                + "\"enrichment\":{\"received\":1,\"resolved\":1,\"unavailable\":0,\"skipped\":0},"
                + "\"collection_health\":\"partial\",\"terminal_accounting_complete\":true"
                + "}";
        String document = "{"
                + "\"formatVersion\":1,"
                + "\"sessionId\":\"java-interop-session\","
                + "\"finalized\":false,"
                + "\"pendingOccurrences\":0,"
                + "\"discardedOccurrences\":0,"
                + "\"discardedRecoveries\":0,"
                + "\"retainedBytes\":0,"
                + "\"collectionLossComplete\":false,"
                + "\"policyEligibility\":false,"
                + "\"recoveries\":[],"
                + "\"records\":[{\"eventId\":\"java-interop-session:0:1\",\"event\":" + eventJson + ",\"evidence\":" + evidenceJson + "}],"
                + "\"summary\":{"
                + "\"received\":1,\"resolved\":1,\"unavailable\":0,\"skipped\":0,"
                + "\"terminalAccountingComplete\":true,\"physicalDrainComplete\":true,"
                + "\"raw\":" + summaryRawJson
                + "}}";

        StructuredProfileEvidence evidence = StructuredProfileEvidence.fromJson(document);
        assertEquals(0L, evidence.getDiscardedOccurrences());
        assertEquals(0L, evidence.getDiscardedRecoveries());
        assertEquals(0L, evidence.getPendingOccurrences());

        StructuredProfileOccurrence occurrence = evidence.getRecords().getFirst();
        StructuredProfileEvent event = occurrence.getEvent();
        assertEquals(123, event.getPid().getValue());
        assertEquals(456, event.getTid().getValue());
        assertEquals(-1L, event.getProcessStartTicks());
        assertEquals(999L, event.getCaptureBootNanos());
        assertEquals(1000L, event.getCorrelationId());
        assertEquals(-1L, event.getFlags());
        assertEquals(0L, event.getMode());

        StructuredProfileFrame frame = occurrence.getEvidence().getFrames().getFirst();
        assertEquals(5, frame.getProviderType());
        assertEquals(4294967295L, frame.getFunctionOffset());
        assertEquals(9L, frame.getSourceLine());
        assertEquals(3L, frame.getSourceColumn());
        assertEquals(-1L, frame.getNativeAddress());
        assertEquals(5L, frame.getBci());
        assertEquals(4294967295L, frame.getRawBci());
        assertEquals(-1L, frame.getRawPosition());

        StructuredProfileSummary summary = evidence.getSummary();
        assertEquals(1L, summary.getReceived());
        assertEquals(1L, summary.getResolved());
        assertEquals(0L, summary.getUnavailable());
        assertEquals(0L, summary.getSkipped());
        assertNull(summary.getObservedEventLoss());
    }

    @SuppressWarnings("unused")
    private void verifyProfilerJavaOverloadsCompile(
            MazewallProfiler profiler,
            HotSpotObservationTarget target,
            HotSpotOptions hotSpotOptions,
            HotSpotProfilingException exception,
            ProfilingResult<?> result
    ) throws Exception {
        List<Integer> errnos = exception.getNativeErrnos();
        List<Integer> compatErrnos = exception.nativeErrnoInts();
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
        ProfilingResult<Void> hotSpotVoid = profiler.profile(hotSpotOptions, () -> {
            if (Boolean.FALSE) {
                throw new java.io.IOException("checked hotspot void");
            }
        });
        ProfilingResult<Integer> hotSpotValue = profiler.profile(hotSpotOptions, () -> 7);
        profiler.attach(new io.mazewall.platform.lifecycle.Pid(1), hotSpotOptions);
        MazewallProfiler.observeHotSpot(target, hotSpotOptions);
        ProfileDocument.from(result);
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
        assertNotNull(socketMatcherClassOnly);
        assertNotNull(writeMatcherClassOnly);
        assertNotNull(writeMatcherWithMethod);
        SyscallBarrier barrier = SyscallBarrier.builder()
                .parties(2)
                .timeout(Duration.ofSeconds(1))
                .matcher(socketMatcherWithMethod)
                .build();
        assertEquals(2, barrier.getParties());
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.socketWriteFromStack(5432, "   "));
        assertThrows(IllegalArgumentException.class, () -> SyscallMatchers.writeFromStack("com.acme.", "   "));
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
            case MazewallAssertionError mazewall -> mazewall.getScopeName();
            case BarrierTimeoutException timeout -> String.valueOf(timeout.getArrivedParties());
            case FaultNotTriggeredException notTriggered ->
                notTriggered.getSkippedOccurrences() + ":" + notTriggered.getStaleDrops();
        };
    }
}
