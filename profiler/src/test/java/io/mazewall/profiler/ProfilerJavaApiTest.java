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
            ProfilerTestCleanup.shutdownAndStopDaemon();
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
    ) {
        List<Integer> errnos = exception.getNativeErrnos();
        List<Integer> compatErrnos = exception.nativeErrnoInts();
        profiler.profile((java.util.concurrent.Callable<String>) () -> "ok");
        profiler.profile((Runnable) () -> {});
        profiler.attach(new io.mazewall.platform.lifecycle.Pid(1), hotSpotOptions);
        MazewallProfiler.observeHotSpot(target, hotSpotOptions);
        ProfileDocument.from(result);
    }
}
