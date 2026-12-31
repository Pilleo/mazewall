package consumer;

import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.PolicyScope;
import io.mazewall.enforcer.api.PolicyState.Uncompiled;
import io.mazewall.platform.syscall.Syscall;
import io.mazewall.profiler.api.MazewallProfiler;
import io.mazewall.profiler.api.ProfiledExecutor;
import io.mazewall.profiler.api.ProfilingResult;
import io.mazewall.sbob.schema.JvmEffect;
import io.mazewall.testing.api.BarrierTimeoutException;
import io.mazewall.testing.api.ContentionBudgetResult;
import io.mazewall.testing.api.ContentionBudgetSpec;
import io.mazewall.testing.api.FaultInjectionArrival;
import io.mazewall.testing.api.FaultInjectionResult;
import io.mazewall.testing.api.FaultNotTriggeredException;
import io.mazewall.testing.api.IoBoundaryHandle;
import io.mazewall.testing.api.IoBoundarySpec;
import io.mazewall.testing.api.KernelFaultErrno;
import io.mazewall.testing.api.MazewallAssertionError;
import io.mazewall.testing.api.NonBlockingSpec;
import io.mazewall.testing.api.OnUnsupportedPlatform;
import io.mazewall.testing.api.ProfilerAssertionError;
import io.mazewall.testing.api.SbobAssertionError;
import io.mazewall.testing.api.SbobEscapeAssertionError;
import io.mazewall.testing.api.SbobTestProfiler;
import io.mazewall.testing.api.ScopedBillOfBehavior;
import io.mazewall.testing.api.ScopedCaptureResult;
import io.mazewall.testing.api.ScopedProfiler;
import io.mazewall.testing.api.SyscallBarrier;
import io.mazewall.testing.api.SyscallFault;
import io.mazewall.testing.api.SyscallMatcher;
import io.mazewall.testing.api.SyscallMatchers;
import io.mazewall.testing.api.TestProfiler;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadFactory;

final class JavaProfilerApi {
    static Policy<PolicyScope.ThreadLocalOnly, Uncompiled> candidate(ProfilingResult<?> result) {
        return result.toPolicy();
    }

    static Set<Syscall> observedSyscalls(ProfilingResult<?> result) {
        return result.getBehavior().getSyscalls();
    }

    static ProfilingResult<Void> profileCheckedVoid(MazewallProfiler profiler) throws Exception {
        return profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
    }

    static ProfilingResult<String> profileCheckedValue(MazewallProfiler profiler) throws Exception {
        return profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
            return "ok";
        });
    }

    static ScopedBillOfBehavior captureCheckedVoid() throws Exception {
        return ScopedProfiler.capture("consumer-void", () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
    }

    static ScopedCaptureResult<String> captureCheckedValue() throws Exception {
        return ScopedProfiler.captureValue("consumer-value", () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
            return "ok";
        });
    }

    static ProfiledExecutor wrapExecutor(ExecutorService delegate) {
        return MazewallProfiler.wrapExecutor(delegate);
    }

    static String classifyAssertionError(ProfilerAssertionError error) {
        return switch (error) {
            case SbobAssertionError ignored -> "sbob";
            case SbobEscapeAssertionError escape ->
                "sbob-escape:" + escape.getReport().getOutOfModelEscapes().size();
            case MazewallAssertionError ignored -> "mazewall";
            case BarrierTimeoutException ignored -> "barrier-timeout";
            case FaultNotTriggeredException ignored -> "fault-not-triggered";
        };
    }

    static IoBoundarySpec probeSbobSpec() {
        return SbobTestProfiler.specFromAllowedEffects(
                Set.of(JvmEffect.JVM_EFFECT_FS_READ),
                builder -> builder
                        .scopeName("consumer-sbob")
                        .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS));
    }

    static String probeIoBoundary() throws Exception {
        IoBoundarySpec spec = IoBoundarySpec.builder()
                .scopeName("consumer-io")
                .maxActiveDbSockets(2)
                .allowFileBackedMmap(false)
                .allowReadOnlyPathPrefixes("/opt/config", "/var/cache/ro")
                .allowReadOnlyPathPrefixes(List.of("/opt/config"))
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        TestProfiler.assertIoBoundary(spec, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
        try (IoBoundaryHandle handle = TestProfiler.beginIoBoundary(spec)) {
            if (handle.getScopeId() > 0L && !handle.isSkipped()) {
                handle.end();
            } else {
                handle.abort();
            }
        }
        try (IoBoundaryHandle configured = TestProfiler.beginIoBoundary(builder -> builder
                .scopeName("consumer-io-configured")
                .allowReadOnlyPathPrefixes("/opt/data")
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS))) {
            configured.abort();
        }
        TestProfiler.resetToIdle();
        return TestProfiler.assertIoBoundaryValue(spec, () -> "ok");
    }

    static String probeNonBlocking() throws Exception {
        NonBlockingSpec spec = NonBlockingSpec.builder()
                .scopeName("consumer-nb")
                .includeUnboundMatchingThreads(true)
                .allowBlockingCallsInside(JavaProfilerApi.class, "probeNonBlocking")
                .allowBlockingCallsInside("consumer.JavaProfilerApi", "probeNonBlocking")
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        TestProfiler.assertNonBlockingThreads(spec, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
        return TestProfiler.assertNonBlockingThreadsValue(spec, () -> "ok");
    }

    static boolean probeBarrierAndFault() throws Exception {
        SyscallBarrier barrier = SyscallBarrier.create(
                2,
                Duration.ofSeconds(1),
                SyscallMatchers.socketWriteFromStack(5432, "consumer.JavaProfilerApi", "probeBarrierAndFault"));
        String barrierValue = TestProfiler.withBarrier(barrier, () -> "ok");
        TestProfiler.withBarrierVoid(barrier, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });

        SyscallFault fileFault = SyscallFault.builder()
                .matcher(SyscallMatchers.fileWriteFromStack("consumer.JavaProfilerApi", "probeBarrierAndFault"))
                .errno(KernelFaultErrno.ENOSPC)
                .skipOccurrences(1)
                .maxInjections(1)
                .requireMatched(true)
                .includeUnboundThreads(true)
                .ignoreJvmAndClasspathReads(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        SyscallFault rawFault = SyscallFault.builder()
                .matcher(SyscallMatchers.openFromStack("consumer.JavaProfilerApi"))
                .rawPositiveErrno(KernelFaultErrno.EMFILE.getErrno())
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        KernelFaultErrno parsed = KernelFaultErrno.fromErrno(KernelFaultErrno.ENOSPC.getErrno());
        SyscallFault openFault = SyscallFault.create(
                SyscallMatchers.openFromStack("consumer.JavaProfilerApi"),
                parsed != null ? parsed : KernelFaultErrno.EMFILE,
                0,
                1,
                true,
                true,
                true,
                OnUnsupportedPlatform.SKIP_ALWAYS);
        FaultInjectionResult<String> result = TestProfiler.withFault(fileFault, () -> "ok");
        List<FaultInjectionArrival> rawArrivals = TestProfiler.withFaultVoid(rawFault, () -> {});
        List<FaultInjectionArrival> arrivals = TestProfiler.withFaultVoid(openFault, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
        return barrierValue != null && result != null && rawArrivals != null && arrivals != null;
    }

    static String describeFaultMiss(FaultNotTriggeredException error) {
        return error.getSkippedOccurrences() + ":" + error.getStaleDrops();
    }

    static boolean probeContentionAndWrappers(
            Executor executor,
            ExecutorService executorService,
            ThreadFactory threadFactory,
            Runnable runnable,
            Callable<String> callable) throws Exception {
        ContentionBudgetSpec spec = ContentionBudgetSpec.builder()
                .scopeName("consumer-contention")
                .workers(2)
                .warmupIterations(1)
                .measuredIterations(1)
                .maxFutexWaits(2L)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        ContentionBudgetResult r1 = TestProfiler.assertContentionBudget(spec, workerIndex -> {
            if (workerIndex < 0) {
                throw new IOException("checked");
            }
        });
        ContentionBudgetResult r2 = TestProfiler.assertContentionBudget(2, 1, 1, 2L, OnUnsupportedPlatform.SKIP_ALWAYS, workerIndex -> {
            if (workerIndex < 0) {
                throw new IOException("checked");
            }
        });
        Executor wrappedExec = TestProfiler.wrap(executor);
        Executor pinnedExec = TestProfiler.wrap(executor, 1L);
        ExecutorService wrappedSvc = TestProfiler.wrap(executorService);
        ExecutorService pinnedSvc = TestProfiler.wrap(executorService, 1L);
        ThreadFactory wrappedFactory = TestProfiler.wrapThreadFactory(threadFactory);
        ThreadFactory pinnedFactory = TestProfiler.wrapThreadFactory(threadFactory, 1L);
        Runnable wrappedRunnable = TestProfiler.wrapRunnable(runnable);
        Runnable pinnedRunnable = TestProfiler.wrapRunnable(runnable, 1L);
        Callable<String> wrappedCallable = TestProfiler.wrapCallable(callable);
        Callable<String> pinnedCallable = TestProfiler.wrapCallable(callable, 1L);
        return r1 == r2 && wrappedExec != pinnedExec && wrappedSvc != pinnedSvc
                && wrappedFactory != pinnedFactory && wrappedRunnable != pinnedRunnable
                && wrappedCallable != pinnedCallable;
    }

    static boolean probeWave5TestingApis() throws Exception {
        IoBoundarySpec descSpec = IoBoundarySpec.builder()
                .scopeName("consumer-wave5")
                .inspectDescendantProcesses(true, true)
                .forbidOrphanedSubprocesses(true)
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        SyscallBarrier connectBarrier = SyscallBarrier.builder()
                .parties(1)
                .timeout(Duration.ofSeconds(1))
                .matcher(SyscallMatchers.connectFromStack("consumer.JavaProfilerApi", "probeWave5TestingApis", 5432))
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        SyscallMatcher portMatcher = SyscallMatchers.connectToPort(5432);
        String controlRes = TestProfiler.withBarrierControl(connectBarrier, control -> {
            control.awaitParties(Duration.ofMillis(100));
            return control.getArrivedCount() + ":" + control.isReleased() + ":" + control.release().size();
        });
        TestProfiler.withBarrierControlVoid(connectBarrier, control -> {
            control.awaitParties();
            control.release();
        });
        io.mazewall.testing.api.ViolationRule orphanRule = io.mazewall.testing.api.ViolationRule.ORPHANED_SUBPROCESS;
        io.mazewall.testing.api.ViolationRule handleRule = io.mazewall.testing.api.ViolationRule.UNCLOSED_PORTAL_HANDLE;
        return descSpec.getForbidOrphanedSubprocesses()
                && portMatcher != null
                && controlRes != null
                && orphanRule != handleRule;
    }
}
