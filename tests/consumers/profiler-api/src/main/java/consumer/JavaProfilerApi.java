package consumer;

import dev.mazewall.enforcer.api.Policy;
import dev.mazewall.enforcer.api.PolicyScope;
import dev.mazewall.enforcer.api.PolicyState.Uncompiled;
import dev.mazewall.platform.syscall.Syscall;
import dev.mazewall.profiler.api.MazewallProfiler;
import dev.mazewall.profiler.api.ProfiledExecutor;
import dev.mazewall.profiler.api.ProfilingResult;
import dev.mazewall.sbob.schema.JvmEffect;
import dev.mazewall.kernelhound.api.BarrierTimeoutException;
import dev.mazewall.kernelhound.api.ContentionBudgetResult;
import dev.mazewall.kernelhound.api.ContentionBudgetSpec;
import dev.mazewall.kernelhound.api.FaultInjectionArrival;
import dev.mazewall.kernelhound.api.FaultInjectionResult;
import dev.mazewall.kernelhound.api.FaultNotTriggeredException;
import dev.mazewall.kernelhound.api.IoBoundaryHandle;
import dev.mazewall.kernelhound.api.IoBoundarySpec;
import dev.mazewall.kernelhound.api.KernelFaultErrno;
import dev.mazewall.kernelhound.api.MazewallAssertionError;
import dev.mazewall.kernelhound.api.NonBlockingSpec;
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform;
import dev.mazewall.kernelhound.api.ProfilerAssertionError;
import dev.mazewall.kernelhound.api.SbobAssertionError;
import dev.mazewall.kernelhound.api.SbobEscapeAssertionError;
import dev.mazewall.kernelhound.api.SbobKernelHound;
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior;
import dev.mazewall.kernelhound.api.ScopedCaptureResult;
import dev.mazewall.kernelhound.api.ScopedProfiler;
import dev.mazewall.kernelhound.api.SyscallBarrier;
import dev.mazewall.kernelhound.api.SyscallFault;
import dev.mazewall.kernelhound.api.SyscallMatcher;
import dev.mazewall.kernelhound.api.SyscallMatchers;
import dev.mazewall.kernelhound.api.KernelHound;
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
            case MazewallAssertionError ignored -> "mazewall";
            case BarrierTimeoutException ignored -> "barrier-timeout";
            case FaultNotTriggeredException ignored -> "fault-not-triggered";
        };
    }

    static String describeSbobEscape(SbobEscapeAssertionError escape) {
        return "sbob-escape:" + escape.getReport().getOutOfModelEscapes().size();
    }

    static IoBoundarySpec probeSbobSpec() {
        return SbobKernelHound.specFromAllowedEffects(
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
        KernelHound.assertIoBoundary(spec, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
        try (IoBoundaryHandle handle = KernelHound.beginIoBoundary(spec)) {
            if (handle.getScopeId() > 0L && !handle.isSkipped()) {
                handle.end();
            } else {
                handle.abort();
            }
        }
        try (IoBoundaryHandle configured = KernelHound.beginIoBoundary(builder -> builder
                .scopeName("consumer-io-configured")
                .allowReadOnlyPathPrefixes("/opt/data")
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS))) {
            configured.abort();
        }
        KernelHound.resetToIdle();
        return KernelHound.assertIoBoundaryValue(spec, () -> "ok");
    }

    static String probeNonBlocking() throws Exception {
        NonBlockingSpec spec = NonBlockingSpec.builder()
                .scopeName("consumer-nb")
                .includeUnboundMatchingThreads(true)
                .allowBlockingCallsInside(JavaProfilerApi.class, "probeNonBlocking")
                .allowBlockingCallsInside("consumer.JavaProfilerApi", "probeNonBlocking")
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
                .build();
        KernelHound.assertNonBlockingThreads(spec, () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
        return KernelHound.assertNonBlockingThreadsValue(spec, () -> "ok");
    }

    static boolean probeBarrierAndFault() throws Exception {
        SyscallBarrier barrier = SyscallBarrier.create(
                2,
                Duration.ofSeconds(1),
                SyscallMatchers.socketWriteFromStack(5432, "consumer.JavaProfilerApi", "probeBarrierAndFault"));
        String barrierValue = KernelHound.withBarrier(barrier, () -> "ok");
        KernelHound.withBarrierVoid(barrier, () -> {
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
        FaultInjectionResult<String> result = KernelHound.withFault(fileFault, () -> "ok");
        List<FaultInjectionArrival> rawArrivals = KernelHound.withFaultVoid(rawFault, () -> {});
        List<FaultInjectionArrival> arrivals = KernelHound.withFaultVoid(openFault, () -> {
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
        ContentionBudgetResult r1 = KernelHound.assertContentionBudget(spec, workerIndex -> {
            if (workerIndex < 0) {
                throw new IOException("checked");
            }
        });
        ContentionBudgetResult r2 = KernelHound.assertContentionBudget(2, 1, 1, 2L, OnUnsupportedPlatform.SKIP_ALWAYS, workerIndex -> {
            if (workerIndex < 0) {
                throw new IOException("checked");
            }
        });
        Executor wrappedExec = KernelHound.wrap(executor);
        Executor pinnedExec = KernelHound.wrap(executor, 1L);
        ExecutorService wrappedSvc = KernelHound.wrap(executorService);
        ExecutorService pinnedSvc = KernelHound.wrap(executorService, 1L);
        ThreadFactory wrappedFactory = KernelHound.wrapThreadFactory(threadFactory);
        ThreadFactory pinnedFactory = KernelHound.wrapThreadFactory(threadFactory, 1L);
        Runnable wrappedRunnable = KernelHound.wrapRunnable(runnable);
        Runnable pinnedRunnable = KernelHound.wrapRunnable(runnable, 1L);
        Callable<String> wrappedCallable = KernelHound.wrapCallable(callable);
        Callable<String> pinnedCallable = KernelHound.wrapCallable(callable, 1L);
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
        String controlRes = KernelHound.withBarrierControl(connectBarrier, control -> {
            control.awaitParties(Duration.ofMillis(100));
            return control.getArrivedCount() + ":" + control.isReleased() + ":" + control.release().size();
        });
        KernelHound.withBarrierControlVoid(connectBarrier, control -> {
            control.awaitParties();
            control.release();
        });
        dev.mazewall.kernelhound.api.ViolationRule orphanRule = dev.mazewall.kernelhound.api.ViolationRule.ORPHANED_SUBPROCESS;
        dev.mazewall.kernelhound.api.ViolationRule handleRule = dev.mazewall.kernelhound.api.ViolationRule.UNCLOSED_PORTAL_HANDLE;
        return descSpec.getForbidOrphanedSubprocesses()
                && portMatcher != null
                && controlRes != null
                && orphanRule != handleRule;
    }
}
