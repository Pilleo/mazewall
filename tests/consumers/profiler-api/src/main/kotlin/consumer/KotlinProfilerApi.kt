package consumer

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.BridgeAssertionError
import dev.mazewall.kernelhound.api.ContentionBudgetResult
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.IoBoundaryHandle
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.sbob.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.sbob.api.SbobKernelHound
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.sbob.schema.JvmEffect
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadFactory

internal fun candidate(result: ProfilingResult<*>): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> =
    result.toPolicy()

internal fun observedSyscalls(result: ProfilingResult<*>): Set<Syscall> = result.behavior.syscalls

internal fun classifyAssertionError(error: ProfilerAssertionError): String =
    when (error) {
        is SbobAssertionError -> "sbob"
        is MazewallAssertionError -> "mazewall"
        is BarrierTimeoutException -> "barrier-timeout"
        is FaultNotTriggeredException -> "fault-not-triggered"
        is BridgeAssertionError -> "bridge"
    }

@OptIn(MazewallExperimental::class)
internal fun describeSbobEscape(escape: SbobEscapeAssertionError): String =
    "sbob-escape:${escape.report.outOfModelEscapes.size}"

@OptIn(MazewallExperimental::class)
internal fun probeSbobSpec(): IoBoundarySpec =
    SbobKernelHound.specFromAllowedEffects(setOf(JvmEffect.JVM_EFFECT_FS_READ)) { builder ->
        builder
            .scopeName("consumer-sbob")
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
    }

internal fun probeIoBoundaryAndNonBlocking(): Boolean {
    val ioSpec =
        IoBoundarySpec
            .builder()
            .scopeName("consumer-io")
            .maxActiveDbSockets(2)
            .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf("/opt/config", "/var/cache/ro")))
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    KernelHound.assertIoBoundary(ioSpec) {}
    KernelHound.beginIoBoundary(ioSpec).use { handle: IoBoundaryHandle ->
        if (handle.scopeId > 0L && !handle.isSkipped) {
            handle.end()
        } else {
            handle.abort()
        }
    }
    KernelHound
        .beginIoBoundary { builder ->
            builder
                .scopeName("consumer-io-configured")
                .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf("/opt/data")))
                .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
        }.use(IoBoundaryHandle::abort)
    KernelHound.resetToIdle()
    val ioValue: String? = KernelHound.assertIoBoundaryValue(ioSpec) { "ok" }

    val nbSpec =
        NonBlockingSpec
            .builder()
            .scopeName("consumer-nb")
            .includeUnboundMatchingThreads(true)
            .allowBlockingCallsInside(String::class.java, "toString")
            .allowBlockingCallsInside("consumer.KotlinProfilerApi", "probeIoBoundaryAndNonBlocking")
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    KernelHound.assertNonBlockingThreads(nbSpec) {}
    val nbValue: String? = KernelHound.assertNonBlockingThreadsValue(nbSpec) { "ok" }
    return ioValue == nbValue
}

internal fun probeBarrierAndFault(): Boolean {
    val barrier =
        SyscallBarrier
            .builder()
            .parties(2)
            .timeout(Duration.ofSeconds(1))
            .matcher(
                SyscallMatcher.on(
                    SyscallTarget.SocketWrite(5432),
                    StackFrameFilter.Matching.of("consumer.KotlinProfilerApi", "probeBarrierAndFault"),
                ),
            ).build()
    val barrierValue: String? = KernelHound.withBarrierValue(barrier) { "ok" }
    KernelHound.withBarrier(barrier) {}

    val fileFault =
        SyscallFault
            .builder()
            .matcher(
                SyscallMatcher.on(
                    SyscallTarget.FileWrite(),
                    StackFrameFilter.Matching.of("consumer.KotlinProfilerApi", "probeBarrierAndFault"),
                ),
            ).errno(FaultErrno.Standard.ENOSPC)
            .skipOccurrences(1)
            .maxInjections(1)
            .requireMatched(true)
            .includeUnboundThreads(true)
            .ignoreJvmAndClasspathReads(true)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val rawFault =
        SyscallFault
            .builder()
            .matcher(
                SyscallMatcher.on(
                    SyscallTarget.Open(),
                    StackFrameFilter.Matching.of("consumer.KotlinProfilerApi"),
                ),
            ).errno(FaultErrno.Raw(FaultErrno.Standard.EMFILE.code))
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val parsedErrno = FaultErrno.of(FaultErrno.Standard.ENOSPC.code)
    val openFault =
        SyscallFault
            .builder()
            .matcher(
                SyscallMatcher.on(
                    SyscallTarget.Open(),
                    StackFrameFilter.Matching.of("consumer.KotlinProfilerApi"),
                ),
            ).errno(parsedErrno)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val result: FaultInjectionResult<String>? = KernelHound.withFaultValue(fileFault) { "ok" }
    val destructured = result?.let { (value, injected) -> value.isNotEmpty() && injected.isNotEmpty() } ?: false
    val rawArrivals: List<FaultInjectionArrival>? = KernelHound.withFault(rawFault) {}
    val arrivals: List<FaultInjectionArrival>? = KernelHound.withFault(openFault) {}
    return barrierValue != null && result != null && destructured && rawArrivals != null && arrivals != null
}

internal fun describeFaultMiss(error: FaultNotTriggeredException): String =
    "${error.skippedOccurrences}:${error.staleDrops}"

internal fun probeContentionAndWrappers(
    executor: Executor,
    executorService: ExecutorService,
    threadFactory: ThreadFactory,
    runnable: Runnable,
    callable: Callable<String>,
): Boolean {
    val spec =
        ContentionBudgetSpec
            .builder()
            .scopeName("consumer-contention")
            .workers(2)
            .warmupIterations(1)
            .measuredIterations(1)
            .maxFutexWaits(2L)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val r1: ContentionBudgetResult? = KernelHound.assertContentionBudget(spec) { _ -> }
    val wrappedExec: Executor = KernelHound.wrap(executor)
    val pinnedExec: Executor = KernelHound.wrap(executor, 1L)
    val wrappedSvc: ExecutorService = KernelHound.wrap(executorService)
    val pinnedSvc: ExecutorService = KernelHound.wrap(executorService, 1L)
    val wrappedFactory: ThreadFactory = KernelHound.wrapThreadFactory(threadFactory)
    val pinnedFactory: ThreadFactory = KernelHound.wrapThreadFactory(threadFactory, 1L)
    val wrappedRunnable: Runnable = KernelHound.wrapRunnable(runnable)
    val pinnedRunnable: Runnable = KernelHound.wrapRunnable(runnable, 1L)
    val wrappedCallable: Callable<String> = KernelHound.wrapCallable(callable)
    val pinnedCallable: Callable<String> = KernelHound.wrapCallable(callable, 1L)
    return r1 == null &&
        wrappedExec !== pinnedExec &&
        wrappedSvc !== pinnedSvc &&
        wrappedFactory !== pinnedFactory &&
        wrappedRunnable !== pinnedRunnable &&
        wrappedCallable !== pinnedCallable
}

internal fun probeWave5TestingApis(): Boolean {
    val descSpec =
        IoBoundarySpec
            .builder()
            .scopeName("consumer-wave5")
            .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true, ignoreSystemRuntimeReads = true))
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val connectBarrier =
        SyscallBarrier
            .builder()
            .parties(1)
            .timeout(Duration.ofSeconds(1))
            .matcher(
                SyscallMatcher.on(
                    SyscallTarget.Connect(5432),
                    StackFrameFilter.Matching.of("consumer.KotlinProfilerApi", "probeWave5TestingApis"),
                ),
            ).onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val portMatcher = SyscallMatcher.on(SyscallTarget.Connect(5432))
    val controlRes: String? =
        KernelHound.withBarrierControlValue(connectBarrier) { control ->
            val waited = control.awaitParties(Duration.ofMillis(100))
            "${waited.size}:${control.arrivedCount}:${control.isReleased}:${control.release().size}"
        }
    var voidControlOk = false
    KernelHound.withBarrierControl(connectBarrier) { control ->
        val waited = control.awaitParties()
        val released = control.release()
        voidControlOk = control.isReleased && waited.size == released.size
    }
    val orphanRule = dev.mazewall.kernelhound.api.ViolationRule.ORPHANED_SUBPROCESS
    val handleRule = dev.mazewall.kernelhound.api.ViolationRule.UNCLOSED_PORTAL_HANDLE
    return (descSpec.descendantPolicy as DescendantPolicy.InspectDescendants).forbidOrphanedSubprocesses &&
        portMatcher != connectBarrier.matcher &&
        controlRes != null &&
        voidControlOk &&
        orphanRule != handleRule
}
