package consumer

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.ContentionBudgetResult
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.IoBoundaryHandle
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelFaultErrno
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SbobAssertionError
import dev.mazewall.kernelhound.api.SbobEscapeAssertionError
import dev.mazewall.kernelhound.api.SbobKernelHound
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.api.KernelHound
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
            .allowFileBackedMmap(false)
            .allowReadOnlyPathPrefixes("/opt/config", "/var/cache/ro")
            .allowReadOnlyPathPrefixes(listOf("/opt/config"))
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
                .allowReadOnlyPathPrefixes("/opt/data")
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
        SyscallBarrier.create(
            parties = 2,
            timeout = Duration.ofSeconds(1),
            matcher = SyscallMatchers.socketWriteFromStack(5432, "consumer.KotlinProfilerApi", "probeBarrierAndFault"),
        )
    val barrierValue: String? = KernelHound.withBarrier(barrier) { "ok" }
    KernelHound.withBarrierVoid(barrier) {}

    val fileFault =
        SyscallFault
            .builder()
            .matcher(SyscallMatchers.fileWriteFromStack("consumer.KotlinProfilerApi", "probeBarrierAndFault"))
            .errno(KernelFaultErrno.ENOSPC)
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
            .matcher(SyscallMatchers.openFromStack("consumer.KotlinProfilerApi"))
            .rawPositiveErrno(KernelFaultErrno.EMFILE.errno)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val parsedErrno = KernelFaultErrno.fromErrno(KernelFaultErrno.ENOSPC.errno) ?: KernelFaultErrno.EMFILE
    val openFault =
        SyscallFault.create(
            matcher = SyscallMatchers.openFromStack("consumer.KotlinProfilerApi"),
            errno = parsedErrno,
            onUnsupportedPlatform = OnUnsupportedPlatform.SKIP_ALWAYS,
        )
    val result: FaultInjectionResult<String>? = KernelHound.withFault(fileFault) { "ok" }
    val destructured = result?.let { (value, injected) -> value.isNotEmpty() && injected.isNotEmpty() } ?: false
    val rawArrivals: List<FaultInjectionArrival>? = KernelHound.withFaultVoid(rawFault) {}
    val arrivals: List<FaultInjectionArrival>? = KernelHound.withFaultVoid(openFault) {}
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
    val r2: ContentionBudgetResult? =
        KernelHound.assertContentionBudget(
            workers = 2,
            warmupIterations = 1,
            measuredIterations = 1,
            maxFutexWaits = 2L,
            onUnsupportedPlatform = OnUnsupportedPlatform.SKIP_ALWAYS,
        ) { _ -> }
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
    return r1 == r2 &&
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
            .inspectDescendantProcesses(enabled = true, ignoreSystemRuntimeReads = true)
            .forbidOrphanedSubprocesses(true)
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val connectBarrier =
        SyscallBarrier
            .builder()
            .parties(1)
            .timeout(Duration.ofSeconds(1))
            .matcher(SyscallMatchers.connectFromStack("consumer.KotlinProfilerApi", "probeWave5TestingApis", 5432))
            .onUnsupportedPlatform(OnUnsupportedPlatform.SKIP_ALWAYS)
            .build()
    val portMatcher = SyscallMatchers.connectToPort(5432)
    val controlRes: String? =
        KernelHound.withBarrierControl(connectBarrier) { control ->
            val waited = control.awaitParties(Duration.ofMillis(100))
            "${waited.size}:${control.arrivedCount}:${control.isReleased}:${control.release().size}"
        }
    var voidControlOk = false
    KernelHound.withBarrierControlVoid(connectBarrier) { control ->
        val waited = control.awaitParties()
        val released = control.release()
        voidControlOk = control.isReleased && waited.size == released.size
    }
    val orphanRule = dev.mazewall.kernelhound.api.ViolationRule.ORPHANED_SUBPROCESS
    val handleRule = dev.mazewall.kernelhound.api.ViolationRule.UNCLOSED_PORTAL_HANDLE
    return descSpec.forbidOrphanedSubprocesses &&
        portMatcher != connectBarrier.matcher &&
        controlRes != null &&
        voidControlOk &&
        orphanRule != handleRule
}
