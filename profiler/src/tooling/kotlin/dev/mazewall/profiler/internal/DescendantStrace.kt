package dev.mazewall.profiler.internal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.EbpfCapability
import dev.mazewall.profiler.api.ProfileCollectorKind
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.StackAttribution
import dev.mazewall.profiler.api.TraceableWorkload
import dev.mazewall.profiler.collector.StraceCollector
import dev.mazewall.profiler.compiler.BobCompiler

/**
 * Lab/floor path: descendant `strace -f` of a fresh JVM.
 * Not operator API. Application profiling uses [dev.mazewall.profiler.api.MazewallProfiler.profile].
 */
internal object DescendantStrace {
    fun profile(workloadClass: Class<out TraceableWorkload>): ProfilingResult<Unit> {
        val collector = StraceCollector(workloadClass = workloadClass)
        collector.start()
        val drain = collector.retireAfter { it.drain() }
        val bob = BobCompiler.compileObservations(drain.observations, allowIncompleteOpenFlags = true)
        val coverage = ProfilingCoverage.infer(
            collectorKind = ProfileCollectorKind.STRACE,
            strategyReason = "internal descendant strace (JVM floor / USER_NOTIF-unavailable lab)",
            processWide = true,
            observations = drain.observations,
            stacks = StackAttribution.SKIPPED,
            droppedEvents = drain.droppedEvents,
            drainComplete = drain.drainComplete,
            environment = ProfileEnvironment(
                kernelRelease = readKernelRelease(),
                ebpfLoad = EbpfCapability.probe(),
            ),
        )
        return ProfilingResult(Unit, bob, emptyMap(), coverage)
    }

    fun compile(workloadClass: Class<out TraceableWorkload>): BillOfBehavior = profile(workloadClass).behavior
}
