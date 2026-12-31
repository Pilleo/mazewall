package dev.mazewall.profiler.collector

import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.IncompleteProfileException
import dev.mazewall.profiler.api.IoUringVisibility
import dev.mazewall.profiler.api.ObservationSource
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.StackAttribution
import java.nio.file.Files
import java.nio.file.Path

/**
 * eBPF collector.
 *
 * Live attach is not implemented (would need a privileged sidecar). A recorded
 * event log captured on a rootful host can be compiled anywhere.
 */
internal class EbpfCollector(
    private val load: EbpfLoad,
    private val recordedLog: Path? = null,
    private val liveAttach: Boolean = false,
) : ProfileCollector {
    override val source: ObservationSource = ObservationSource.EBPF
    private var started = false

    override fun start() {
        val failureMessage =
            when {
                liveAttach -> "live eBPF attach is not implemented; capture a recorded log on a rootful host"
                recordedLog == null -> "no recorded eBPF event log; refuse to pretend io_uring was observed"
                !Files.isRegularFile(recordedLog) -> "eBPF event log is not a file: $recordedLog"
                else -> null
            }
        if (failureMessage != null) throw fail(failureMessage)
        started = true
    }

    override fun drain(): CollectorDrain {
        check(started) { "EbpfCollector.start() was not called" }
        val log = requireNotNull(recordedLog) { "EbpfCollector requires a recorded event log" }
        val parsed = EbpfEventParser.parse(Files.readString(log))
        val ioUring = if (parsed.observations.any { it is dev.mazewall.profiler.api.ProfileObservation.IoUring }) {
            IoUringVisibility.OBSERVED
        } else {
            IoUringVisibility.UNSEEN
        }
        return CollectorDrain(
            parsed.observations,
            droppedEvents = parsed.droppedLines,
            drainComplete = true,
            ioUring = ioUring,
        )
    }

    override fun retire() {
        started = false
    }

    private fun fail(message: String): IncompleteProfileException {
        val coverage = ProfilingCoverage.infer(
            strategy = ProfileStrategy.EBPF,
            strategyReason = message,
            processWide = true,
            observations = emptyList(),
            stacks = StackAttribution.SKIPPED,
            droppedEvents = 0,
            drainComplete = false,
            environment = ProfileEnvironment("unknown", load),
        )
        return IncompleteProfileException(coverage, message)
    }
}
