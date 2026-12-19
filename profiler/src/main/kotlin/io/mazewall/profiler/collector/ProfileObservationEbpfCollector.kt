package io.mazewall.profiler.collector

import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.ObservedSyscall
import io.mazewall.profiler.api.ProfileObservation

/** Converts live Tier E records into strategy-neutral profile observations. */
internal class ProfileObservationEbpfCollector(
    private val arch: Arch = Arch.current(),
) : ProfileCollector {
    override val source: ObservationSource = ObservationSource.EBPF
    private val observations = mutableListOf<ProfileObservation.Syscall>()
    private var droppedEvents: Int = 0
    private var drainComplete = true
    private val lock = Any()

    public fun onEvent(
        tgid: Int,
        tid: Int,
        syscallNr: Int,
        contextId: Long,
        ktimeNs: Long,
    ) {
        synchronized(lock) {
            val syscall = syscallFor(arch, syscallNr)
            observations += ProfileObservation.Syscall(
                correlation = ObservationCorrelation(tgid, Tid(tid), ktimeNs),
                source = ObservationSource.EBPF,
                name = when (syscall) {
                    is ObservedSyscall.Known -> syscall.syscall.name
                    is ObservedSyscall.Unknown -> "SYSCALL_$syscallNr"
                },
                contextId = contextId,
            )
        }
    }

    public fun onDrop() {
        synchronized(lock) {
            droppedEvents++
            drainComplete = false
        }
    }

    override fun start() = Unit

    override fun drain(): CollectorDrain =
        synchronized(lock) {
        CollectorDrain(java.util.List.copyOf(observations), droppedEvents, drainComplete)
    }

    override fun close() {
        synchronized(lock) {
            observations.clear()
            droppedEvents = 0
            drainComplete = true
        }
    }

    public companion object {
        public fun syscallFor(
            arch: Arch,
            nr: Int,
        ): ObservedSyscall = Syscall.fromNumber(arch, nr)?.let(ObservedSyscall::Known) ?: ObservedSyscall.Unknown("syscall:$nr")

        public fun syscallName(nr: Int): String =
            when (val syscall = syscallFor(Arch.current(), nr)) {
                is ObservedSyscall.Known -> syscall.syscall.name
                is ObservedSyscall.Unknown -> "SYSCALL_$nr"
            }
    }
}
