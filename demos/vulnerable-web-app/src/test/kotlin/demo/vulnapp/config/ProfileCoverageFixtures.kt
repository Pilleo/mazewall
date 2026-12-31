package demo.vulnapp.config

import dev.mazewall.profiler.api.EbpfLoad
import dev.mazewall.profiler.api.ProfileEnvironment
import dev.mazewall.profiler.api.ProfileStrategy
import dev.mazewall.profiler.api.ProfilingCoverage
import dev.mazewall.profiler.api.StackAttribution

internal fun collectorCoverage(droppedEvents: Int = 0): ProfilingCoverage =
    ProfilingCoverage.infer(
        strategy = ProfileStrategy.USER_NOTIF,
        strategyReason = "test collector",
        processWide = false,
        stacks = StackAttribution.SKIPPED,
        droppedEvents = droppedEvents,
        drainComplete = true,
        environment = ProfileEnvironment("fixture", EbpfLoad.Denied("fixture")),
    )
