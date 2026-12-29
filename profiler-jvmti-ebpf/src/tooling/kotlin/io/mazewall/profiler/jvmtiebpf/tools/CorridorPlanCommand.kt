@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import java.io.PrintStream
import io.mazewall.profiler.api.CorridorPlanCommand as ProfilerCorridorPlanCommand

internal object CorridorPlanCommand {
    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int = ProfilerCorridorPlanCommand.execute(args, stdout, stderr)
}
