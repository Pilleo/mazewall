@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import java.io.PrintStream
import io.mazewall.profiler.api.CorridorSealCommand as ProfilerCorridorSealCommand

internal object CorridorSealCommand {
    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int = ProfilerCorridorSealCommand.execute(args, stdout, stderr)
}
