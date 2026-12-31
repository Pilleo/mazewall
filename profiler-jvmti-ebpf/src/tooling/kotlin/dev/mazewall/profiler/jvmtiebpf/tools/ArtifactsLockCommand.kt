@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf.tools

import java.io.PrintStream
import dev.mazewall.profiler.api.ArtifactsLockCommand as ProfilerArtifactsLockCommand

internal object ArtifactsLockCommand {
    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
    ): Int = ProfilerArtifactsLockCommand.execute(args, stdout)
}
