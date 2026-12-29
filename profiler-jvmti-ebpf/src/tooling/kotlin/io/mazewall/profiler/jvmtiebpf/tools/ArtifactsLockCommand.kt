@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import java.io.PrintStream
import io.mazewall.profiler.api.ArtifactsLockCommand as ProfilerArtifactsLockCommand

internal object ArtifactsLockCommand {
    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
    ): Int = ProfilerArtifactsLockCommand.execute(args, stdout)
}
