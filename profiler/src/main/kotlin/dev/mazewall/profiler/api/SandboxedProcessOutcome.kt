@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.util.Objects

/**
 * Immutable execution summary of a profiled subprocess run returned inside
 * [ProfilingResult.value] by [MazewallProfiler.profileProcess].
 */
@ApiStatus.Experimental
@MazewallExperimental
public class SandboxedProcessOutcome internal constructor(
    public val exitCode: Int?,
    public val timedOut: Boolean,
    stdout: ByteArray,
    stderr: ByteArray,
    public val stdoutTruncated: Boolean,
    public val stderrTruncated: Boolean,
) {
    private val stdoutStorage: ByteArray = stdout.copyOf()
    private val stderrStorage: ByteArray = stderr.copyOf()

    public val stdout: ByteArray
        get() = stdoutStorage.copyOf()

    public val stderr: ByteArray
        get() = stderrStorage.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SandboxedProcessOutcome &&
                    exitCode == other.exitCode &&
                    timedOut == other.timedOut &&
                    stdoutStorage.contentEquals(other.stdoutStorage) &&
                    stderrStorage.contentEquals(other.stderrStorage) &&
                    stdoutTruncated == other.stdoutTruncated &&
                    stderrTruncated == other.stderrTruncated
                )

    override fun hashCode(): Int {
        var result = Objects.hash(exitCode, timedOut, stdoutTruncated, stderrTruncated)
        result = 31 * result + stdoutStorage.contentHashCode()
        result = 31 * result + stderrStorage.contentHashCode()
        return result
    }

    override fun toString(): String =
        "SandboxedProcessOutcome(" +
            "exitCode=${exitCode ?: "none"}, " +
            "timedOut=$timedOut, " +
            "stdout=${stdoutStorage.size} bytes, " +
            "stderr=${stderrStorage.size} bytes, " +
            "stdoutTruncated=$stdoutTruncated, " +
            "stderrTruncated=$stderrTruncated)"
}
