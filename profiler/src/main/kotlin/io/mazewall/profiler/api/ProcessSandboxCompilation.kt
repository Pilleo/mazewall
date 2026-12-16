@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.profiler.compiler.SubprocessSpecCompiler
import org.jetbrains.annotations.ApiStatus
import java.util.Objects

/**
 * Compiled [ProcessSandboxSpec] derived from a subprocess SBoB, plus non-fatal advisory [warnings].
 */
@ApiStatus.Experimental
@MazewallExperimental
public class ProcessSandboxCompilation internal constructor(
    public val spec: ProcessSandboxSpec,
    warnings: List<String>,
) {
    public val warnings: List<String> = java.util.List.copyOf(warnings)

    /** Renders a deterministic, copy-pasteable `MazewallProcess.builder(...)` Kotlin snippet with redacted env values. */
    public fun toDsl(): String = SubprocessSpecCompiler.renderDsl(spec)

    override fun equals(other: Any?): Boolean =
        this === other ||
            (other is ProcessSandboxCompilation && spec == other.spec && warnings == other.warnings)

    override fun hashCode(): Int = Objects.hash(spec, warnings)

    override fun toString(): String = "ProcessSandboxCompilation(spec=$spec, warnings=$warnings)"
}
