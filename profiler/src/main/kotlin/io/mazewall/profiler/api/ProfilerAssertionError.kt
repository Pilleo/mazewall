package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/** Common sealed base for assertion failures raised by Mazewall profilers. */
@MazewallExperimental
@ApiStatus.Experimental
public sealed class ProfilerAssertionError(
    message: String? = null,
    cause: Throwable? = null,
) : AssertionError(message, cause)
