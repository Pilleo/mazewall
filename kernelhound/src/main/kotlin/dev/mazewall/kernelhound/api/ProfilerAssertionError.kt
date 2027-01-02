package dev.mazewall.kernelhound.api

// @ref: docs/architecture/proposal-testing-profiler.md

/** Common sealed base for assertion failures raised by Mazewall profilers. */
public sealed class ProfilerAssertionError(
    message: String? = null,
    cause: Throwable? = null,
) : AssertionError(message, cause)

/** Open base for assertion failures raised by companion bridge modules (such as `:kernelhound-sbob`). */
public open class BridgeAssertionError(
    message: String? = null,
    cause: Throwable? = null,
) : ProfilerAssertionError(message, cause)
