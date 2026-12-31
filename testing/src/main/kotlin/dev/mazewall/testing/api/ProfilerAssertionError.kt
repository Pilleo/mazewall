package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/** Common sealed base for assertion failures raised by Mazewall profilers. */
@MazewallExperimental
@ApiStatus.Experimental
public sealed class ProfilerAssertionError(
    message: String? = null,
    cause: Throwable? = null,
) : AssertionError(message, cause)

/** Assertion failure raised when live kernel observations escape or fail coverage against a static SBoB manifest. */
@MazewallExperimental
@ApiStatus.Experimental
public class SbobEscapeAssertionError(
    message: String,
    public val report: SinkSiteReconciliationReport,
) : ProfilerAssertionError(message)
