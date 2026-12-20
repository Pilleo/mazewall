package io.mazewall.profiler.internal

import io.mazewall.profiler.api.ProfilingResult

internal interface UserNotifRunner {
    fun <T> profile(
        processWide: Boolean,
        captureStackTraces: Boolean,
        block: () -> T,
    ): ProfilingResult<T>
}
