package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.ProfilingResult

internal interface UserNotifRunner {
    fun <T> profile(
        processWide: Boolean,
        captureStackTraces: Boolean,
        block: () -> T,
    ): ProfilingResult<T>
}
