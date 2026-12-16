@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

/**
 * Controls how `io_uring` syscalls (`io_uring_setup`, `io_uring_enter`, `io_uring_register`) are
 * handled while profiling a subprocess under [ProfileStrategy.SUBPROCESS_USER_NOTIF].
 *
 * - [DENY] (default): Fails closed with `-EPERM` so workloads fall back to observable POSIX syscalls.
 * - [ALLOW]: Permits `io_uring` execution while marking [ProfilingCoverage.ioUring] as [IoUringVisibility.BLIND]
 *   and decertifying completeness (`complete = false`) whenever `io_uring` syscalls are used.
 */
@ApiStatus.Experimental
@MazewallExperimental
public enum class SubprocessIoUringMode {
    DENY,
    ALLOW,
}
