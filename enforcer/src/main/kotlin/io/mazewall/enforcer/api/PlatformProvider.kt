package io.mazewall.enforcer.api

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.platform.engine.LinuxNative.SyscallHandledState
import io.mazewall.platform.engine.LinuxNative.SyscallResult
import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Interface for retrieving platform-specific diagnostics and capabilities.
 * Abstracting this allows for deterministic unit testing of fallback and diagnostic logic.
 */
@MazewallInternal
public interface PlatformProvider {
    /** Returns the OS name (e.g., "Linux"). */
    public fun getOsName(): String

    /** Returns the OS version. */
    public fun getOsVersion(): String

    /** Returns the OS architecture (e.g., "amd64"). */
    public fun getOsArch(): String

    /** Returns true if the kernel supports Seccomp (PR_GET_SECCOMP doesn't fail). */
    public fun hasKernelSeccompSupport(): Boolean

    /** Returns the current Seccomp mode of the process. */
    public fun getSeccompMode(): SeccompMode

    /**
     * Performs a bogus Seccomp call to verify that the kernel actively enforces filters.
     * Should return EINVAL (22) if healthy.
     */
    public fun checkSeccompSanity(): SyscallResult<Long, SyscallHandledState.Unhandled>

    /** Returns true if the PR_SET_NO_NEW_PRIVS bit is set for the current process. */
    public fun isNoNewPrivsEnabled(): Boolean

    /** Returns the current Yama ptrace_scope status. */
    public fun getYamaPtraceScope(): YamaPtraceScope

    /** Returns the supported Landlock ABI version, or 0 if unsupported. */
    public fun getLandlockAbiVersion(): Int

    /**
     * Returns the typed Landlock capability probe result.
     *
     * The default preserves compatibility with providers that implement only [getLandlockAbiVersion].
     */
    public fun getLandlockCapability(): KernelCapability<Int> =
        getLandlockAbiVersion()
            .takeIf { it >= 1 }
            ?.let { KernelCapability.Available(it) }
            ?: KernelCapability.Unsupported

    /**
     * Probes for Seccomp TSYNC support (process-wide synchronization).
     * Should return true if the kernel recognizes SECCOMP_FILTER_FLAG_TSYNC.
     */
    public fun probeSeccompTsync(): Boolean

    /**
     * Probes for Seccomp USER_NOTIF support (Tier S profiling).
     * Should return true if the kernel recognizes SECCOMP_FILTER_FLAG_NEW_LISTENER.
     */
    public fun probeSeccompUserNotif(): Boolean

    /**
     * Probes for Intel CET Shadow Stack support.
     * Should return true if the CPU and kernel support Intel CET.
     */
    public fun probeCetSupported(): Boolean

    /** Returns true if the process appears to be running inside a container (Docker/K8s/Podman). */
    public fun isContainer(): Boolean
}
