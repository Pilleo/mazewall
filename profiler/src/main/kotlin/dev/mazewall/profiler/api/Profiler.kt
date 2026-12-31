package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.Uncompiled
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.atomic.AtomicReference

/**
 * Internal USER_NOTIF (Tier S) session installer and daemon client. Application callers use [MazewallProfiler].
 *
 * Traps system calls and notifies a background daemon,
 * which resolves arguments (like paths) using `process_vm_readv` before allowing the syscall to continue.
 *
 * ### ⚠️ Security Warning & TOCTOU Limitations:
 * USER_NOTIF-based profiling is inherently subject to **Time-of-Check to Time-of-Use (TOCTOU)** security races
 * when resolving pointer-based system call arguments (such as file paths). A malicious or concurrent thread in the
 * target process can overwrite the path string memory after the profiler daemon reads it via `process_vm_readv`
 * but before the kernel actually dereferences and executes the system call.
 *
 * For robust, race-free, and kernel-enforced filesystem containment, **Landlock LSM** is the preferred and recommended
 * mechanism, as it evaluates and enforces path-based restrictions directly in the kernel space at the inode level,
 * making it completely immune to pointer-dereferencing TOCTOU attacks.
 */
internal object Profiler {
    internal typealias ProfilerExecutorWrapper = ProfiledExecutor

    private val defaultService = AtomicReference<ProfilerService>()

    private fun service(): ProfilerService {
        defaultService.get()?.let { return it }
        val created = ProfilerService(ProfilerRuntime.default())
        return if (defaultService.compareAndSet(null, created)) created else defaultService.get()
    }

    /** Profiles [block] on a dedicated platform thread. */
    fun <T> profile(
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
        block: () -> T,
    ): ProfilingResult<T> = service().profile(processWide, captureStackTraces, block)

    /** Benchmark-only bounded execution path; ordinary callers retain [profile]'s default limits. */
    fun <T> profileForDiagnostics(
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
        limits: ProfilerExecutionLimits,
        block: () -> T,
    ): ProfilingResult<T> = service().profile(processWide, captureStackTraces, limits, block)

    /** Java-friendly overload for profiling a [Callable]. */
    @Throws(Exception::class)
    fun <T> profile(
        callable: Callable<T>,
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
    ): ProfilingResult<T> = profile(processWide, captureStackTraces) { callable.call() }

    /** Java-friendly overload for profiling a [Runnable]. */
    fun profile(
        runnable: Runnable,
        processWide: Boolean = false,
        captureStackTraces: Boolean = true,
    ): ProfilingResult<Unit> = profile(processWide, captureStackTraces) { runnable.run() }

    fun wrap(
        delegate: ExecutorService,
        vararg policies: Policy<*, Uncompiled>,
    ): ProfiledExecutor = wrap(delegate, true, *policies)

    fun wrap(
        delegate: ExecutorService,
        captureStackTraces: Boolean,
        vararg policies: Policy<*, Uncompiled>,
    ): ProfiledExecutor = service().wrap(delegate, captureStackTraces, *policies)

    /**
     * Drains the default service's active sessions into pass-through mode.
     * The daemon stays alive to continue notifications from threads with permanent filters.
     * Subsequent profile/wrap calls may create new sessions.
     */
    fun shutdown() {
        defaultService.get()?.shutdown()
    }

    fun stopDaemonForTest() {
        defaultService.get()?.let { service ->
            service.shutdown()
            service.stopDaemonForTest()
        }
    }
}
