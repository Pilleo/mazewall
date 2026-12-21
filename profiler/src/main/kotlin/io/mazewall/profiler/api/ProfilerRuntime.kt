package io.mazewall.profiler.api

import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.internal.ProfilerBypassPaths
import io.mazewall.profiler.internal.ProfilerDaemonManager
import io.mazewall.profiler.internal.ProfilerRetentionLimits
import io.mazewall.profiler.internal.engine.ProfilerInstallerInterface
import io.mazewall.profiler.internal.engine.RealProfilerInstaller
import java.lang.management.ManagementFactory
import java.nio.file.Path

/** Dependencies captured by one profiling session rather than read from mutable globals mid-run. */
internal data class ProfilerRuntime(
    val daemonManager: () -> ProfilerDaemonManager,
    val installer: ProfilerInstallerInterface,
    val tid: () -> Tid,
    val native: NativeEngine = LinuxNative.snapshot(),
    val environment: () -> ProfileEnvironment = {
        ProfileEnvironment(
            io.mazewall.profiler.internal
            .readKernelRelease(),
            EbpfCapability.probe(),
        )
    },
    val jvmInputArguments: () -> List<String> = {
        ManagementFactory.getRuntimeMXBean().inputArguments
    },
    val loaderBypassRoots: () -> List<Path> = {
        ProfilerBypassPaths.safePaths
    },
    val retentionLimits: ProfilerRetentionLimits = ProfilerRetentionLimits.DEFAULT,
) {
    companion object {
        fun default(): ProfilerRuntime {
            val native = LinuxNative.snapshot()
            val manager = ProfilerDaemonManager(native)
            return ProfilerRuntime({ manager }, RealProfilerInstaller(native), { native.process.gettid() }, native)
        }
    }
}
