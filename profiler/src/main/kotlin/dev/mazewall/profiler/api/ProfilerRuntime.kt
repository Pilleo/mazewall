package dev.mazewall.profiler.api

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.profiler.internal.ProfilerBypassPaths
import dev.mazewall.profiler.internal.ProfilerDaemonManager
import dev.mazewall.profiler.internal.ProfilerRetentionLimits
import dev.mazewall.profiler.internal.engine.ProfilerInstallerInterface
import dev.mazewall.profiler.internal.engine.RealProfilerInstaller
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
            dev.mazewall.profiler.internal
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
