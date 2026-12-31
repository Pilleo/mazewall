package dev.mazewall.profiler.internal.engine


import dev.mazewall.profiler.api.TraceEvent

import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import dev.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter

/**
 * Internal orchestrator for installing profiling filters and initializing the listener.
 */
internal object ProfilerInstaller {
    fun installProfilingFilterForThread(
        context: ProfilerInstallationContext,
        socketPath: String,
        policy: PolicyDefinition<*>,
        accumulatedLogs: MutableList<TraceEvent>,
        stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
        pathCache: MutableMap<String, Long>,
        processWide: Boolean = false,
        connectWithRetry: ((String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>)? = null,
        installationGate: SeccompInstallationGate = SeccompInstallationGate.Direct,
        startTraceListener: (
            FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            MutableList<TraceEvent>,
            MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
            MutableMap<String, Long>,
            ListenerStartupReporter,
        ) -> Unit,
    ) {
        val session = ProfilerInstallerSession(
            socketPath, policy, accumulatedLogs, stackTracesMap, pathCache,
            connectWithRetry, startTraceListener, processWide, context,
        )
        session.install(installationGate)
    }
}

/** Captured once by the installer; the session retains its own native engine and close check. */
internal data class ProfilerInstallationContext(
    val native: NativeEngine,
    val userNotifSupported: Boolean,
    val onFilterApplied: () -> Unit = {},
)

internal class ProfilerInstallerSession(
    private val socketPath: String,
    private val policy: PolicyDefinition<*>,
    private val accumulatedLogs: MutableList<TraceEvent>,
    private val stackTracesMap: MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
    private val pathCache: MutableMap<String, Long>,
    private val connectWithRetry: ((String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>)?,
    private val startTraceListener: (
        FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        MutableList<TraceEvent>,
        MutableMap<TraceEvent, MutableList<Array<StackTraceElement>>>?,
        MutableMap<String, Long>,
        ListenerStartupReporter
    ) -> Unit,
    private val processWide: Boolean = false,
    private val context: ProfilerInstallationContext,
) {

    fun install() = install(SeccompInstallationGate.Direct)

    fun install(installationGate: SeccompInstallationGate) {
        val arch = Arch.current()
        val filter = BpfFilter.build(arch, policy, profilingMode = true)

        SupervisorSeccompNotifInstaller.installOwnedWithStartup(
            native = context.native,
            userNotifSupported = context.userNotifSupported,
            socketPath = socketPath,
            filter = filter,
            processWide = processWide,
            connectWithRetry = connectWithRetry,
            onFilterApplied = context.onFilterApplied,
            installationGate = installationGate,
            onUnsupportedUserNotif = { msg -> throw UnsupportedKernelFeatureException(msg) },
        ) { socket, reportStartup ->
            startTraceListener(socket, accumulatedLogs, stackTracesMap, pathCache, reportStartup)
        }
    }
}
