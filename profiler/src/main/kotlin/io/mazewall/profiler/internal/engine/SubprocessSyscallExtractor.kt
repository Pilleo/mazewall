@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.ExecArgvResolution
import io.mazewall.profiler.api.ObservationCorrelation
import io.mazewall.profiler.api.ObservationSource
import io.mazewall.profiler.api.OpenFlagsEvidence
import io.mazewall.profiler.api.PathResolution
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.compiler.ClassifiedEndpoint
import io.mazewall.profiler.compiler.EndpointClassifier
import io.mazewall.profiler.compiler.ObservedBindKind
import io.mazewall.profiler.internal.decoder.ConnectResolution
import io.mazewall.profiler.internal.decoder.OpenHowFlagDecoder

internal class SubprocessSyscallExtractor(
    private val engine: NativeEngine,
    private val memoryReader: ProfilerMemoryReader,
    private val resolver: SyscallPathResolver,
    private val connectResolver: ConnectAddressResolver,
    private val socketKindOverride: ((Tid, Int, Long, FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>) -> SocketKind)?,
    private val warnings: MutableSet<String>,
    private val onUninspectableOpenFlags: () -> Unit,
) {
    private var sessionSocketCache: SocketCacheEntry? = null

    context(arena: NativeArena)
    fun extractObservation(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: SeccompNotification,
        syscall: Syscall,
    ): ProfileObservation? {
        val tid = Tid(notif.pid)
        val corr = ObservationCorrelation(tid.value, tid)
        val args = notif.args
        return when (syscall) {
            Syscall.SOCKET -> extractSocket(corr, args)
            Syscall.CONNECT -> extractConnect(notifFd, corr, tid, notif.id, args)
            Syscall.BIND -> extractBind(notifFd, corr, tid, notif.id, args)
            Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2 -> extractOpen(corr, tid, syscall, args)
            Syscall.EXECVE, Syscall.EXECVEAT -> extractExec(corr, tid, syscall, args)
            else -> extractPathBearing(corr, tid, syscall, args)
        }
    }

    private fun extractSocket(
        corr: ObservationCorrelation,
        args: LongArray,
    ): ProfileObservation {
        val domain = args.getOrNull(0)?.toInt()
        val type = args.getOrNull(1)?.toInt()
        val protocol = args.getOrNull(2)?.toInt()
        val kind = SubprocessSocketInspector.classifySocket(domain, type, protocol)
        sessionSocketCache =
            if (kind == SocketKind.Unknown) {
                SocketCacheEntry.Heterogeneous
            } else {
                when (val prior = sessionSocketCache) {
                    null -> SocketCacheEntry.Homogeneous(kind)
                    is SocketCacheEntry.Homogeneous -> if (prior.kind == kind) prior else SocketCacheEntry.Heterogeneous
                    SocketCacheEntry.Heterogeneous -> SocketCacheEntry.Heterogeneous
                }
            }
        return ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.SOCKET.name)
    }

    context(arena: NativeArena)
    private fun extractConnect(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        corr: ObservationCorrelation,
        tid: Tid,
        notifId: Long,
        args: LongArray,
    ): ProfileObservation {
        val resolution = connectResolver.resolveSockaddr(tid, args, Syscall.CONNECT.name)
        return when (resolution) {
            is ConnectResolution.Resolved -> {
                val baseEndpoint = resolution.endpoint
                val (tagged, protocol) =
                    if (EndpointClassifier.isLocalHost(baseEndpoint.host)) {
                        baseEndpoint to null
                    } else {
                        val sockfd = args.getOrNull(0)?.toInt() ?: -1
                        val kind = resolveSocketKind(notifFd, notifId, tid, sockfd)
                        SubprocessSocketInspector.tagEndpoint(baseEndpoint, kind) to kind.toObservedTransportProtocol()
                    }
                ProfileObservation.Connect(corr, ObservationSource.USER_NOTIF, tagged).withTransportProtocol(protocol)
            }
            ConnectResolution.NotApplicable ->
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.SOCKET.name)
            is ConnectResolution.Failed ->
                ProfileObservation.Syscall(corr, ObservationSource.USER_NOTIF, Syscall.CONNECT.name)
        }
    }

    context(arena: NativeArena)
    private fun resolveSocketKind(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifId: Long,
        tid: Tid,
        sockfd: Int,
    ): SocketKind {
        val cached = sessionSocketCache
        if (cached is SocketCacheEntry.Homogeneous) {
            if (cached.kind == SocketKind.LocalOrNetlink) {
                sessionSocketCache = SocketCacheEntry.Heterogeneous
            } else if (cached.kind != SocketKind.Unknown) {
                return cached.kind
            }
        }
        val exact =
            socketKindOverride?.invoke(tid, sockfd, notifId, notifFd)
                ?: SubprocessSocketInspector.inspectRemoteSocketKind(engine, notifFd, notifId, tid, sockfd)
        if (exact == SocketKind.Unknown) {
            warnings.add("could not verify socket protocol for CONNECT on fd=$sockfd (tid=${tid.value})")
        }
        return exact
    }

    context(arena: NativeArena)
    private fun extractBind(
        notifFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        corr: ObservationCorrelation,
        tid: Tid,
        notifId: Long,
        args: LongArray,
    ): ProfileObservation? {
        val decoded = connectResolver.resolveSockaddr(tid, args, Syscall.BIND.name)
        return when (decoded) {
            is ConnectResolution.Resolved ->
                when (val classified = EndpointClassifier.classify(decoded.endpoint)) {
                    is ClassifiedEndpoint.UnixPath ->
                        if (classified.path.isNotEmpty()) {
                            val resolution = PathResolution.Resolved(listOf(classified.path))
                            ProfileObservation
                                .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.CREAT.name, paths = listOf(classified.path))
                                .withPathResolution(resolution)
                        } else {
                            null
                        }
                    is ClassifiedEndpoint.UnixAbstract -> null
                    is ClassifiedEndpoint.Netlink ->
                        ProfileObservation
                            .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                            .withBindKind(ObservedBindKind.NETLINK)
                    is ClassifiedEndpoint.Inet -> {
                        val sockfd = args.getOrNull(0)?.toInt() ?: -1
                        val kind = resolveSocketKind(notifFd, notifId, tid, sockfd)
                        ProfileObservation
                            .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                            .withBindKind(socketKindToBindKind(kind))
                    }
                }
            ConnectResolution.NotApplicable -> null
            is ConnectResolution.Failed ->
                ProfileObservation
                    .Syscall(corr, ObservationSource.USER_NOTIF, Syscall.BIND.name)
                    .withBindKind(ObservedBindKind.UNRESOLVED)
        }
    }

    private fun socketKindToBindKind(kind: SocketKind): ObservedBindKind =
        when (kind) {
            SocketKind.Tcp -> ObservedBindKind.INET_TCP
            SocketKind.Udp -> ObservedBindKind.INET_UDP
            SocketKind.Sctp,
            SocketKind.Raw,
            SocketKind.LocalOrNetlink,
            SocketKind.Unknown,
            -> ObservedBindKind.INET_OTHER
        }

    context(arena: NativeArena)
    private fun extractOpen(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): ProfileObservation? {
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val flags = resolveOpenFlags(tid, syscall, args)
        if (flags == null) {
            onUninspectableOpenFlags()
            warnings.add("${syscall.name} open flags could not be verified completely")
            return null
        }
        val evidence = OpenFlagsEvidence.Complete(flags)
        val openerExe = memoryReader.resolveExecutable(tid)
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
                openFlags = flags,
                openFlagsEvidence = evidence,
            ).withPathResolution(pathResolution)
            .withProcessContext(ExecArgvResolution.NotApplicable, openerExe)
    }

    context(arena: NativeArena)
    private fun extractExec(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): ProfileObservation {
        val prior = sessionSocketCache
        if (prior != null) {
            sessionSocketCache = SocketCacheEntry.Heterogeneous
        }
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val execArgv = ExecArgvResolver(memoryReader).resolve(tid, syscall.name, args.toList())
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
            ).withPathResolution(pathResolution)
            .withProcessContext(execArgv, null)
    }

    context(arena: NativeArena)
    private fun resolveOpenFlags(
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): Long? =
        when (syscall) {
            Syscall.OPEN -> args.getOrNull(1)
            Syscall.OPENAT -> args.getOrNull(2)
            Syscall.OPENAT2 -> OpenHowFlagDecoder.readOpenHowFlags(memoryReader, tid, args)
            else -> null
        }

    context(arena: NativeArena)
    private fun extractPathBearing(
        corr: ObservationCorrelation,
        tid: Tid,
        syscall: Syscall,
        args: LongArray,
    ): ProfileObservation {
        val pathResolution = resolver.resolveEvidence(tid, syscall.name, args)
        val openerExe = if (syscall == Syscall.CREAT) memoryReader.resolveExecutable(tid) else null
        return ProfileObservation
            .Syscall(
                correlation = corr,
                source = ObservationSource.USER_NOTIF,
                name = syscall.name,
                paths = pathResolution.paths,
            ).withPathResolution(pathResolution)
            .withProcessContext(ExecArgvResolution.NotApplicable, openerExe)
    }
}
