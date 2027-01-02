@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.DecodedSocketType
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.SocketFamily
import dev.mazewall.ffi.SocketSemantics
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface FdFlagProbe {
    data class Flags(
        val value: Int,
    ) : FdFlagProbe

    data class Error(
        val errno: Int,
    ) : FdFlagProbe
}

/**
 * Pure decision helpers for the 8 `JvmEffect` parity rules on [IoBoundarySpec].
 *
 * Uses ADR-006 sealed UAPI types ([SocketFamily], [SocketSemantics]) with exhaustive `when`
 * branches and delegates `/proc/<pid>/fd` `FD_CLOEXEC`/`O_CLOEXEC` scanning to [ExecFdLeakScanner].
 */
internal object IoBoundaryEffectRules {
    private const val MAP_ANONYMOUS = 0x20
    private const val UNIX_HOST_PREFIX = "unix:"
    private const val UNIX_ABSTRACT_PREFIX = "unix-abstract:"
    private const val NETLINK_HOST_PREFIX = "netlink:"
    private const val HSPERFDATA_PREFIX = "/tmp/hsperfdata_"
    private const val UNKNOWN_DOMAIN_RAW = -1

    private val PROC_SELF_FD: Path = Path.of("/proc/self/fd")
    private val SHARED_LIBRARY_BASENAME_REGEX: Regex = Regex("^.*\\.so(\\.[0-9]+)*$")
    private val JAVA_HOME_ROOTS: List<String> = JavaHomeRoots.roots()
    private val JDK_JSPAWNHELPER_PATHS: Set<String> = computeJdkJspawnhelperPaths(JAVA_HOME_ROOTS)

    private val UNIX_CHECK_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.BIND,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
        )

    private val BIND_LISTEN_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.BIND,
            Syscall.LISTEN,
        )

    private val ACCEPT_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
        )

    private val DATAGRAM_SOCKADDR_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.BIND,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
        )

    private val DATAGRAM_CHECK_SYSCALLS: Set<Syscall> = DATAGRAM_SOCKADDR_SYSCALLS + Syscall.SOCKET + Syscall.SOCKETPAIR

    private val NATIVE_LIB_OPEN_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
        )

    internal val FD_SOCKET_PROBE_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
            Syscall.RECVFROM,
            Syscall.RECVMSG,
            Syscall.RECVMMSG,
        )

    internal data class ExecFdLeak(
        val fd: Int,
        val detail: String,
    )

    internal data class EffectViolation(
        val rule: ViolationRule,
        val detail: String,
        val fdMetaOverride: ObservedFdMetadata? = null,
    )

    internal data class ObservationBuildContext(
        val ctx: InspectedNotifContext,
        val spec: IoBoundarySpec,
        val initialCorr: TaskCorrelation,
        val offsetMillis: Double,
        val afterClose: Boolean,
        val isAffiliated: Boolean,
        val externalChildExec: Boolean,
        val isExec: Boolean,
        val zeroCopyFds: ZeroCopyFdMetadata?,
        val fdResult: FdDescriptorTable.ObservedFdMetadataResult?,
        val fdMeta: ObservedFdMetadata?,
        val captureObservations: Boolean = false,
        val descendantProcess: DescendantProcessRecord? = null,
    )

    fun shouldInspectFd(syscall: Syscall): Boolean = syscall == Syscall.BIND || syscall == Syscall.LISTEN

    fun needsSockaddrFamily(
        syscall: Syscall,
        spec: IoBoundarySpec,
    ): Boolean =
        (spec.forbidUnixDomainSockets && syscall in UNIX_CHECK_SYSCALLS) ||
            (spec.forbidBindListen && syscall == Syscall.BIND) ||
            (spec.forbidDatagramSockets && syscall in DATAGRAM_SOCKADDR_SYSCALLS)

    fun buildObservation(
        input: ObservationBuildContext,
        stackProvider: () -> List<StackTraceElement>,
    ): IoSyscallObservation {
        val ctx = input.ctx
        val (path, secondaryPath, pathWriteIntent) =
            readPathMetadata(ctx, input.isExec, input.afterClose, input.spec, input.captureObservations)
        val isMmap = ctx.syscall == Syscall.MMAP
        val execFdLeaks = resolveExecFdLeaks(input, path)
        val (openFlags, openFlagsUnreadable) = readOpenFlagsIfNeeded(ctx, input.spec, input.captureObservations)
        val procSelfFdReopenIdentity =
            probeProcSelfFdIdentityIfNeeded(input, ctx, path, pathWriteIntent, openFlags, openFlagsUnreadable)
        val hasAtEmptyPathFlag = GrantedDescriptorSupport.isEmptyPathStatSyscall(ctx.syscall, ctx.args)
        val hasAtSymlinkNoFollowFlag = AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(ctx.syscall, ctx.args)
        val hasAtSymlinkFollowFlag = AllowedWritePathGuard.hasAtSymlinkFollowFlag(ctx.syscall, ctx.args)
        val effectMeta =
            IoEffectMeta(
                sockDomain = input.fdResult?.domain ?: UNKNOWN_DOMAIN_RAW,
                sockType = input.fdResult?.sockType ?: UNKNOWN_DOMAIN_RAW,
                sockaddrFamily = readSockaddrFamilyIfNeeded(ctx, input.spec, input.captureObservations),
                socketDomain = if (ctx.syscall == Syscall.SOCKET) ctx.args.getOrElse(0) { UNKNOWN_DOMAIN_RAW.toLong() }.toInt() else UNKNOWN_DOMAIN_RAW,
                socketType = if (ctx.syscall == Syscall.SOCKET) ctx.args.getOrElse(1) { UNKNOWN_DOMAIN_RAW.toLong() }.toInt() else UNKNOWN_DOMAIN_RAW,
                socketpairDomain = if (ctx.syscall == Syscall.SOCKETPAIR) ctx.args.getOrElse(0) { UNKNOWN_DOMAIN_RAW.toLong() }.toInt() else UNKNOWN_DOMAIN_RAW,
                socketpairType = if (ctx.syscall == Syscall.SOCKETPAIR) ctx.args.getOrElse(1) { UNKNOWN_DOMAIN_RAW.toLong() }.toInt() else UNKNOWN_DOMAIN_RAW,
                execFdLeaks = execFdLeaks,
                openFlags = openFlags,
                openFlagsUnreadable = openFlagsUnreadable,
                procSelfFdReopenIdentity = procSelfFdReopenIdentity,
                hasAtEmptyPathFlag = hasAtEmptyPathFlag,
                hasUnreadableRemoteFd = input.fdResult?.unreadableRemoteFd == true,
                hasAtSymlinkNoFollowFlag = hasAtSymlinkNoFollowFlag,
                hasAtSymlinkFollowFlag = hasAtSymlinkFollowFlag,
            )
        return IoSyscallObservation(
            syscall = ctx.syscall,
            syscallNumber = ctx.syscallNumber,
            fdMeta = input.fdMeta,
            pathOperand = path,
            correlation = input.initialCorr,
            offsetMillis = input.offsetMillis,
            afterScopeClose = input.afterClose,
            isScopeAffiliated = input.isAffiliated,
            eventMeta =
                IoEventMeta(
                    tid = ctx.tid,
                    notifId = ctx.notifId,
                    hasPathWriteIntent = pathWriteIntent,
                    stackProvider = stackProvider,
                    mmapFlags = if (isMmap) BlindSpotRules.mmapFlags(ctx.args) else 0,
                    mmapProt = if (isMmap) BlindSpotRules.mmapProt(ctx.args) else 0,
                    secondaryPathOperand = secondaryPath,
                    zeroCopyFds = input.zeroCopyFds,
                    effectMeta = effectMeta,
                    descendantProcess = input.descendantProcess,
                ),
        )
    }

    private fun readPathMetadata(
        ctx: InspectedNotifContext,
        isExec: Boolean,
        afterClose: Boolean,
        spec: IoBoundarySpec,
        captureObservations: Boolean,
    ): Triple<String?, String?, Boolean> =
        if (isExec) {
            val execPath =
                if (!afterClose && (captureObservations || spec.forbidProcessExec || spec.forbidLeakedExecFds)) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            Triple(execPath, null, false)
        } else {
            ZeroCopySyscallInspector.readPathOperandsIfNeeded(ctx)
        }

    private fun probeProcSelfFdIdentityIfNeeded(
        input: ObservationBuildContext,
        ctx: InspectedNotifContext,
        path: String?,
        pathWriteIntent: Boolean,
        openFlags: Long?,
        openFlagsUnreadable: Boolean,
    ): dev.mazewall.kernelhound.api.GrantedDescriptorIdentity? {
        val isHostProcess = input.descendantProcess == null && !input.externalChildExec
        val isReadableOpen =
            input.spec.allowedGrantedDescriptors.isNotEmpty() &&
                ctx.syscall in NATIVE_LIB_OPEN_SYSCALLS &&
                !pathWriteIntent &&
                openFlags != null &&
                !openFlagsUnreadable &&
                path != null
        return if (isHostProcess && isReadableOpen) {
            GrantedDescriptorSupport.probeProcSelfFdIdentityOrNull(ctx.native, path)
        } else {
            null
        }
    }

    private fun readOpenFlagsIfNeeded(
        ctx: InspectedNotifContext,
        spec: IoBoundarySpec,
        captureObservations: Boolean,
    ): Pair<Long?, Boolean> {
        val needsNoFollowCheck =
            (spec.allowedReadWritePathPrefixes.isNotEmpty() && (spec.forbidDiskWritesOnly || spec.forbidDiskIo)) ||
                (spec.allowedReadOnlyPathPrefixes.isNotEmpty() && spec.forbidDiskIo)
        val shouldRead = captureObservations || spec.allowedGrantedDescriptors.isNotEmpty() || needsNoFollowCheck
        if (!shouldRead || ctx.syscall !in NATIVE_LIB_OPEN_SYSCALLS) return null to false
        val flags =
            NativeArena.ofConfined().use { arena ->
                with(arena) { ctx.payloadReader.readOpenFlags(Tid(ctx.tid), ctx.syscall, ctx.args) }
            }
        return flags to (flags == null)
    }

    private fun readSockaddrFamilyIfNeeded(
        ctx: InspectedNotifContext,
        spec: IoBoundarySpec,
        captureObservations: Boolean,
    ): Int =
        if (needsSockaddrFamily(ctx.syscall, spec) || (captureObservations && ctx.syscall in UNIX_CHECK_SYSCALLS)) {
            NativeArena.ofConfined().use { arena ->
                with(arena) { ctx.payloadReader.readSockaddrFamily(Tid(ctx.tid), ctx.syscall, ctx.args) }
            }
        } else {
            UNKNOWN_DOMAIN_RAW
        }

    fun isExternalChildProcess(tid: Int): Boolean =
        tid > 0 &&
            InternalSnapshotGuard.guarded {
                !Files.exists(Path.of("/proc/self/task/$tid"))
            }

    fun evaluate(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
        spec: IoBoundarySpec,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>? = null,
    ): List<EffectViolation> {
        val out = ArrayList<EffectViolation>()
        if (spec.forbidDiskWritesOnly) {
            evaluateDiskWrite(obs, roles, writeLike, spec.allowedReadWritePathPrefixes.toList(), escapeMemo)?.let(out::add)
        }
        if (spec.forbidProcessExec && obs.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS) {
            val target = obs.pathOperand ?: "<unreadable-path>"
            out += EffectViolation(ViolationRule.FORBID_PROCESS_EXEC, "Process execution via ${obs.syscall.linuxName} ($target)")
        }
        if (spec.forbidLeakedExecFds && obs.syscall in ZeroCopySyscallInspector.PROCESS_EXEC_SYSCALLS) {
            for (leak in obs.eventMeta.execFdLeaks) {
                out += EffectViolation(ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC, leak.detail)
            }
        }
        if (spec.forbidUnixDomainSockets) {
            evaluateUnixDomainSocket(obs)?.let(out::add)
        }
        if (spec.forbidBindListen) {
            evaluateBindListen(obs)?.let(out::add)
        }
        if (spec.forbidAccept && obs.syscall in ACCEPT_SYSCALLS) {
            val peer = obs.fdMeta?.peer?.toString() ?: "listening-socket"
            out += EffectViolation(ViolationRule.FORBID_NETWORK_ACCEPT, "Incoming network accept via ${obs.syscall.linuxName} ($peer)", obs.fdMeta)
        }
        if (spec.forbidDatagramSockets) {
            evaluateDatagramSocket(obs)?.let(out::add)
        }
        if (spec.forbidNativeLibraryLoads) {
            evaluateNativeLibraryLoad(obs)?.let(out::add)
        }
        return out
    }

    fun scanLeakedExecFds(
        native: NativeEngine,
        fdDir: Path = PROC_SELF_FD,
        readLink: (Path) -> Path = Files::readSymbolicLink,
        getFdFlags: (Int) -> FdFlagProbe = { fd -> probeFdFlagsFallback(native, fd) },
        selfProcFdDir: Path? = if (fdDir == PROC_SELF_FD) Path.of("/proc/${ProcessHandle.current().pid()}/fd") else null,
        guardCheck: () -> Unit = {},
    ): List<ExecFdLeak> = ExecFdLeakScanner.scanSelfExecFds(native, fdDir, readLink, getFdFlags, selfProcFdDir, guardCheck)

    /**
     * Returns true when an FD-taking socket syscall passes a negative 32-bit C `int sockfd`
     * (kernel-guaranteed `-EBADF` capability probe such as Netty Epoll's
     * `syscall(SYS_sendmmsg, -1, NULL, 0, 0)`). Never includes `socket`/`socketpair` whose
     * `args[0]` is `domain`, and uses `args[0].toInt() < 0` so zero-extended 32-bit `-1`
     * (`0x0000_0000_FFFF_FFFFL`) is handled identically to sign-extended `-1L`.
     */
    internal fun isNegativeSockFdCapabilityProbe(
        syscall: Syscall,
        args: LongArray,
    ): Boolean = syscall in FD_SOCKET_PROBE_SYSCALLS && args.isNotEmpty() && args[0].toInt() < 0

    internal fun isJdkSpawnHelperExec(
        syscall: Syscall,
        execPath: String?,
        trustedHelperPaths: Set<String> = JDK_JSPAWNHELPER_PATHS,
    ): Boolean =
        syscall == Syscall.EXECVE &&
            execPath != null &&
            execPath.startsWith('/') &&
            ".." !in execPath.split('/') &&
            execPath in trustedHelperPaths

    internal fun isSharedLibraryPath(path: String): Boolean {
        val basename = path.substringAfterLast('/')
        return basename.isNotEmpty() && SHARED_LIBRARY_BASENAME_REGEX.matches(basename)
    }

    internal fun isSharedWriteDiskMmap(
        path: String?,
        flags: Int,
        prot: Int,
    ): Boolean =
        (flags and MAP_ANONYMOUS) == 0 &&
            BlindSpotRules.isSharedWriteMmap(flags, prot) &&
            (path == null || (!ZeroCopySyscallInspector.isIoUringTarget(path) && !path.startsWith(HSPERFDATA_PREFIX)))

    private fun evaluateDiskWrite(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
        allowedReadWritePrefixes: List<String>,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>?,
    ): EffectViolation? =
        when {
            obs.syscall == Syscall.MMAP -> evaluateDiskWriteMmap(obs, allowedReadWritePrefixes)
            obs.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS && writeLike ->
                findWrittenDiskPath(obs, allowedReadWritePrefixes, escapeMemo)?.let {
                    EffectViolation(ViolationRule.FORBID_DISK_WRITE, "Disk write via ${obs.syscall.linuxName} on $it")
                }
            obs.syscall in ZeroCopySyscallInspector.FD_DISK_SYSCALLS ->
                evaluateDiskWriteFd(obs, roles, allowedReadWritePrefixes)
            else -> null
        }

    private fun evaluateDiskWriteMmap(
        obs: IoSyscallObservation,
        allowedReadWritePrefixes: List<String>,
    ): EffectViolation? {
        val path = obs.pathOperand ?: obs.fdMeta?.path
        val forbidden =
            isSharedWriteDiskMmap(path, obs.eventMeta.mmapFlags, obs.eventMeta.mmapProt) &&
                !IoBoundaryDiskFilter.isAllowedReadWriteMmap(path, allowedReadWritePrefixes)
        return if (forbidden) {
            EffectViolation(
                ViolationRule.FORBID_DISK_WRITE,
                "Writable shared file-backed mmap(2) on ${path ?: "<unreadable-path>"}",
                obs.fdMeta,
            )
        } else {
            null
        }
    }

    private fun evaluateDiskWriteFd(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        allowedReadWritePrefixes: List<String>,
    ): EffectViolation? =
        roles
            .firstOrNull { role ->
                role.isWriteRole &&
                    (
                        role.isUnreadableRemoteFd ||
                            (
                                isDiskFileKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta)) &&
                                    !IoBoundaryDiskFilter.isAllowedReadWritePath(
                                        role.meta.path ?: if (roles.size == 1) obs.pathOperand else null,
                                        allowedReadWritePrefixes,
                                    )
                            )
                    )
            }?.let {
                val path = it.meta.path ?: obs.pathOperand ?: "<unreadable-path>"
                EffectViolation(ViolationRule.FORBID_DISK_WRITE, "Disk write via ${obs.syscall.linuxName} on $path", it.meta)
            }

    private fun findWrittenDiskPath(
        obs: IoSyscallObservation,
        allowedReadWritePrefixes: List<String>,
        escapeMemo: MutableMap<PathEscapeMemoKey, Boolean>?,
    ): String? {
        val secondary = IoBoundaryDiskFilter.effectiveSecondaryDiskPath(obs.syscall, obs.pathOperand, obs.secondaryPathOperand)
        val primaryViolation =
            if (isDiskFileKind(FdDescriptorTable.classifyFilePath(obs.pathOperand))) {
                IoBoundaryDiskFilter.checkReadWriteEscapeOrNull(obs, obs.pathOperand, false, allowedReadWritePrefixes, escapeMemo = escapeMemo)
            } else {
                null
            }
        return when {
            primaryViolation != null -> primaryViolation
            obs.syscall in ZeroCopySyscallInspector.DUAL_PATH_DISK_SYSCALLS && obs.secondaryPathOperand == null -> "<unreadable-path>"
            secondary != null && isDiskFileKind(FdDescriptorTable.classifyFilePath(secondary)) ->
                IoBoundaryDiskFilter.checkReadWriteEscapeOrNull(
                    obs,
                    secondary,
                    true,
                    allowedReadWritePrefixes,
                    obs.secondaryPathOperand ?: secondary,
                    escapeMemo = escapeMemo,
                )
            else -> null
        }
    }

    private fun evaluateUnixDomainSocket(obs: IoSyscallObservation): EffectViolation? =
        when {
            obs.syscall == Syscall.SOCKETPAIR -> evaluateSocketpairUnix(obs)
            obs.syscall !in UNIX_CHECK_SYSCALLS -> null
            hasExplicitUnixIndicator(obs) -> unixViolationIfDisallowed(obs)
            else -> evaluateUnixDomainByFamily(obs, resolveSocketDomain(obs))
        }

    private fun evaluateSocketpairUnix(obs: IoSyscallObservation): EffectViolation? =
        when (val family = SocketFamily.fromRaw(obs.eventMeta.socketpairDomain)) {
            SocketFamily.Unix -> EffectViolation(ViolationRule.FORBID_UNIX_DOMAIN_SOCKET, "AF_UNIX socketpair(2) forbidden in this scope")
            SocketFamily.Unspec,
            is SocketFamily.Unknown,
            -> EffectViolation(ViolationRule.FORBID_UNIX_DOMAIN_SOCKET, "socketpair(2) with unknown domain (${formatFamily(family)}; fail-closed)")
            SocketFamily.Inet,
            SocketFamily.Inet6,
            SocketFamily.Netlink,
            -> null
        }

    private fun evaluateUnixDomainByFamily(
        obs: IoSyscallObservation,
        domain: SocketFamily,
    ): EffectViolation? =
        when (domain) {
            SocketFamily.Unix -> unixViolationIfDisallowed(obs)
            SocketFamily.Unspec,
            is SocketFamily.Unknown,
            ->
                EffectViolation(
                    ViolationRule.FORBID_UNIX_DOMAIN_SOCKET,
                    "Socket operation via ${obs.syscall.linuxName} with unknown domain (${formatFamily(domain)}; fail-closed)",
                    obs.fdMeta,
                )
            SocketFamily.Inet,
            SocketFamily.Inet6,
            SocketFamily.Netlink,
            -> null
        }

    private fun hasExplicitUnixIndicator(obs: IoSyscallObservation): Boolean =
        obs.eventMeta.sockDomain == NativeConstants.AF_UNIX ||
            obs.eventMeta.sockaddrFamily == NativeConstants.AF_UNIX ||
            isUnixPeer(obs.fdMeta?.peer)

    private fun unixViolationIfDisallowed(obs: IoSyscallObservation): EffectViolation? =
        if (obs.fdMeta?.kind == FdKind.DB_SOCKET && obs.syscall != Syscall.BIND) {
            null
        } else {
            val target = obs.fdMeta?.peer?.toString() ?: obs.fdMeta?.path ?: "AF_UNIX"
            EffectViolation(
                ViolationRule.FORBID_UNIX_DOMAIN_SOCKET,
                "Unix domain socket operation via ${obs.syscall.linuxName} ($target)",
                obs.fdMeta,
            )
        }

    private fun evaluateBindListen(obs: IoSyscallObservation): EffectViolation? {
        if (obs.syscall !in BIND_LISTEN_SYSCALLS) return null
        return when (val domain = resolveSocketDomain(obs)) {
            SocketFamily.Inet,
            SocketFamily.Inet6,
            ->
                EffectViolation(
                    ViolationRule.FORBID_NETWORK_BIND_LISTEN,
                    "Network ${obs.syscall.linuxName} on ${formatFamily(domain)} socket (${obs.fdMeta?.peer ?: "unbound"})",
                    obs.fdMeta,
                )
            SocketFamily.Unspec,
            is SocketFamily.Unknown,
            ->
                EffectViolation(
                    ViolationRule.FORBID_NETWORK_BIND_LISTEN,
                    "Network ${obs.syscall.linuxName} with unknown socket domain (${formatFamily(domain)}; fail-closed)",
                    obs.fdMeta,
                )
            SocketFamily.Unix,
            SocketFamily.Netlink,
            -> null
        }
    }

    internal fun isSafeJavaHomeTraversal(
        path: String,
        javaHomeRoots: List<String> = JAVA_HOME_ROOTS,
    ): Boolean = JavaHomePathGuard.isSafeJavaHomeTraversal(path, javaHomeRoots)

    private fun evaluateDatagramSocket(obs: IoSyscallObservation): EffectViolation? =
        when {
            obs.syscall !in DATAGRAM_CHECK_SYSCALLS -> null
            obs.syscall == Syscall.SOCKET -> evaluateSocketCreationDatagram(obs)
            obs.syscall == Syscall.SOCKETPAIR -> evaluateSocketpairDatagram(obs)
            else -> evaluateSockaddrDatagram(obs)
        }

    private fun evaluateNativeLibraryLoad(obs: IoSyscallObservation): EffectViolation? =
        when {
            obs.syscall in NATIVE_LIB_OPEN_SYSCALLS -> evaluateNativeLibraryOpen(obs, JAVA_HOME_ROOTS)
            obs.syscall == Syscall.MMAP && BlindSpotRules.isExecutableFileBackedMmap(obs.eventMeta.mmapFlags, obs.eventMeta.mmapProt) ->
                BlindSpotRules.executableMmapViolationReason(obs.fdMeta?.path ?: obs.pathOperand, JAVA_HOME_ROOTS)?.let { reason ->
                    EffectViolation(ViolationRule.FORBID_NATIVE_LIBRARY_LOAD, "Executable file-backed mmap(2) rejected ($reason)", obs.fdMeta)
                }
            else -> null
        }

    internal fun resolveSocketDomain(obs: IoSyscallObservation): SocketFamily =
        when {
            obs.eventMeta.sockDomain >= 0 -> SocketFamily.fromRaw(obs.eventMeta.sockDomain)
            obs.eventMeta.sockaddrFamily >= 0 -> SocketFamily.fromRaw(obs.eventMeta.sockaddrFamily)
            else -> inferDomainFromPeer(obs.fdMeta?.peer)
        }

    internal fun inferDomainFromPeer(peer: NetworkEndpoint?): SocketFamily =
        when {
            peer == null -> SocketFamily.Unknown(UNKNOWN_DOMAIN_RAW)
            isUnixPeer(peer) -> SocketFamily.Unix
            peer.host.startsWith(NETLINK_HOST_PREFIX) -> SocketFamily.Netlink
            ':' in peer.host -> SocketFamily.Inet6
            isStrictIpv4(peer.host) -> SocketFamily.Inet
            else -> SocketFamily.Unknown(UNKNOWN_DOMAIN_RAW)
        }

    private fun isUnixPeer(peer: NetworkEndpoint?): Boolean = peer != null && (peer.host.startsWith(UNIX_HOST_PREFIX) || peer.host.startsWith(UNIX_ABSTRACT_PREFIX))
}

private const val IPV4_OCTET_COUNT_TOP = 4
private const val IPV4_OCTET_MAX_TOP = 255
private const val HEX_RADIX = 16

private fun isDiskFileKind(kind: FdKind?): Boolean =
    when (kind) {
        FdKind.REGULAR_FILE_APP,
        FdKind.REGULAR_FILE_TEMP,
        FdKind.REGULAR_FILE_CLASSPATH,
        FdKind.REGULAR_FILE_ETC_RESOLVER,
        -> true
        FdKind.DB_SOCKET,
        FdKind.DNS_SOCKET,
        FdKind.EXTERNAL_NETWORK_SOCKET,
        FdKind.EVENT_LOOP_SELECTOR,
        FdKind.OTHER,
        null,
        -> false
    }

private fun evaluateNativeLibraryOpen(
    obs: IoSyscallObservation,
    javaHomeRoots: List<String>,
): IoBoundaryEffectRules.EffectViolation? {
    val path = obs.pathOperand
    return when {
        path == null ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                "Native library load check failed closed on unreadable path operand (${obs.syscall.linuxName})",
            )
        !path.startsWith('/') ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                "Native library load check failed closed on relative path '$path' (${obs.syscall.linuxName})",
            )
        ".." in path.split('/') ->
            if (IoBoundaryEffectRules.isSafeJavaHomeTraversal(path, javaHomeRoots)) {
                null
            } else {
                IoBoundaryEffectRules.EffectViolation(
                    ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                    "Native library load check failed closed on '..' traversal in '$path' (${obs.syscall.linuxName})",
                )
            }
        IoBoundaryEffectRules.isSharedLibraryPath(path) && !FdDescriptorTable.isUnderDirectoryRoot(path, javaHomeRoots) ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                "Native library load outside java.home: $path (${obs.syscall.linuxName})",
            )
        FdDescriptorTable.isUnderDirectoryRoot(path, javaHomeRoots) &&
            AllowedWritePathGuard.escapesAllowedPrefixes(path, javaHomeRoots, followLeaf = true) ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                "Native library load symlink escapes java.home: $path (${obs.syscall.linuxName})",
            )
        else -> null
    }
}

private fun evaluateSocketpairDatagram(obs: IoSyscallObservation): IoBoundaryEffectRules.EffectViolation? =
    when (val domain = SocketFamily.fromRaw(obs.eventMeta.socketpairDomain)) {
        SocketFamily.Unix,
        SocketFamily.Netlink,
        -> null
        SocketFamily.Unspec,
        is SocketFamily.Unknown,
        ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Socket ${obs.syscall.linuxName} with unknown socket domain (${formatFamily(domain)}; fail-closed)",
                obs.fdMeta,
            )
        SocketFamily.Inet,
        SocketFamily.Inet6,
        -> evaluateCreatedInetSocketType(obs, domain, obs.eventMeta.socketpairType)
    }

private fun evaluateSocketCreationDatagram(obs: IoSyscallObservation): IoBoundaryEffectRules.EffectViolation? =
    when (val domain = SocketFamily.fromRaw(obs.eventMeta.socketDomain)) {
        SocketFamily.Unix,
        SocketFamily.Netlink,
        -> null
        SocketFamily.Unspec,
        is SocketFamily.Unknown,
        ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Socket ${obs.syscall.linuxName} with unknown socket domain (${formatFamily(domain)}; fail-closed)",
                obs.fdMeta,
            )
        SocketFamily.Inet,
        SocketFamily.Inet6,
        -> evaluateCreatedInetSocketType(obs, domain, obs.eventMeta.socketType)
    }

private fun evaluateCreatedInetSocketType(
    obs: IoSyscallObservation,
    domain: SocketFamily,
    rawType: Int,
): IoBoundaryEffectRules.EffectViolation? {
    val decoded = DecodedSocketType.decode(rawType)
    return if (decoded.unknownFlagBits != 0) {
        val hexFlags = decoded.unknownFlagBits.toString(HEX_RADIX)
        IoBoundaryEffectRules.EffectViolation(
            ViolationRule.FORBID_DATAGRAM_SOCKET,
            "Socket ${obs.syscall.linuxName} on ${formatFamily(domain)} with unknown type flag bits " +
                "(raw=$rawType, unknownFlags=0x$hexFlags; fail-closed)",
            obs.fdMeta,
        )
    } else {
        evaluateInetSocketSemantics(obs, domain, decoded.semantics, "type")
    }
}

private fun evaluateSockaddrDatagram(obs: IoSyscallObservation): IoBoundaryEffectRules.EffectViolation? =
    when (val domain = IoBoundaryEffectRules.resolveSocketDomain(obs)) {
        SocketFamily.Unix,
        SocketFamily.Netlink,
        -> null
        SocketFamily.Unspec,
        is SocketFamily.Unknown,
        ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Socket ${obs.syscall.linuxName} with unknown socket domain (${formatFamily(domain)}; fail-closed)",
                obs.fdMeta,
            )
        SocketFamily.Inet,
        SocketFamily.Inet6,
        -> evaluateInetSocketSemantics(obs, domain, SocketSemantics.fromRaw(obs.eventMeta.sockType), "SO_TYPE")
    }

private fun evaluateInetSocketSemantics(
    obs: IoSyscallObservation,
    domain: SocketFamily,
    semantics: SocketSemantics,
    typeSourceLabel: String,
): IoBoundaryEffectRules.EffectViolation? =
    when (semantics) {
        SocketSemantics.Stream -> null
        SocketSemantics.Datagram ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Datagram socket (SOCK_DGRAM) ${obs.syscall.linuxName} on ${formatFamily(domain)} (${obs.fdMeta?.peer ?: "unconnected"})",
                obs.fdMeta,
            )
        SocketSemantics.Raw ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Raw socket (SOCK_RAW) ${obs.syscall.linuxName} on ${formatFamily(domain)} (${obs.fdMeta?.peer ?: "unconnected"})",
                obs.fdMeta,
            )
        SocketSemantics.Seqpacket ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Seqpacket socket (SOCK_SEQPACKET) ${obs.syscall.linuxName} on ${formatFamily(domain)} (${obs.fdMeta?.peer ?: "unconnected"})",
                obs.fdMeta,
            )
        is SocketSemantics.Unknown ->
            IoBoundaryEffectRules.EffectViolation(
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                "Socket ${obs.syscall.linuxName} on ${formatFamily(domain)} with unknown $typeSourceLabel (${semantics.rawType}; fail-closed)",
                obs.fdMeta,
            )
    }

private fun isStrictIpv4(host: String): Boolean {
    val parts = host.split('.')
    if (parts.size != IPV4_OCTET_COUNT_TOP) return false
    return parts.all { octet ->
        octet.isNotEmpty() &&
            octet.all { it in '0'..'9' } &&
            (octet.length == 1 || !octet.startsWith('0')) &&
            (octet.toIntOrNull() ?: -1) in 0..IPV4_OCTET_MAX_TOP
    }
}

private fun formatFamily(domain: SocketFamily): String =
    when (domain) {
        SocketFamily.Unspec -> "AF_UNSPEC"
        SocketFamily.Unix -> "AF_UNIX"
        SocketFamily.Inet -> "AF_INET"
        SocketFamily.Inet6 -> "AF_INET6"
        SocketFamily.Netlink -> "AF_NETLINK"
        is SocketFamily.Unknown -> "family=${domain.rawFamily}"
    }

private fun computeJdkJspawnhelperPaths(javaHomeRoots: List<String>): Set<String> = javaHomeRoots.flatMapTo(LinkedHashSet()) { root -> JavaHomeRoots.resolvePathVariants("$root/lib/jspawnhelper") }

private fun resolveExecFdLeaks(
    input: IoBoundaryEffectRules.ObservationBuildContext,
    path: String?,
): List<IoBoundaryEffectRules.ExecFdLeak> {
    val isChildExec = input.externalChildExec || input.descendantProcess != null
    val skipJdkSpawnHelperScan = isChildExec && IoBoundaryEffectRules.isJdkSpawnHelperExec(input.ctx.syscall, path)
    val scanExecFds =
        input.isExec &&
            !input.afterClose &&
            input.isAffiliated &&
            input.spec.forbidLeakedExecFds &&
            !skipJdkSpawnHelperScan
    return when {
        !scanExecFds -> emptyList()
        isChildExec -> ExecFdLeakScanner.scanChildExecFds(input.ctx.tid)
        else -> ExecFdLeakScanner.scanSelfExecFds(input.ctx.native)
    }
}

private fun probeFdFlagsFallback(
    native: NativeEngine,
    fd: Int,
): FdFlagProbe =
    when (val res = native.raw.fcntl(FileDescriptor.generic(fd), NativeConstants.F_GETFD, 0L)) {
        is LinuxNative.SyscallResult.Success -> FdFlagProbe.Flags(res.value.toInt())
        is LinuxNative.SyscallResult.Error -> FdFlagProbe.Error(res.errno)
    }
