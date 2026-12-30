@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.testing.api.FdKind
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.ObservedFdMetadata
import io.mazewall.testing.api.ViolationRule
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.InvalidPathException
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
 * Pure decision helpers and `/proc/self/fd` `FD_CLOEXEC` scanner for the 8 `JvmEffect` parity
 * rules on [IoBoundarySpec]. Extracted from `IoBoundaryEvaluator` to keep it compact.
 */
internal object IoBoundaryEffectRules {
    private const val STDERR_FD = 2
    private const val MAP_ANONYMOUS = 0x20
    private const val UNIX_HOST_PREFIX = "unix:"
    private const val UNIX_ABSTRACT_PREFIX = "unix-abstract:"
    private const val HSPERFDATA_PREFIX = "/tmp/hsperfdata_"

    private val PROC_SELF_FD: Path = Path.of("/proc/self/fd")
    private val SHARED_LIBRARY_BASENAME_REGEX: Regex = Regex("^.+\\.so(\\.[0-9]+)*$")
    private val JAVA_HOME_ROOTS: List<String> = computeJavaHomeRoots()
    private val CURRENT_PROC_FD_DIR: Path = Path.of("/proc/${ProcessHandle.current().pid()}/fd")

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

    private val DATAGRAM_CHECK_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
        )

    private val NATIVE_LIB_OPEN_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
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

    fun shouldInspectFd(syscall: Syscall): Boolean = syscall == Syscall.BIND || syscall == Syscall.LISTEN

    fun needsSockaddrFamily(
        syscall: Syscall,
        spec: IoBoundarySpec,
    ): Boolean =
        (spec.forbidUnixDomainSockets && syscall in UNIX_CHECK_SYSCALLS) ||
            (spec.forbidBindListen && syscall == Syscall.BIND) ||
            (spec.forbidDatagramSockets && syscall in DATAGRAM_CHECK_SYSCALLS)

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
    )

    fun buildObservation(
        input: ObservationBuildContext,
        stackProvider: () -> List<StackTraceElement>,
    ): IoSyscallObservation {
        val ctx = input.ctx
        val (path, secondaryPath, pathWriteIntent) = readPathMetadata(ctx, input.isExec)
        val isMmap = ctx.syscall == Syscall.MMAP
        val scanExecFds =
            input.isExec && !input.afterClose && input.isAffiliated && !input.externalChildExec && input.spec.forbidLeakedExecFds
        val execFdLeaks = if (scanExecFds) scanLeakedExecFds(ctx.native) else emptyList()
        val effectMeta =
            IoEffectMeta(
                sockDomain = input.fdResult?.domain ?: -1,
                sockType = input.fdResult?.sockType ?: -1,
                sockaddrFamily = readSockaddrFamilyIfNeeded(ctx, input.spec),
                socketpairDomain = if (ctx.syscall == Syscall.SOCKETPAIR) ctx.args.getOrElse(0) { -1L }.toInt() else -1,
                execFdLeaks = execFdLeaks,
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
                ),
        )
    }

    private fun readPathMetadata(
        ctx: InspectedNotifContext,
        isExec: Boolean,
    ): Triple<String?, String?, Boolean> =
        if (isExec) {
            val execPath =
                NativeArena.ofConfined().use { arena ->
                    with(arena) { ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args) }
                }
            Triple(execPath, null, false)
        } else {
            ZeroCopySyscallInspector.readPathOperandsIfNeeded(ctx)
        }

    private fun readSockaddrFamilyIfNeeded(
        ctx: InspectedNotifContext,
        spec: IoBoundarySpec,
    ): Int =
        if (needsSockaddrFamily(ctx.syscall, spec)) {
            NativeArena.ofConfined().use { arena ->
                with(arena) { ctx.payloadReader.readSockaddrFamily(Tid(ctx.tid), ctx.syscall, ctx.args) }
            }
        } else {
            -1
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
    ): List<EffectViolation> {
        val out = ArrayList<EffectViolation>()
        if (spec.forbidDiskWritesOnly) {
            evaluateDiskWrite(obs, roles, writeLike)?.let(out::add)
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
        getFdFlags: (Int) -> FdFlagProbe = { fd -> probeFdFlags(native, fd) },
        selfProcFdDir: Path? = if (fdDir == PROC_SELF_FD) CURRENT_PROC_FD_DIR else null,
        guardCheck: () -> Unit = {},
    ): List<ExecFdLeak> =
        InternalSnapshotGuard.guarded {
            guardCheck()
            val selfProcFdText = selfProcFdDir?.toString()
            try {
                scanDirectoryForNonCloexec(fdDir, readLink, getFdFlags, selfProcFdText)
            } catch (ex: DirectoryIteratorException) {
                listOf(scanFailureLeak(fdDir, ex.cause ?: ex))
            } catch (ex: IOException) {
                listOf(scanFailureLeak(fdDir, ex))
            } catch (ex: SecurityException) {
                listOf(scanFailureLeak(fdDir, ex))
            } catch (ex: UnsupportedOperationException) {
                listOf(scanFailureLeak(fdDir, ex))
            }
        }

    internal fun isSharedLibraryPath(path: String): Boolean {
        val basename = path.substringAfterLast('/')
        return basename.isNotEmpty() && SHARED_LIBRARY_BASENAME_REGEX.matches(basename)
    }

    internal fun isSharedWriteDiskMmap(
        path: String?,
        flags: Int,
        prot: Int,
    ): Boolean {
        if ((flags and MAP_ANONYMOUS) != 0) return false
        if (!BlindSpotRules.isSharedWriteMmap(flags, prot)) return false
        return path == null || !path.startsWith(HSPERFDATA_PREFIX)
    }

    private fun evaluateDiskWrite(
        obs: IoSyscallObservation,
        roles: List<ResolvedFdRole>,
        writeLike: Boolean,
    ): EffectViolation? =
        when {
            obs.syscall == Syscall.MMAP -> {
                val path = obs.pathOperand ?: obs.fdMeta?.path
                if (isSharedWriteDiskMmap(path, obs.eventMeta.mmapFlags, obs.eventMeta.mmapProt)) {
                    EffectViolation(
                        ViolationRule.FORBID_DISK_WRITE,
                        "Writable shared file-backed mmap(2) on ${path ?: "<unreadable-path>"}",
                        obs.fdMeta,
                    )
                } else {
                    null
                }
            }
            obs.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS && writeLike -> {
                val target = findWrittenDiskPath(obs)
                target?.let {
                    EffectViolation(ViolationRule.FORBID_DISK_WRITE, "Disk write via ${obs.syscall.linuxName} on $it")
                }
            }
            obs.syscall in ZeroCopySyscallInspector.FD_DISK_SYSCALLS -> {
                val offending =
                    roles.firstOrNull { role ->
                        role.isWriteRole && isDiskFileKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta))
                    }
                offending?.let {
                    val path = it.meta.path ?: obs.pathOperand ?: "<unreadable-path>"
                    EffectViolation(ViolationRule.FORBID_DISK_WRITE, "Disk write via ${obs.syscall.linuxName} on $path", it.meta)
                }
            }
            else -> null
        }

    private fun findWrittenDiskPath(obs: IoSyscallObservation): String? =
        when {
            isDiskFileKind(FdDescriptorTable.classifyFilePath(obs.pathOperand)) -> obs.pathOperand ?: "<unreadable-path>"
            obs.secondaryPathOperand != null && isDiskFileKind(FdDescriptorTable.classifyFilePath(obs.secondaryPathOperand)) ->
                obs.secondaryPathOperand
            else -> null
        }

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

    private fun evaluateUnixDomainSocket(obs: IoSyscallObservation): EffectViolation? =
        when {
            obs.syscall == Syscall.SOCKETPAIR ->
                if (obs.eventMeta.socketpairDomain == NativeConstants.AF_UNIX) {
                    EffectViolation(ViolationRule.FORBID_UNIX_DOMAIN_SOCKET, "AF_UNIX socketpair(2) forbidden in this scope")
                } else {
                    null
                }
            obs.syscall !in UNIX_CHECK_SYSCALLS -> null
            !(
                obs.eventMeta.sockDomain == NativeConstants.AF_UNIX ||
                    obs.eventMeta.sockaddrFamily == NativeConstants.AF_UNIX ||
                    isUnixPeer(obs.fdMeta?.peer)
            ) -> null
            obs.fdMeta?.kind == FdKind.DB_SOCKET && obs.syscall != Syscall.BIND -> null
            else -> {
                val target = obs.fdMeta?.peer?.toString() ?: obs.fdMeta?.path ?: "AF_UNIX"
                EffectViolation(
                    ViolationRule.FORBID_UNIX_DOMAIN_SOCKET,
                    "Unix domain socket operation via ${obs.syscall.linuxName} ($target)",
                    obs.fdMeta,
                )
            }
        }

    private fun evaluateBindListen(obs: IoSyscallObservation): EffectViolation? {
        if (obs.syscall !in BIND_LISTEN_SYSCALLS) return null
        val domain = resolveSocketDomain(obs)
        val isInet = domain == NativeConstants.AF_INET || domain == NativeConstants.AF_INET6
        val isUnknown = domain == -1
        return if (isInet || isUnknown) {
            val detail =
                if (isUnknown) {
                    "Network ${obs.syscall.linuxName} with unknown socket domain (fail-closed)"
                } else {
                    "Network ${obs.syscall.linuxName} on ${formatFamily(domain)} socket (${obs.fdMeta?.peer ?: "unbound"})"
                }
            EffectViolation(ViolationRule.FORBID_NETWORK_BIND_LISTEN, detail, obs.fdMeta)
        } else {
            null
        }
    }

    private fun evaluateDatagramSocket(obs: IoSyscallObservation): EffectViolation? {
        if (obs.syscall !in DATAGRAM_CHECK_SYSCALLS) return null
        val domain = resolveSocketDomain(obs)
        val isInet = domain == NativeConstants.AF_INET || domain == NativeConstants.AF_INET6
        if (!isInet) return null
        val sockType = obs.eventMeta.sockType
        return when (sockType) {
            NativeConstants.SOCK_DGRAM ->
                EffectViolation(
                    ViolationRule.FORBID_DATAGRAM_SOCKET,
                    "Datagram socket (SOCK_DGRAM) ${obs.syscall.linuxName} on ${formatFamily(domain)} (${obs.fdMeta?.peer ?: "unconnected"})",
                    obs.fdMeta,
                )
            -1 ->
                EffectViolation(
                    ViolationRule.FORBID_DATAGRAM_SOCKET,
                    "Socket ${obs.syscall.linuxName} on ${formatFamily(domain)} with unreadable SO_TYPE (fail-closed)",
                    obs.fdMeta,
                )
            else -> null
        }
    }

    private fun evaluateNativeLibraryLoad(obs: IoSyscallObservation): EffectViolation? {
        if (obs.syscall !in NATIVE_LIB_OPEN_SYSCALLS) return null
        val path = obs.pathOperand
        return when {
            path == null ->
                EffectViolation(
                    ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                    "Native library load check failed closed on unreadable path operand (${obs.syscall.linuxName})",
                )
            !path.startsWith('/') ->
                EffectViolation(
                    ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                    "Native library load check failed closed on relative path '$path' (${obs.syscall.linuxName})",
                )
            ".." in path.split('/') ->
                EffectViolation(
                    ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                    "Native library load check failed closed on '..' traversal in '$path' (${obs.syscall.linuxName})",
                )
            isSharedLibraryPath(path) && !FdDescriptorTable.isUnderDirectoryRoot(path, JAVA_HOME_ROOTS) ->
                EffectViolation(
                    ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
                    "Native library load outside java.home: $path (${obs.syscall.linuxName})",
                )
            else -> null
        }
    }

    private fun scanDirectoryForNonCloexec(
        fdDir: Path,
        readLink: (Path) -> Path,
        getFdFlags: (Int) -> FdFlagProbe,
        selfProcFdText: String?,
    ): List<ExecFdLeak> {
        val leaks = ArrayList<ExecFdLeak>()
        Files.newDirectoryStream(fdDir).use { stream ->
            for (entry in stream) {
                val fd = entry.fileName.toString().toIntOrNull()
                if (fd != null && fd > STDERR_FD) {
                    val target = readFdLinkTargetOrNull(entry, readLink)
                    val isSelfDir = target != null && selfProcFdText != null && target == selfProcFdText
                    if (!isSelfDir) {
                        inspectExecFd(fd, target, getFdFlags(fd))?.let(leaks::add)
                    }
                }
            }
        }
        leaks.sortBy { it.fd }
        return leaks
    }

    private fun inspectExecFd(
        fd: Int,
        target: String?,
        probe: FdFlagProbe,
    ): ExecFdLeak? =
        when (probe) {
            is FdFlagProbe.Flags ->
                if ((probe.value and NativeConstants.FD_CLOEXEC) == 0) {
                    val desc = target ?: "<unreadable-target>"
                    val kind = target?.let(::classifyExecFdTarget) ?: "unknown"
                    ExecFdLeak(fd, "Descriptor fd=$fd ($desc, kind=$kind) lacks FD_CLOEXEC at exec")
                } else {
                    null
                }
            is FdFlagProbe.Error ->
                ExecFdLeak(fd, "fcntl(fd=$fd, F_GETFD) failed with errno=${probe.errno} at exec (fail-closed)")
        }

    private fun probeFdFlags(
        native: NativeEngine,
        fd: Int,
    ): FdFlagProbe =
        when (val res = native.raw.fcntl(FileDescriptor.generic(fd), NativeConstants.F_GETFD, 0L)) {
            is LinuxNative.SyscallResult.Success -> FdFlagProbe.Flags(res.value.toInt())
            is LinuxNative.SyscallResult.Error -> FdFlagProbe.Error(res.errno)
        }

    private fun classifyExecFdTarget(target: String): String =
        when {
            target.startsWith("socket:") -> "socket"
            target.startsWith("pipe:") -> "pipe"
            target.startsWith("anon_inode:") -> "anon_inode"
            else -> FdDescriptorTable.classifyFilePath(target).name
        }

    private fun readFdLinkTargetOrNull(
        linkPath: Path,
        readLink: (Path) -> Path,
    ): String? =
        try {
            readLink(linkPath).toString()
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }

    private fun scanFailureLeak(
        fdDir: Path,
        cause: Throwable,
    ): ExecFdLeak =
        ExecFdLeak(
            fd = -1,
            detail = "Failed to scan $fdDir for non-CLOEXEC descriptors at exec (fail-closed): ${cause.javaClass.simpleName}: ${cause.message ?: "no detail"}",
        )

    private fun resolveSocketDomain(obs: IoSyscallObservation): Int =
        when {
            obs.eventMeta.sockDomain >= 0 -> obs.eventMeta.sockDomain
            obs.eventMeta.sockaddrFamily >= 0 -> obs.eventMeta.sockaddrFamily
            else -> inferDomainFromPeer(obs.fdMeta?.peer)
        }

    private fun inferDomainFromPeer(peer: NetworkEndpoint?): Int =
        when {
            peer == null -> -1
            isUnixPeer(peer) -> NativeConstants.AF_UNIX
            ':' in peer.host -> NativeConstants.AF_INET6
            else -> NativeConstants.AF_INET
        }

    private fun isUnixPeer(peer: NetworkEndpoint?): Boolean = peer != null && (peer.host.startsWith(UNIX_HOST_PREFIX) || peer.host.startsWith(UNIX_ABSTRACT_PREFIX))

    private fun formatFamily(domain: Int): String =
        when (domain) {
            NativeConstants.AF_INET -> "AF_INET"
            NativeConstants.AF_INET6 -> "AF_INET6"
            NativeConstants.AF_UNIX -> "AF_UNIX"
            else -> "family=$domain"
        }

    private fun computeJavaHomeRoots(): List<String> {
        val raw = System.getProperty("java.home")?.takeIf { it.isNotBlank() } ?: return emptyList()
        val roots = LinkedHashSet<String>()
        try {
            val path = Path.of(raw)
            roots.add(path.toAbsolutePath().normalize().toString())
            try {
                roots.add(path.toRealPath().toString())
            } catch (_: IOException) {
                // Keep normalized java.home path if realpath resolution fails.
            }
        } catch (_: InvalidPathException) {
            return emptyList()
        }
        return roots.toList()
    }
}
