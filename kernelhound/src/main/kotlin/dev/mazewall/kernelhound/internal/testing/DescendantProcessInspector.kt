@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.asFd
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.process.ProcStatParser
import dev.mazewall.platform.process.ProcStatResult
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ConcurrentHashMap

// @ref: docs/architecture/proposal-testing-profiler.md

internal sealed interface FdNonBlockingState {
    data object Blocking : FdNonBlockingState

    data object NonBlocking : FdNonBlockingState

    data object Unknown : FdNonBlockingState
}

internal data class DescendantProcessRecord(
    val tgid: Int,
    val parentPid: Int,
    val startTimeTicks: Long,
    val executablePath: String?,
    val comm: String?,
    val spawnerStack: List<StackTraceElement>,
)

/**
 * Tracks descendant child/grandchild processes inheriting `KernelHound`'s `seccomp_unotify` filter,
 * inspects their open descriptors without polluting the host JVM's [FdDescriptorTable] cache, and
 * detects live orphaned subprocesses surviving scope close with PID-recycling and zombie immunity.
 *
 * Limitation: because grandchild affiliation walks `/proc/<tid>/status` `PPid:` lazily at the
 * first trapped syscall, if a direct child exits before its forked grandchild hits a trapped
 * syscall, Linux reparents the grandchild to PID 1 (or the nearest subreaper) and that grandchild
 * may not be affiliated.
 */
internal class DescendantProcessInspector(
    private val native: NativeEngine,
    private val fdTable: FdDescriptorTable,
    private val hostPid: Int = ProcessHandle.current().pid().toInt(),
    private val excludedPids: Set<Int> = emptySet(),
    private val excludedPidProvider: () -> Int? = { null },
    private val procRoot: Path = Path.of("/proc"),
    private val readString: (Path) -> String = Files::readString,
    private val readSymbolicLink: (Path) -> Path = Files::readSymbolicLink,
) {
    private val affiliated = ConcurrentHashMap<Int, DescendantProcessRecord>()

    fun resolveAffiliation(
        tid: Int,
        scopeOpen: Boolean,
        findSpawnerStack: () -> List<StackTraceElement>,
    ): DescendantProcessRecord? {
        if (tid <= 0) return null
        return InternalSnapshotGuard.guarded {
            val status = readProcStatusOrNull(tid) ?: return@guarded null
            if (isExcluded(status.tgid)) return@guarded null
            val stat = readProcStatOrNull(status.tgid) ?: return@guarded null
            affiliated[status.tgid]?.let { existing ->
                if (existing.startTimeTicks == stat.startTimeTicks) {
                    return@guarded existing
                }
            }
            val spawnerStack = resolveParentSpawnerStack(status.ppid, scopeOpen, findSpawnerStack) ?: return@guarded null
            val exe = readLinkOrNull(procRoot.resolve("${status.tgid}/exe"))
            val record =
                DescendantProcessRecord(
                    tgid = status.tgid,
                    parentPid = status.ppid,
                    startTimeTicks = stat.startTimeTicks,
                    executablePath = exe,
                    comm = stat.comm.ifEmpty { null },
                    spawnerStack = spawnerStack,
                )
            affiliated[status.tgid] = record
            record
        }
    }

    fun inspectRemoteFd(
        tgid: Int,
        tid: Int,
        targetFd: Int,
        config: FdClassifierConfig,
        connectTarget: NetworkEndpoint?,
        expectedStartTimeTicks: Long? = affiliated[tgid]?.startTimeTicks,
    ): FdDescriptorTable.ObservedFdMetadataResult? {
        if (tgid <= 0 || tid <= 0 || targetFd < 0) return null
        return InternalSnapshotGuard.guarded {
            when (val pidfdRes = native.process.pidfdOpen(Pid(tgid), 0)) {
                is LinuxNative.SyscallResult.Error ->
                    if (isFallbackErrno(pidfdRes.errno)) {
                        fallbackInspectFromProc(tid, targetFd, config, connectTarget)
                    } else {
                        null
                    }
                is LinuxNative.SyscallResult.Success ->
                    inspectViaPidfd(pidfdRes, tgid, tid, targetFd, config, connectTarget, expectedStartTimeTicks)
            }
        }
    }

    fun isExemptSystemRuntimeRead(
        syscall: Syscall,
        path: String?,
        isWriteLike: Boolean,
        descendantTgid: Int? = null,
    ): Boolean {
        if (isWriteLike || syscall !in EXEMPT_RUNTIME_READ_SYSCALLS) return false
        if (path == null || !path.startsWith('/') || ".." in path.split('/')) return false
        return path in SYSTEM_RUNTIME_READ_PATHS ||
            SYSTEM_RUNTIME_READ_PREFIXES.any { path.startsWith(it) } ||
            isExemptDescendantOwnProcPath(path, descendantTgid)
    }

    fun isExemptHostChildStatRead(
        syscall: Syscall,
        path: String?,
        isWriteLike: Boolean,
    ): Boolean {
        if (isWriteLike || syscall !in EXEMPT_RUNTIME_READ_SYSCALLS || path == null) return false
        return HOST_CHILD_PROC_STAT_REGEX.matches(path)
    }

    private fun isExemptDescendantOwnProcPath(
        path: String,
        descendantTgid: Int?,
    ): Boolean {
        if (descendantTgid == null || descendantTgid <= 0) return false
        return DESCENDANT_PROC_SUFFIXES.any { suffix -> path == "/proc/$descendantTgid$suffix" }
    }

    fun findLiveOrphans(): List<DescendantProcessRecord> =
        InternalSnapshotGuard.guarded {
            affiliated.values
                .filter { record ->
                    val stat = readProcStatOrNull(record.tgid)
                    stat != null &&
                        stat.startTimeTicks == record.startTimeTicks &&
                        stat.state != STATE_ZOMBIE &&
                        stat.state != STATE_DEAD_UPPER &&
                        stat.state != STATE_DEAD_LOWER
                }.sortedBy { it.tgid }
        }

    private fun resolveParentSpawnerStack(
        ppid: Int,
        scopeOpen: Boolean,
        findSpawnerStack: () -> List<StackTraceElement>,
    ): List<StackTraceElement>? =
        when {
            ppid == hostPid -> if (scopeOpen) findSpawnerStack() else null
            else -> affiliated[ppid]?.spawnerStack
        }

    private fun inspectViaPidfd(
        pidfdRes: LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>,
        tgid: Int,
        tid: Int,
        targetFd: Int,
        config: FdClassifierConfig,
        connectTarget: NetworkEndpoint?,
        expectedStartTimeTicks: Long?,
    ): FdDescriptorTable.ObservedFdMetadataResult? {
        val pidfd = pidfdRes.asFd()
        try {
            if (expectedStartTimeTicks != null) {
                val stat = readProcStatOrNull(tgid)
                if (stat == null || stat.startTimeTicks != expectedStartTimeTicks) {
                    return null
                }
            }
            return when (val dupRes = native.process.pidfdGetFd(pidfd, targetFd, 0)) {
                is LinuxNative.SyscallResult.Error ->
                    if (isFallbackErrno(dupRes.errno)) {
                        fallbackInspectFromProc(tid, targetFd, config, connectTarget)
                    } else {
                        null
                    }
                is LinuxNative.SyscallResult.Success -> {
                    val dupFd = dupRes.asFd()
                    try {
                        val linkTarget = readLinkOrNull(procRoot.resolve("$tid/fd/$targetFd"))
                        fdTable.inspectBorrowedUnCached(targetFd, dupFd.value, linkTarget, config, connectTarget)
                    } finally {
                        if (dupFd.isLiveForIo()) {
                            dupFd.close(native.fileSystem)
                        }
                    }
                }
            }
        } finally {
            if (pidfd.isLiveForIo()) {
                pidfd.close(native.fileSystem)
            }
        }
    }

    private fun fallbackInspectFromProc(
        tid: Int,
        targetFd: Int,
        config: FdClassifierConfig,
        connectTarget: NetworkEndpoint?,
    ): FdDescriptorTable.ObservedFdMetadataResult {
        val linkTarget = readLinkOrNull(procRoot.resolve("$tid/fd/$targetFd"))
        val fdinfo = readStringOrNull(procRoot.resolve("$tid/fdinfo/$targetFd"))
        val nonBlockingState: FdNonBlockingState =
            when (val rawFlags = fdinfo?.let(ExecFdLeakScanner::parseFdinfoFlagsOctal)) {
                null -> FdNonBlockingState.Unknown
                else ->
                    if ((rawFlags and NativeConstants.O_NONBLOCK) != 0L) {
                        FdNonBlockingState.NonBlocking
                    } else {
                        FdNonBlockingState.Blocking
                    }
            }
        val nonBlocking =
            when (nonBlockingState) {
                FdNonBlockingState.NonBlocking -> true
                FdNonBlockingState.Blocking,
                FdNonBlockingState.Unknown,
                -> false
            }
        return if (linkTarget == null || nonBlockingState == FdNonBlockingState.Unknown) {
            FdDescriptorTable.ObservedFdMetadataResult.unreadableRemote(
                fd = targetFd,
                nonBlocking = nonBlocking,
                peer = connectTarget,
            )
        } else {
            val isSocket = linkTarget.startsWith(SOCKET_LINK_PREFIX)
            val path =
                if (isSocket && connectTarget?.host?.startsWith(UNIX_HOST_PREFIX) == true) {
                    connectTarget.host.removePrefix(UNIX_HOST_PREFIX)
                } else {
                    linkTarget
                }
            FdDescriptorTable.ObservedFdMetadataResult(
                fd = targetFd,
                kind = classifyFallbackLink(linkTarget, connectTarget, config),
                nonBlocking = nonBlocking,
                path = path,
                peer = connectTarget,
                soCookie = 0L,
                device = 0L,
                inode = parseBracketInode(linkTarget),
                domain = UNKNOWN_RAW,
                sockType = UNKNOWN_RAW,
            )
        }
    }

    private fun classifyFallbackLink(
        linkTarget: String?,
        connectTarget: NetworkEndpoint?,
        config: FdClassifierConfig,
    ): FdKind =
        when {
            linkTarget == null -> FdKind.REGULAR_FILE_APP
            linkTarget.startsWith(SOCKET_LINK_PREFIX) -> FdDescriptorTable.classifySocketPeer(connectTarget, config)
            linkTarget.startsWith(PIPE_LINK_PREFIX) -> FdKind.EVENT_LOOP_SELECTOR
            linkTarget.startsWith(ANON_INODE_PREFIX) ->
                if (FdDescriptorTable.isSelectorAnonInodeTarget(linkTarget)) FdKind.EVENT_LOOP_SELECTOR else FdKind.OTHER
            else -> FdDescriptorTable.classifyFilePath(linkTarget)
        }

    private fun isExcluded(pid: Int): Boolean = pid <= 0 || pid == hostPid || pid in excludedPids || pid == excludedPidProvider()

    private fun isFallbackErrno(errno: Int): Boolean = errno == NativeConstants.EPERM || errno == NativeConstants.ENOSYS || errno == NativeConstants.EACCES

    private fun readProcStatusOrNull(tid: Int): ProcStatus? = readStringOrNull(procRoot.resolve("$tid/status"))?.let(::parseProcStatus)

    private fun readProcStatOrNull(tgid: Int): ProcStat? = readStringOrNull(procRoot.resolve("$tgid/stat"))?.let(::parseProcStat)

    private fun readStringOrNull(path: Path): String? =
        try {
            readString(path)
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }

    private fun readLinkOrNull(path: Path): String? =
        try {
            readSymbolicLink(path).toString()
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }

    internal data class ProcStatus(
        val tgid: Int,
        val ppid: Int,
    )

    internal data class ProcStat(
        val comm: String,
        val state: Char,
        val startTimeTicks: Long,
    )

    companion object {
        private const val STATUS_TGID_PREFIX = "Tgid:"
        private const val STATUS_PPID_PREFIX = "PPid:"
        private const val STATE_ZOMBIE = 'Z'
        private const val STATE_DEAD_UPPER = 'X'
        private const val STATE_DEAD_LOWER = 'x'
        private const val UNKNOWN_RAW = -1
        private const val SOCKET_LINK_PREFIX = "socket:["
        private const val PIPE_LINK_PREFIX = "pipe:["
        private const val ANON_INODE_PREFIX = "anon_inode:"
        private const val UNIX_HOST_PREFIX = "unix:"
        private val SYSTEM_RUNTIME_READ_PATHS =
            setOf(
                "/etc/ld.so.cache",
                "/etc/ld.so.preload",
                "/etc/localtime",
                "/etc/selinux/config",
                "/sys/fs/selinux",
                "/proc/filesystems",
                "/proc/mounts",
                "/proc/self/mounts",
                "/proc/self/mountinfo",
                "/proc/self/maps",
                "/proc/self/fd",
            )

        private val DESCENDANT_PROC_SUFFIXES =
            listOf(
                "/fd",
                "/maps",
                "/mounts",
                "/mountinfo",
                "/stat",
            )

        private val HOST_CHILD_PROC_STAT_REGEX = Regex("^/proc/[1-9][0-9]*/stat$")

        private val SYSTEM_RUNTIME_READ_PREFIXES =
            listOf(
                "/lib/",
                "/lib64/",
                "/usr/lib/",
                "/usr/lib64/",
                "/usr/share/locale/",
                "/usr/share/coreutils/locales/",
                "/usr/share/zoneinfo/",
            )

        private val EXEMPT_RUNTIME_READ_SYSCALLS =
            setOf(
                Syscall.OPEN,
                Syscall.OPENAT,
                Syscall.OPENAT2,
                Syscall.READ,
                Syscall.READV,
                Syscall.PREAD64,
                Syscall.PREADV,
                Syscall.PREADV2,
                Syscall.STATX,
                Syscall.FSTATAT,
                Syscall.ACCESS,
                Syscall.FACCESSAT,
                Syscall.FACCESSAT2,
                Syscall.GETDENTS64,
                Syscall.MMAP,
            )

        internal fun syntheticFrame(record: DescendantProcessRecord): StackTraceElement = StackTraceElement("<descendant>", "pid=${record.tgid} comm=${record.comm ?: "?"}", null, -1)

        internal fun buildOrphanedViolation(
            orphan: DescendantProcessRecord,
            scopeName: String,
        ): dev.mazewall.kernelhound.api.KernelViolation {
            val current = Thread.currentThread()
            val label = orphan.executablePath ?: orphan.comm ?: "<unknown>"
            val stack = listOf(syntheticFrame(orphan)) + orphan.spawnerStack
            return dev.mazewall.kernelhound.api.KernelViolation(
                rule = dev.mazewall.kernelhound.api.ViolationRule.ORPHANED_SUBPROCESS,
                syscallName = "scope-close",
                syscallNumber = -1,
                thread =
                    dev.mazewall.kernelhound.api.ViolationThread(
                        tid = orphan.tgid,
                        logicalThreadId = current.threadId(),
                        threadName = current.name,
                        isVirtualThread = current.isVirtual,
                    ),
                timing =
                    dev.mazewall.kernelhound.api
                        .ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
                fdMetadata = null,
                detail = "Orphaned live subprocess pid=${orphan.tgid} (ppid=${orphan.parentPid}, cmd=$label) survived scope '$scopeName' close",
                stackTrace = stack,
            )
        }

        internal fun parseProcStatus(content: String): ProcStatus? {
            var tgid: Int? = null
            var ppid: Int? = null
            for (line in content.lineSequence()) {
                when {
                    line.startsWith(STATUS_TGID_PREFIX) -> tgid = line.removePrefix(STATUS_TGID_PREFIX).trim().toIntOrNull()
                    line.startsWith(STATUS_PPID_PREFIX) -> ppid = line.removePrefix(STATUS_PPID_PREFIX).trim().toIntOrNull()
                }
            }
            val resolvedTgid = tgid ?: return null
            val resolvedPpid = ppid ?: return null
            return if (resolvedTgid > 0 && resolvedPpid >= 0) ProcStatus(resolvedTgid, resolvedPpid) else null
        }

        internal fun parseProcStat(line: String): ProcStat? =
            when (val result = ProcStatParser.parse(line)) {
                is ProcStatResult.Parsed ->
                    ProcStat(
                        comm = result.comm,
                        state = result.state,
                        startTimeTicks = result.startTimeTicks,
                    )
                ProcStatResult.Unavailable,
                ProcStatResult.Malformed,
                -> null
            }

        private fun parseBracketInode(linkTarget: String): Long {
            val open = linkTarget.indexOf('[')
            val close = linkTarget.lastIndexOf(']')
            if (open < 0 || close <= open + 1) return 0L
            return linkTarget.substring(open + 1, close).toLongOrNull() ?: 0L
        }
    }
}
