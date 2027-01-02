package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.kernelhound.internal.scoped.ProcReadlink
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.io.File
import java.io.IOException
import java.nio.file.InvalidPathException
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class DiscoveredJimageFd(
    val fd: Int,
    val dev: Long,
    val ino: Long,
    val realPath: String,
)

internal enum class ParentProcessMembership {
    IN_PARENT,
    NOT_IN_PARENT,
    UNKNOWN,
}

internal sealed interface JimageState {
    data class Active(
        val fd: Int,
    ) : JimageState

    data object Revoked : JimageState
}

/**
 * Discovers and re-verifies HotSpot's bootstrap `O_RDONLY` `lib/modules` (`jimage`) descriptor inside
 * the parent JVM before `TSYNC`, because Landlock's `hook_ptrace_access_check` blocks a confined daemon
 * child from reading `/proc/<parentPid>/fd/<fd>`.
 */
internal object JimageFdDiscovery {
    private const val LINK_BUFFER_BYTES = 4_096L
    private const val ALIGN_8 = 8L
    private const val O_ACCMODE_MASK = 3L

    internal fun resolveJimageRealPath(javaHome: String? = System.getProperty("java.home")): String? {
        if (javaHome.isNullOrBlank()) return null
        return try {
            Path.of(javaHome, "lib", "modules").toRealPath().toString()
        } catch (_: IOException) {
            null
        } catch (_: InvalidPathException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    fun discover(
        native: NativeEngine,
        javaHome: String? = System.getProperty("java.home"),
    ): DiscoveredJimageFd? {
        val realPath = resolveJimageRealPath(javaHome) ?: return null
        val fds =
            File("/proc/self/fd")
                .list()
                ?.mapNotNull { it.toIntOrNull() }
                ?.filter { it >= 0 }
                ?.sorted()
                ?: return null
        return NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
            val linkBuf = arena.allocate(LINK_BUFFER_BYTES, 1L)
            fds.firstNotNullOfOrNull { fd -> inspectIfJimageFd(native, arena, fd, realPath, statBuf, linkBuf) }
        }
    }

    private fun inspectIfJimageFd(
        native: NativeEngine,
        arena: NativeArena,
        fd: Int,
        realPath: String,
        statBuf: ManagedSegment,
        linkBuf: ManagedSegment,
    ): DiscoveredJimageFd? {
        val link = ProcReadlink.read(native, arena, "/proc/self/fd/$fd", linkBuf)
        val token = FileDescriptor.generic(fd)
        val matchesPath = link == realPath
        val statOk = matchesPath && native.fileSystem.fstat(token, statBuf) is LinuxNative.SyscallResult.Success
        val isRegular = statOk && (statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT) == NativeConstants.S_IFREG
        val flRes = if (isRegular) native.raw.fcntl(token, NativeConstants.F_GETFL, 0L) else null
        val isReadOnly = flRes is LinuxNative.SyscallResult.Success && (flRes.value and O_ACCMODE_MASK) == NativeConstants.O_RDONLY.toLong()
        return if (isReadOnly) {
            DiscoveredJimageFd(
                fd = fd,
                dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET),
                ino = statBuf.readLong(Layouts.STAT_INO_OFFSET),
                realPath = realPath,
            )
        } else {
            null
        }
    }

    fun verifyUnchanged(
        native: NativeEngine,
        expected: DiscoveredJimageFd,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
            val linkBuf = arena.allocate(LINK_BUFFER_BYTES, 1L)
            val link = ProcReadlink.read(native, arena, "/proc/self/fd/${expected.fd}", linkBuf)
            val token = FileDescriptor.generic(expected.fd)
            val statOk = native.fileSystem.fstat(token, statBuf) is LinuxNative.SyscallResult.Success
            val flRes = native.raw.fcntl(token, NativeConstants.F_GETFL, 0L)
            link == expected.realPath &&
                statOk &&
                (statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT) == NativeConstants.S_IFREG &&
                statBuf.readLong(Layouts.STAT_DEV_OFFSET) == expected.dev &&
                statBuf.readLong(Layouts.STAT_INO_OFFSET) == expected.ino &&
                flRes is LinuxNative.SyscallResult.Success &&
                (flRes.value and O_ACCMODE_MASK) == NativeConstants.O_RDONLY.toLong()
        }
}

/**
 * Out-of-process tracker inside `TestSupervisorDaemonMode` for the parent JVM's bootstrap `lib/modules`
 * FD. Revokes permanently whenever kernel cBPF reports `close`, `dup2`, `dup3`, or `close_range` (without
 * `CLOSE_RANGE_CLOEXEC`) targeting `activeFd` from a thread that is not proven to be a forked child.
 */
internal class JimageFdTracker(
    private val native: NativeEngine,
    arch: Arch,
    private val parentPid: Int,
    initialJimageFd: Int,
) {
    private val pread64Nr: Int = Syscall.PREAD64.numberFor(arch)
    private val closeNr: Int = Syscall.CLOSE.numberFor(arch)
    private val dup2Nr: Int = dup2SyscallNumber(arch)
    private val dup3Nr: Int = dup3SyscallNumber(arch)
    private val closeRangeNr: Int = NativeConstants.SYS_CLOSE_RANGE.toInt()

    private var state: JimageState = if (initialJimageFd >= 0) JimageState.Active(initialJimageFd) else JimageState.Revoked

    internal fun stateForTest(): JimageState = state

    internal fun activeFdForTest(): Int =
        when (val current = state) {
            is JimageState.Active -> current.fd
            JimageState.Revoked -> -1
        }

    fun revoke() {
        state = JimageState.Revoked
    }

    fun isRevocationSyscall(nr: Int): Boolean = nr == closeNr || (dup2Nr >= 0 && nr == dup2Nr) || nr == dup3Nr || nr == closeRangeNr

    fun handleRevocationSyscall(
        nr: Int,
        pid: Int,
        notifBuf: ManagedSegment,
        arena: NativeArena? = null,
        pathBuf: ManagedSegment? = null,
    ) {
        val activeFd =
            when (val current = state) {
                is JimageState.Active -> current.fd
                JimageState.Revoked -> return
            }
        val arg0 = notifBuf.readLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET)
        val arg1 = notifBuf.readLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + Long.SIZE_BYTES)
        val arg2 = notifBuf.readLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + 2L * Long.SIZE_BYTES)
        val targetsActiveFd =
            when {
                nr == closeNr -> arg0.toInt() == activeFd
                (dup2Nr >= 0 && nr == dup2Nr) || nr == dup3Nr -> arg1.toInt() == activeFd
                nr == closeRangeNr ->
                    (arg2.toInt() and NativeConstants.CLOSE_RANGE_CLOEXEC) == 0 &&
                        activeFd.toUInt() in arg0.toUInt()..arg1.toUInt()
                else -> false
            }
        if (!targetsActiveFd) return
        when (membershipOf(pid, arena, pathBuf)) {
            ParentProcessMembership.NOT_IN_PARENT -> Unit
            ParentProcessMembership.IN_PARENT,
            ParentProcessMembership.UNKNOWN,
            -> revoke()
        }
    }

    fun shouldBypassPread64(
        nr: Int,
        pid: Int,
        arg0: Long,
        arena: NativeArena? = null,
        pathBuf: ManagedSegment? = null,
    ): Boolean {
        val activeFd =
            when (val current = state) {
                is JimageState.Active -> current.fd
                JimageState.Revoked -> return false
            }
        if (nr != pread64Nr || pread64Nr < 0 || arg0 != activeFd.toLong()) return false
        return membershipOf(pid, arena, pathBuf) == ParentProcessMembership.IN_PARENT
    }

    private fun membershipOf(
        tid: Int,
        arenaOverride: NativeArena? = null,
        pathBufOverride: ManagedSegment? = null,
    ): ParentProcessMembership {
        if (parentPid <= 0 || tid == parentPid) return ParentProcessMembership.IN_PARENT
        val path = "/proc/$parentPid/task/$tid/status"
        return when {
            pathBufOverride != null -> {
                writeNullTerminatedAscii(pathBufOverride, path)
                probeProcTaskStatus(pathBufOverride)
            }
            arenaOverride != null -> {
                val pathBuf = arenaOverride.allocate(PROC_STATUS_PATH_BYTES, 1L)
                writeNullTerminatedAscii(pathBuf, path)
                probeProcTaskStatus(pathBuf)
            }
            else ->
                NativeArena.ofConfined().use { arena ->
                    probeProcTaskStatus(arena.allocateFrom(path))
                }
        }
    }

    private fun probeProcTaskStatus(pathSegment: ManagedSegment): ParentProcessMembership {
        val res =
            native.fileSystem.open(
                pathSegment,
                OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                0,
            )
        return when (res) {
            is LinuxNative.SyscallResult.Success -> {
                res.getFdOrThrow("proc task status", FileDescriptorRole.Generic).close(native.fileSystem)
                ParentProcessMembership.IN_PARENT
            }
            is LinuxNative.SyscallResult.Error ->
                if (res.errno == NativeConstants.ENOENT) {
                    ParentProcessMembership.NOT_IN_PARENT
                } else {
                    ParentProcessMembership.UNKNOWN
                }
        }
    }

    private fun writeNullTerminatedAscii(
        target: ManagedSegment,
        value: String,
    ) {
        val length = value.length
        require(length + 1L <= target.byteSize()) { "Path exceeds reusable proc status buffer: $value" }
        for (i in 0 until length) {
            target.writeByte(i.toLong(), value[i].code.toByte())
        }
        target.writeByte(length.toLong(), 0)
    }

    companion object {
        private const val PROC_STATUS_PATH_BYTES: Long = 128L
        internal const val AMD64_DUP2_NR: Int = 33
        internal const val AMD64_DUP3_NR: Int = 292
        internal const val AARCH64_DUP3_NR: Int = 24

        internal fun dup2SyscallNumber(arch: Arch): Int =
            when (arch) {
                Arch.AMD64 -> AMD64_DUP2_NR
                Arch.AARCH64 -> -1
            }

        internal fun dup3SyscallNumber(arch: Arch): Int =
            when (arch) {
                Arch.AMD64 -> AMD64_DUP3_NR
                Arch.AARCH64 -> AARCH64_DUP3_NR
            }
    }
}
