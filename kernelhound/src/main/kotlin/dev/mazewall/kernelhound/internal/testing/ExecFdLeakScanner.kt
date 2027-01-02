@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FileDescriptor
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Scans `/proc/self/fd` (via `fcntl(F_GETFD)`) or `/proc/<tid>/fd` + `/proc/<tid>/fdinfo/<fd>`
 * (octal `flags:` vs `O_CLOEXEC`) under [InternalSnapshotGuard] for descriptors `> 2` that would
 * survive `execve(2)` / `execveat(2)`.
 */
internal object ExecFdLeakScanner {
    private const val STDERR_FD = 2
    private const val OCTAL_RADIX = 8
    private const val FDINFO_FLAGS_PREFIX = "flags:"

    private val PROC_SELF_FD: Path = Path.of("/proc/self/fd")
    private val CURRENT_PROC_FD_DIR: Path = Path.of("/proc/${ProcessHandle.current().pid()}/fd")

    fun scanSelfExecFds(
        native: NativeEngine,
        fdDir: Path = PROC_SELF_FD,
        readLink: (Path) -> Path = Files::readSymbolicLink,
        getFdFlags: (Int) -> FdFlagProbe = { fd -> probeFdFlags(native, fd) },
        selfProcFdDir: Path? = if (fdDir == PROC_SELF_FD) CURRENT_PROC_FD_DIR else null,
        guardCheck: () -> Unit = {},
    ): List<IoBoundaryEffectRules.ExecFdLeak> =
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

    fun scanChildExecFds(
        tid: Int,
        fdDir: Path = Path.of("/proc/$tid/fd"),
        fdinfoDir: Path = Path.of("/proc/$tid/fdinfo"),
        readLink: (Path) -> Path = Files::readSymbolicLink,
        readFdinfo: (Path) -> String = Files::readString,
        guardCheck: () -> Unit = {},
    ): List<IoBoundaryEffectRules.ExecFdLeak> =
        InternalSnapshotGuard.guarded {
            guardCheck()
            try {
                scanChildDirectory(tid, fdDir, fdinfoDir, readLink, readFdinfo)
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

    internal fun parseFdinfoFlagsOctal(content: String): Long? {
        val raw =
            content
                .lineSequence()
                .firstOrNull { it.startsWith(FDINFO_FLAGS_PREFIX) }
                ?.removePrefix(FDINFO_FLAGS_PREFIX)
                ?.trim()
        return raw?.takeIf { it.isNotEmpty() && it.all { ch -> ch in '0'..'7' } }?.toLongOrNull(OCTAL_RADIX)
    }

    private fun scanDirectoryForNonCloexec(
        fdDir: Path,
        readLink: (Path) -> Path,
        getFdFlags: (Int) -> FdFlagProbe,
        selfProcFdText: String?,
    ): List<IoBoundaryEffectRules.ExecFdLeak> {
        val useFdDelta = fdDir == PROC_SELF_FD && selfProcFdText != null
        val fdsBeforeStream = if (useFdDelta) snapshotOpenFdNumbers(fdDir) else emptySet()
        val leaks = ArrayList<IoBoundaryEffectRules.ExecFdLeak>()
        Files.newDirectoryStream(fdDir).use { stream ->
            for (entry in stream) {
                inspectDirectoryEntry(entry, useFdDelta, fdsBeforeStream, readLink, getFdFlags, selfProcFdText)?.let(leaks::add)
            }
        }
        leaks.sortBy { it.fd }
        return leaks
    }

    private fun inspectDirectoryEntry(
        entry: Path,
        useFdDelta: Boolean,
        fdsBeforeStream: Set<Int>,
        readLink: (Path) -> Path,
        getFdFlags: (Int) -> FdFlagProbe,
        selfProcFdText: String?,
    ): IoBoundaryEffectRules.ExecFdLeak? {
        val fd = entry.fileName.toString().toIntOrNull()
        if (fd == null || fd <= STDERR_FD || (useFdDelta && fd !in fdsBeforeStream)) return null
        val target = readFdLinkTargetOrNull(entry, readLink)
        val isSelfDir = !useFdDelta && target != null && selfProcFdText != null && target == selfProcFdText
        return if (isSelfDir) null else inspectExecFd(fd, target, getFdFlags(fd))
    }

    private fun snapshotOpenFdNumbers(fdDir: Path): Set<Int> {
        val names = fdDir.toFile().list() ?: return emptySet()
        val out = HashSet<Int>(names.size)
        for (name in names) {
            name.toIntOrNull()?.let(out::add)
        }
        return out
    }

    private fun scanChildDirectory(
        tid: Int,
        fdDir: Path,
        fdinfoDir: Path,
        readLink: (Path) -> Path,
        readFdinfo: (Path) -> String,
    ): List<IoBoundaryEffectRules.ExecFdLeak> {
        val leaks = ArrayList<IoBoundaryEffectRules.ExecFdLeak>()
        Files.newDirectoryStream(fdDir).use { stream ->
            for (entry in stream) {
                val fd = entry.fileName.toString().toIntOrNull()
                if (fd != null && fd > STDERR_FD) {
                    val target = readFdLinkTargetOrNull(entry, readLink)
                    inspectChildExecFd(tid, fd, target, fdinfoDir.resolve(fd.toString()), readFdinfo)?.let(leaks::add)
                }
            }
        }
        leaks.sortBy { it.fd }
        return leaks
    }

    private fun inspectChildExecFd(
        tid: Int,
        fd: Int,
        target: String?,
        fdinfoPath: Path,
        readFdinfo: (Path) -> String,
    ): IoBoundaryEffectRules.ExecFdLeak? {
        val label = target ?: "<unreadable-target>"
        val readFailure =
            try {
                val content = readFdinfo(fdinfoPath)
                return evaluateChildFdinfoContent(tid, fd, target, fdinfoPath, content)
            } catch (ex: IOException) {
                ex.javaClass.simpleName
            } catch (ex: SecurityException) {
                ex.javaClass.simpleName
            } catch (ex: UnsupportedOperationException) {
                ex.javaClass.simpleName
            }
        return IoBoundaryEffectRules.ExecFdLeak(
            fd,
            "Failed to read $fdinfoPath for child tid=$tid ($label) at exec (fail-closed): $readFailure",
        )
    }

    private fun evaluateChildFdinfoContent(
        tid: Int,
        fd: Int,
        target: String?,
        fdinfoPath: Path,
        content: String,
    ): IoBoundaryEffectRules.ExecFdLeak? {
        val label = target ?: "<unreadable-target>"
        val flags = parseFdinfoFlagsOctal(content)
        return when {
            flags == null ->
                IoBoundaryEffectRules.ExecFdLeak(
                    fd,
                    "Malformed or missing octal flags line in $fdinfoPath for child tid=$tid ($label) at exec (fail-closed)",
                )
            (flags and NativeConstants.O_CLOEXEC.toLong()) == 0L ->
                IoBoundaryEffectRules.ExecFdLeak(
                    fd,
                    "Child tid=$tid descriptor fd=$fd ($label, kind=${target?.let(::classifyExecFdTarget) ?: "unknown"}) lacks O_CLOEXEC at exec",
                )
            else -> null
        }
    }

    private fun inspectExecFd(
        fd: Int,
        target: String?,
        probe: FdFlagProbe,
    ): IoBoundaryEffectRules.ExecFdLeak? =
        when (probe) {
            is FdFlagProbe.Flags ->
                if ((probe.value and NativeConstants.FD_CLOEXEC) == 0) {
                    val desc = target ?: "<unreadable-target>"
                    val kind = target?.let(::classifyExecFdTarget) ?: "unknown"
                    IoBoundaryEffectRules.ExecFdLeak(fd, "Descriptor fd=$fd ($desc, kind=$kind) lacks FD_CLOEXEC at exec")
                } else {
                    null
                }
            // EBADF from a concurrent close fails closed by design (the directory stream's own FD is skipped above).
            is FdFlagProbe.Error ->
                IoBoundaryEffectRules.ExecFdLeak(fd, "fcntl(fd=$fd, F_GETFD) failed with errno=${probe.errno} at exec (fail-closed)")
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
    ): IoBoundaryEffectRules.ExecFdLeak =
        IoBoundaryEffectRules.ExecFdLeak(
            fd = -1,
            detail = "Failed to scan $fdDir for non-CLOEXEC descriptors at exec (fail-closed): ${cause.javaClass.simpleName}: ${cause.message ?: "no detail"}",
        )
}
