@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.kernelhound.api.GrantedDescriptorIdentity
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.asFd
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Syscall
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal object GrantedDescriptorSupport {
    private const val HEX_RADIX = 16
    private const val STATX_FLAGS_ARG_INDEX = 2
    private const val FSTATAT_FLAGS_ARG_INDEX = 3
    private val SELF_PID: Long = ProcessHandle.current().pid()
    private val PROC_SELF_FD_REGEX: Regex = Regex("^/proc/(?:self|$SELF_PID)/fd/([0-9]+)$")

    fun isNonZeroIdentity(identity: GrantedDescriptorIdentity): Boolean = identity.device != 0L || identity.inode != 0L

    fun isEmptyPathStatSyscall(
        syscall: Syscall,
        args: LongArray,
    ): Boolean {
        val flagIdx =
            if (syscall == Syscall.STATX) {
                STATX_FLAGS_ARG_INDEX
            } else if (syscall == Syscall.FSTATAT) {
                FSTATAT_FLAGS_ARG_INDEX
            } else {
                return false
            }
        val flags = args.getOrElse(flagIdx) { 0L }.toInt()
        return (flags and NativeConstants.AT_EMPTY_PATH) != 0
    }

    /**
     * Inspects `args[0]` for `newfstatat`/`statx` carrying `AT_EMPTY_PATH`.
     * `pathOperand` has not yet been read during `inspectFdResultForNotif`; evaluation still
     * requires both `hasAtEmptyPathFlag == true` and `pathOperand == ""`.
     */
    fun inspectEmptyPathStatFd(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
    ): FdDescriptorTable.ObservedFdMetadataResult? {
        val statFd = ctx.args.getOrElse(0) { -1L }.toInt()
        return if (statFd >= 0) ctx.fdTable.inspect(statFd, classifierConfig, null, cacheObservedTarget = false) else null
    }

    fun parseProcSelfFdTarget(path: String?): Int? {
        if (path == null) return null
        val match = PROC_SELF_FD_REGEX.matchEntire(path) ?: return null
        return match.groupValues[1].toIntOrNull()?.takeIf { it >= 0 }
    }

    fun fstatRegularDescriptorIdentity(
        native: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        label: String,
    ): GrantedDescriptorIdentity =
        NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            when (val res = native.fileSystem.fstat(fd, statBuf)) {
                is LinuxNative.SyscallResult.Error ->
                    error("fstat failed for $label (errno=${res.errno})")
                is LinuxNative.SyscallResult.Success -> {
                    val fileType = statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                    require(fileType == NativeConstants.S_IFREG) {
                        "$label must reference a regular file (file type=0x${fileType.toString(HEX_RADIX)})"
                    }
                    val dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET)
                    val ino = statBuf.readLong(Layouts.STAT_INO_OFFSET)
                    check(dev != 0L || ino != 0L) {
                        "fstat returned zero (st_dev, st_ino) for $label"
                    }
                    GrantedDescriptorIdentity(device = dev, inode = ino)
                }
            }
        }

    fun probeRegularFilePathIdentity(path: Path): GrantedDescriptorIdentity {
        val raw = path.toString()
        require(raw.isNotBlank()) { "allowGrantedRegularFiles entry must not be blank" }
        require('\u0000' !in raw) { "allowGrantedRegularFiles entry must not contain NUL bytes" }
        return InternalSnapshotGuard.guarded {
            val native = LinuxNative.snapshot()
            NativeArena.ofConfined().use { arena ->
                val flags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_NOFOLLOW or NativeConstants.O_CLOEXEC)
                when (val openRes = native.fileSystem.open(arena.allocateFrom(raw), flags)) {
                    is LinuxNative.SyscallResult.Error ->
                        throw IllegalArgumentException(
                            "allowGrantedRegularFiles target '$path' could not be opened without following symlinks (errno=${openRes.errno})",
                        )
                    is LinuxNative.SyscallResult.Success -> {
                        val owned = openRes.asFd()
                        val retirement = ResourceRetirement()
                        var identity: GrantedDescriptorIdentity? = null
                        retirement.attempt {
                            identity = fstatRegularDescriptorIdentity(native, owned, "allowGrantedRegularFiles('$path')")
                        }
                        retirement.attempt {
                            owned.close(native.fileSystem)
                        }
                        retirement.finish()
                        checkNotNull(identity)
                    }
                }
            }
        }
    }

    /**
     * Probes `(st_dev, st_ino)` for `/proc/(self|<selfPid>)/fd/<N>` prior to `Continue`.
     * Under same-process `seccomp_unotify`, another thread could theoretically recycle FD `<N>`
     * between this `fstat` and tracee `openat` completion (a same-process `Continue` FD-recycle
     * TOCTOU window that this user-space pre-flight probe cannot atomically eliminate).
     */
    fun probeProcSelfFdIdentityOrNull(
        native: NativeEngine,
        path: String?,
    ): GrantedDescriptorIdentity? {
        val fd = parseProcSelfFdTarget(path) ?: return null
        return InternalSnapshotGuard.guarded {
            NativeArena.ofConfined().use { arena ->
                val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                val token = FileDescriptor.generic(fd)
                if (native.fileSystem.fstat(token, statBuf) !is LinuxNative.SyscallResult.Success) {
                    return@guarded null
                }
                val fileType = statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                if (fileType != NativeConstants.S_IFREG) {
                    return@guarded null
                }
                val dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET)
                val ino = statBuf.readLong(Layouts.STAT_INO_OFFSET)
                if (dev == 0L && ino == 0L) null else GrantedDescriptorIdentity(device = dev, inode = ino)
            }
        }
    }

    /**
     * Validates only the leaf [dir] entry (existence, directory type, non-symlink via
     * `NOFOLLOW_LINKS`) — it does not inspect intermediate ancestor directories or descendants
     * eagerly at registration time. At syscall evaluation time, write-intent path syscalls
     * run `AllowedWritePathGuard` under `InternalSnapshotGuard` to catch pre-existing parent and
     * (where the syscall dereferences the leaf) leaf/chained/dangling symlink escapes outside the
     * allowed prefixes; concurrent symlink swaps occurring after `seccomp_unotify` inspection
     * remain an inherent kernel TOCTOU boundary.
     */
    fun validateScratchDirectoryPrefixes(dir: Path): Set<String> {
        val raw = dir.toString()
        require(raw.isNotBlank()) { "allowScratchDir must not be blank" }
        require('\u0000' !in raw) { "allowScratchDir must not contain NUL bytes" }
        return InternalSnapshotGuard.guarded {
            require(!Files.isSymbolicLink(dir)) { "allowScratchDir must not be a symlink: '$dir'" }
            require(Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) { "allowScratchDir does not exist: '$dir'" }
            require(Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) { "allowScratchDir must be a directory: '$dir'" }
            val normalized = dir.toAbsolutePath().normalize().toString()
            val real = dir.toRealPath().toString()
            linkedSetOf(normalized, real)
        }
    }
}
