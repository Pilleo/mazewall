package dev.mazewall.ffi.enforcer.internal

import dev.mazewall.enforcer.internal.supervisor.ConfinedHelperRejection
import dev.mazewall.enforcer.internal.supervisor.SupervisorDescriptorResult
import dev.mazewall.enforcer.internal.supervisor.SupervisorOwnedFd
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.syscall.Arch
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

internal object LiveWriteOpenPolicy {
    private const val O_ACCMODE: Int = 0x3
    private const val O_DSYNC_BIT: Int = 0x1000
    private const val O_SYNC_BIT: Int = 0x101000
    const val MAX_CREATE_MODE: Int = 0x1B6 // 0666
    const val HEX_RADIX: Int = 16

    fun allowedOptionalWriteFlags(arch: Arch): Int {
        val archFlags = NativeConstants.openFlagsFor(arch)
        return NativeConstants.O_CREAT or
            NativeConstants.O_TRUNC or
            NativeConstants.O_APPEND or
            O_SYNC_BIT or
            O_DSYNC_BIT or
            NativeConstants.O_CLOEXEC or
            archFlags.nofollow or
            archFlags.largefile
    }

    fun isAllowedWriteOpenFlags(
        rawFlags: Int,
        arch: Arch = Arch.current(),
    ): Boolean {
        val accessMode = rawFlags and O_ACCMODE
        val archFlags = NativeConstants.openFlagsFor(arch)
        val hasValidAccess = accessMode == NativeConstants.O_WRONLY || accessMode == NativeConstants.O_RDWR
        val hasForbiddenSpecial =
            (rawFlags and archFlags.directory) != 0 ||
                (rawFlags and archFlags.tmpfile) == archFlags.tmpfile ||
                (rawFlags and NativeConstants.O_PATH) != 0
        var remaining = rawFlags and O_ACCMODE.inv()
        if ((remaining and O_SYNC_BIT) == O_SYNC_BIT) {
            remaining = remaining and O_SYNC_BIT.inv()
        } else if ((remaining and O_DSYNC_BIT) != 0) {
            remaining = remaining and O_DSYNC_BIT.inv()
        }
        val simpleAllowed =
            NativeConstants.O_CREAT or
                NativeConstants.O_TRUNC or
                NativeConstants.O_APPEND or
                NativeConstants.O_CLOEXEC or
                archFlags.nofollow or
                archFlags.largefile
        return hasValidAccess && !hasForbiddenSpecial && (remaining and simpleAllowed.inv()) == 0
    }

    fun isAllowedWriteOpenFlagsAnySupportedArch(rawFlags: Int): Boolean = isAllowedWriteOpenFlags(rawFlags, Arch.AMD64) || isAllowedWriteOpenFlags(rawFlags, Arch.AARCH64)

    fun isAllowedAppendOnlyWriteOpenFlags(
        rawFlags: Int,
        arch: Arch = Arch.current(),
    ): Boolean =
        isAllowedWriteOpenFlags(rawFlags, arch) &&
            (rawFlags and O_ACCMODE) == NativeConstants.O_WRONLY &&
            (rawFlags and NativeConstants.O_APPEND) != 0 &&
            (rawFlags and NativeConstants.O_TRUNC) == 0

    fun isAllowedReadOpenFlags(
        rawFlags: Int,
        arch: Arch = Arch.current(),
    ): Boolean {
        val archFlags = NativeConstants.openFlagsFor(arch)
        val allowed = NativeConstants.O_CLOEXEC or archFlags.largefile or archFlags.nofollow
        return (rawFlags and allowed.inv()) == 0
    }

    fun effectiveOpenMode(
        rawFlags: Int,
        rawMode: Long,
        arch: Arch = Arch.current(),
    ): Long {
        val archFlags = NativeConstants.openFlagsFor(arch)
        val hasCreate = (rawFlags and NativeConstants.O_CREAT) != 0
        val hasTmpfile = (rawFlags and archFlags.tmpfile) == archFlags.tmpfile
        return if (hasCreate || hasTmpfile) rawMode else 0L
    }
}

internal fun duplicateHelperResource(
    source: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
    native: NativeEngine,
): SupervisorOwnedFd =
    when (val result = native.raw.fcntl(source, NativeConstants.F_DUPFD_CLOEXEC, 0)) {
        is LinuxNative.SyscallResult.Success -> SupervisorOwnedFd(result.getFdOrThrow("duplicate helper resource", FileDescriptorRole.OPath), native.fileSystem)
        is LinuxNative.SyscallResult.Error -> throw ConfinedHelperRejection.nativeFailure("duplicate helper resource", result.errno)
    }

internal class OwnedProcFdReopen(
    private val native: NativeEngine,
    private val attributes: (Path) -> BasicFileAttributes,
) {
    fun acquire(
        root: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
        relative: String,
    ): SupervisorDescriptorResult {
        require(relative.isNotEmpty() && !relative.startsWith('/') && relative.split('/').none { it == ".." }) {
            "Expected a nonempty beneath-root suffix without parent traversal"
        }
        check(root.isLiveForIo()) { "Acquisition root has retired" }
        return NativeArena.ofConfined().use { arena ->
            val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
            how.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, (NativeConstants.O_PATH or NativeConstants.O_CLOEXEC).toLong())
            how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, 0L)
            how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, NativeConstants.RESOLVE_BENEATH or NO_XDEV or NO_MAGICLINKS or NO_SYMLINKS)
            SupervisorDescriptorResult.from(native.fileSystem.openat2(root, arena.allocateFrom(relative), how, Layouts.OPEN_HOW_SIZE), native)
        }
    }

    fun reopenRegular(
        pinned: SupervisorOwnedFd,
        proc: SupervisorOwnedFd,
    ): SupervisorDescriptorResult {
        check(pinned.handle.isLiveForIo() && proc.handle.isLiveForIo()) { "Pinned object or trusted proc directory has retired" }
        val before = regularKey(pinned)
        val result = NativeArena.ofConfined().use { arena ->
            SupervisorDescriptorResult.from(
                native.fileSystem.openat(proc.handle, arena.allocateFrom(pinned.handle.value.toString()), OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC), 0),
                native,
            )
        }
        if (result is SupervisorDescriptorResult.Opened) {
            ResourceRetirement.runWithRollback(
                action = {
                    require(regularKey(pinned) == before && regularKey(result.descriptor) == before) { "Pinned/readable object identity changed" }
                },
                rollback = result.descriptor::retire,
            )
        }
        return result
    }

    fun openWrite(
        root: FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned>,
        relative: String,
        requestedFlags: Int,
        requestedMode: Int,
    ): SupervisorDescriptorResult {
        require(relative.isNotEmpty() && !relative.startsWith('/') && relative.split('/').none { it.isEmpty() || it == "." || it == ".." || '\u0000' in it }) {
            "Expected a nonempty beneath-root write suffix without parent traversal"
        }
        require(LiveWriteOpenPolicy.isAllowedWriteOpenFlags(requestedFlags)) {
            "Disallowed write open flags: 0x${requestedFlags.toUInt().toString(LiveWriteOpenPolicy.HEX_RADIX)}"
        }
        check(root.isLiveForIo()) { "Write root has retired" }
        val archFlags = NativeConstants.openFlagsFor(Arch.current())
        val openFlags = requestedFlags or NativeConstants.O_CLOEXEC or archFlags.nofollow or NativeConstants.O_NONBLOCK.toInt()
        val mode = if ((requestedFlags and NativeConstants.O_CREAT) != 0) requestedMode and LiveWriteOpenPolicy.MAX_CREATE_MODE else 0
        val result = NativeArena.ofConfined().use { arena ->
            val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
            how.writeLong(Layouts.OPEN_HOW_FLAGS_OFFSET, openFlags.toLong() and 0xffff_ffffL)
            how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, mode.toLong() and 0xffff_ffffL)
            how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, NativeConstants.RESOLVE_BENEATH or NO_XDEV or NO_MAGICLINKS or NO_SYMLINKS)
            SupervisorDescriptorResult.from(native.fileSystem.openat2(root, arena.allocateFrom(relative), how, Layouts.OPEN_HOW_SIZE), native)
        }
        if (result is SupervisorDescriptorResult.Opened) {
            ResourceRetirement.runWithRollback(
                action = {
                    val _ = regularKey(result.descriptor)
                    clearNonBlock(result.descriptor)
                },
                rollback = result.descriptor::retire,
            )
        }
        return result
    }

    private fun clearNonBlock(owner: SupervisorOwnedFd) {
        val current = when (val got = native.raw.fcntl(owner.handle, NativeConstants.F_GETFL, 0L)) {
            is LinuxNative.SyscallResult.Success -> got.value
            is LinuxNative.SyscallResult.Error -> throw ConfinedHelperRejection.nativeFailure("fcntl(F_GETFL) on write fd", got.errno)
        }
        if ((current and NativeConstants.O_NONBLOCK) != 0L) {
            when (val set = native.raw.fcntl(owner.handle, NativeConstants.F_SETFL, current and NativeConstants.O_NONBLOCK.inv())) {
                is LinuxNative.SyscallResult.Success -> Unit
                is LinuxNative.SyscallResult.Error -> throw ConfinedHelperRejection.nativeFailure("fcntl(F_SETFL) clear O_NONBLOCK", set.errno)
            }
        }
    }

    private fun regularKey(owner: SupervisorOwnedFd): Any {
        val attrs = attributes(Path.of("/proc/self/fd/${owner.handle.value}"))
        require(attrs.isRegularFile && !attrs.isDirectory && !attrs.isSymbolicLink && !attrs.isOther) { "Pinned object is not regular" }
        return requireNotNull(attrs.fileKey()) { "Pinned object has no identity" }
    }

    private companion object {
        const val NO_XDEV = 0x01L
        const val NO_MAGICLINKS = 0x02L
        const val NO_SYMLINKS = 0x04L
    }
}
