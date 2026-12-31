package dev.mazewall.portal.internal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.use
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.socket.PrivateUnixEndpoint
import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.portal.PortalIsolationException
import dev.mazewall.portal.PortalScratchPolicy
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.VerifiedWorkerCache
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

/** Owns creation and `NOFOLLOW_LINKS` recursive wipe of per-worker ephemeral scratch directories. */
internal object PortalScratchDirectory {
    private const val SCRATCH_DIR_PREFIX = "mazewall-scratch-"
    private const val HEX_RADIX = 16

    fun create(
        policy: PortalScratchPolicy.EphemeralDir,
        endpoint: PrivateUnixEndpoint,
        requireNoExecMount: Boolean = false,
        native: NativeEngine = LinuxNative.snapshot(),
        onCreated: (Path) -> Unit,
    ): Path {
        val parent = (policy.parentDirectory ?: Path.of(System.getProperty("java.io.tmpdir"))).toAbsolutePath()
        require(parent.normalize() == parent) {
            "portal scratch parentDirectory must not contain relative traversal segments: $parent"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(parent, PosixPathTrust.currentUid())) {
            "portal scratch parentDirectory has an untrusted ancestor chain: $parent"
        }
        val created = Files.createTempDirectory(parent, SCRATCH_DIR_PREFIX, PosixPathTrust.privateDirectoryAttributes())
        val realDir =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    val resolved = created.toRealPath(LinkOption.NOFOLLOW_LINKS)
                    require(resolved != resolved.root) { "portal scratch directory must not be filesystem root" }
                    if (requireNoExecMount) {
                        verifyNoExecMount(resolved, native)
                    }
                    resolved
                },
                rollback = { attempt { deleteNoFollow(created) } },
            )
        onCreated(realDir)
        require(!endpoint.dir.toRealPath(LinkOption.NOFOLLOW_LINKS).startsWith(realDir)) {
            "portal scratch directory must not enclose the broker endpoint directory"
        }
        return realDir
    }

    /**
     * Opens [dir] with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (TOCTOU-free FD) and
     * verifies `fstatvfs(3)` reports `ST_NOEXEC`, failing closed with [PortalIsolationException].
     */
    internal fun verifyNoExecMount(
        dir: Path,
        native: NativeEngine = LinuxNative.snapshot(),
    ) {
        NativeArena.ofConfined().use { arena ->
            val cPath = arena.allocateFrom(dir.toString())
            val openFlags =
                OpenFlags(
                    NativeConstants.O_RDONLY or
                        NativeConstants.O_DIRECTORY or
                        NativeConstants.O_NOFOLLOW or
                        NativeConstants.O_CLOEXEC,
                )
            val dirFd =
                when (val opened = native.fileSystem.open(cPath, openFlags)) {
                    is LinuxNative.SyscallResult.Success -> opened.getFdOrThrow("open(scratchDir)")
                    is LinuxNative.SyscallResult.Error ->
                        failNoExec(dir, "open(O_RDONLY|O_DIRECTORY|O_NOFOLLOW) failed with errno=${opened.errno}")
                }
            dirFd.use(native.fileSystem) { fd ->
                val statvfsBuf = arena.allocate(Layouts.STATVFS)
                when (val result = native.fileSystem.fstatvfs(fd, statvfsBuf)) {
                    is LinuxNative.SyscallResult.Error ->
                        failNoExec(dir, "fstatvfs(3) failed with errno=${result.errno}")
                    is LinuxNative.SyscallResult.Success -> {
                        val mountFlags = statvfsBuf.readLong(Layouts.STATVFS_FLAG_OFFSET)
                        if ((mountFlags and NativeConstants.ST_NOEXEC) == 0L) {
                            failNoExec(
                                dir,
                                "filesystem mount flags 0x${mountFlags.toString(HEX_RADIX)} do not include ST_NOEXEC",
                            )
                        }
                    }
                }
            }
        }
    }

    private fun failNoExec(
        scratchDir: Path,
        detail: String,
    ): Nothing = throw PortalIsolationException(noExecFailureMessage(scratchDir, detail))

    private fun noExecFailureMessage(
        scratchDir: Path,
        detail: String,
    ): String =
        "Refusing to combine PortalNativeLibrarySpec with PortalScratchPolicy.EphemeralDir on an " +
            "exec-capable filesystem ($scratchDir; $detail): LANDLOCK_ACCESS_FS_EXECUTE governs " +
            "execve(2) only and does not block dlopen(3)/mmap(PROT_EXEC) under HotSpot W^X. " +
            "Remediation: mount the scratch parentDirectory with 'noexec' (ST_NOEXEC), " +
            "use PortalScratchPolicy.Disabled, or switch to Path A (PortalNativeImageSpec)."

    /** Recursively removes [root] without ever following symbolic links. */
    fun deleteNoFollow(root: Path) {
        NoFollowTreeDelete.deleteRecursively(root)
    }
}
