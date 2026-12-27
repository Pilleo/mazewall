@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.internal.SockaddrDecoder
import io.mazewall.profiler.internal.scoped.ProcReadlink
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

// @ref: docs/architecture/proposal-testing-profiler.md

internal class FdClassifierConfig(
    val dbPorts: Set<Int> = emptySet(),
    val dbUnixPrefixes: Set<String> = emptySet(),
)

internal data class DescriptorKey(
    val fd: Int,
    val dev: Long,
    val ino: Long,
    val linkTarget: String?,
)

/**
 * Recycling-safe descriptor metadata cache for same-process `seccomp_unotify` inspection.
 *
 * Uses non-owning [FileDescriptor.generic] borrows (ADR-004) and double-`fstat` `(st_dev, st_ino)`
 * checks around `fcntl`, `getsockopt`, `getpeername`, and `/proc/self/fd/<fd>` resolution so recycled
 * integer FDs invalidate stale cache entries without trapping `close(2)`.
 */
internal class FdDescriptorTable(
    private val native: NativeEngine,
    private val fdDirProvider: () -> Array<String>? = { File("/proc/self/fd").list() },
) {
    private val cache = ConcurrentHashMap<Int, RawFdFacts>()
    private val lastObservedTarget = ConcurrentHashMap<Int, ObservedEndpointMemory>()

    fun inspect(
        fd: Int,
        config: FdClassifierConfig,
        connectTarget: NetworkEndpoint? = null,
    ): ObservedFdMetadataResult? {
        if (fd < 0) return null
        val facts = readOrReuseFacts(fd, forcePeerRefresh = connectTarget == null) ?: return null
        val effectivePeer = resolveEffectivePeer(fd, facts, connectTarget)
        val kind = classify(facts, config, effectivePeer)
        val path =
            when {
                facts.fileType == NativeConstants.S_IFSOCK && effectivePeer?.host?.startsWith(UNIX_HOST_PREFIX) == true ->
                    effectivePeer.host.removePrefix(UNIX_HOST_PREFIX)
                else -> facts.linkTarget
            }
        return ObservedFdMetadataResult(
            fd = fd,
            kind = kind,
            nonBlocking = facts.nonBlocking,
            path = path,
            peer = effectivePeer,
            soCookie = facts.soCookie,
            device = facts.dev,
            inode = facts.ino,
        )
    }

    fun inspectMetadata(
        fd: Int,
        config: FdClassifierConfig,
        connectTarget: NetworkEndpoint? = null,
    ): io.mazewall.profiler.api.ObservedFdMetadata? = inspect(fd, config, connectTarget)?.toPublic()

    fun snapshotLiveDescriptors(): Set<DescriptorKey> {
        val entries = fdDirProvider() ?: return emptySet()
        val result = HashSet<DescriptorKey>(entries.size)
        NativeArena.ofConfined().use { arena ->
            val statBuf = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
            val linkBuf = arena.allocate(LINK_BUFFER_BYTES, 1L)
            for (name in entries) {
                val fd = name.toIntOrNull() ?: continue
                val token = FileDescriptor.generic(fd)
                if (native.fileSystem.fstat(token, statBuf) !is LinuxNative.SyscallResult.Success) continue
                val dev = statBuf.readLong(Layouts.STAT_DEV_OFFSET)
                val ino = statBuf.readLong(Layouts.STAT_INO_OFFSET)
                val target = ProcReadlink.read(native, arena, "/proc/self/fd/$fd", linkBuf)
                result += DescriptorKey(fd, dev, ino, target)
            }
        }
        return result
    }

    fun clear() {
        cache.clear()
        lastObservedTarget.clear()
    }

    private fun resolveEffectivePeer(
        fd: Int,
        facts: RawFdFacts,
        connectTarget: NetworkEndpoint?,
    ): NetworkEndpoint? =
        when {
            facts.fileType != NativeConstants.S_IFSOCK -> {
                lastObservedTarget.remove(fd)
                connectTarget ?: facts.peer
            }
            connectTarget != null -> {
                if (facts.sockType == NativeConstants.SOCK_DGRAM && facts.peer == null) {
                    lastObservedTarget[fd] = ObservedEndpointMemory(facts.dev, facts.ino, connectTarget)
                }
                connectTarget
            }
            facts.peer != null -> {
                lastObservedTarget.remove(fd)
                facts.peer
            }
            else -> lookupRememberedTarget(fd, facts.dev, facts.ino)
        }

    private fun lookupRememberedTarget(
        fd: Int,
        dev: Long,
        ino: Long,
    ): NetworkEndpoint? {
        val remembered = lastObservedTarget[fd]
        return if (remembered != null && remembered.dev == dev && remembered.ino == ino) {
            remembered.endpoint
        } else {
            lastObservedTarget.remove(fd)
            null
        }
    }

    private fun readOrReuseFacts(
        fd: Int,
        forcePeerRefresh: Boolean,
    ): RawFdFacts? =
        NativeArena.ofConfined().use { arena ->
            val buf = InspectBuffers(arena)
            val token = FileDescriptor.generic(fd)
            if (native.fileSystem.fstat(token, buf.statBefore) !is LinuxNative.SyscallResult.Success) {
                cache.remove(fd)
                lastObservedTarget.remove(fd)
                return null
            }
            val devBefore = buf.statBefore.readLong(Layouts.STAT_DEV_OFFSET)
            val inoBefore = buf.statBefore.readLong(Layouts.STAT_INO_OFFSET)
            val mode = buf.statBefore.readInt(Layouts.STAT_MODE_OFFSET)
            val fileType = mode and NativeConstants.S_IFMT
            val existing = cache[fd]
            val canReuse =
                existing != null &&
                    existing.dev == devBefore &&
                    existing.ino == inoBefore &&
                    existing.fileType == fileType &&
                    !(fileType == NativeConstants.S_IFSOCK && existing.peer == null && forcePeerRefresh)
            if (canReuse) {
                return if (fileType == NativeConstants.S_IFSOCK) {
                    refreshSocketNonBlocking(fd, token, existing)
                } else {
                    existing
                }
            }

            val fresh = readFreshFacts(arena, fd, token, devBefore, inoBefore, fileType, buf)
            if (fresh != null) {
                cache[fd] = fresh
            } else {
                cache.remove(fd)
            }
            fresh
        }

    private fun refreshSocketNonBlocking(
        fd: Int,
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        existing: RawFdFacts,
    ): RawFdFacts {
        val flRes = native.raw.fcntl(token, NativeConstants.F_GETFL, 0L)
        if (flRes !is LinuxNative.SyscallResult.Success) return existing
        val nonBlocking = (flRes.value and NativeConstants.O_NONBLOCK) != 0L
        if (nonBlocking == existing.nonBlocking) return existing
        val updated = existing.withNonBlocking(nonBlocking)
        cache[fd] = updated
        return updated
    }

    private fun readFreshFacts(
        arena: NativeArena,
        fd: Int,
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        fileType: Int,
        buf: InspectBuffers,
    ): RawFdFacts? {
        val flRes = native.raw.fcntl(token, NativeConstants.F_GETFL, 0L)
        val nonBlocking = flRes is LinuxNative.SyscallResult.Success && (flRes.value and NativeConstants.O_NONBLOCK) != 0L
        val linkTarget = ProcReadlink.read(native, arena, "/proc/self/fd/$fd", buf.linkBuf)
        var cookie = 0L
        var domain = -1
        var sockType = -1
        var peer: NetworkEndpoint? = null
        if (fileType == NativeConstants.S_IFSOCK) {
            cookie = readLongSockOpt(token, NativeConstants.SO_COOKIE, buf)
            domain = readIntSockOpt(token, NativeConstants.SO_DOMAIN, buf)
            sockType = readIntSockOpt(token, NativeConstants.SO_TYPE, buf)
            peer = readPeerEndpoint(token, buf)
        }
        if (!isStatStable(token, devBefore, inoBefore, buf)) return null
        return RawFdFacts(
            dev = devBefore,
            ino = inoBefore,
            fileType = fileType,
            nonBlocking = nonBlocking,
            linkTarget = linkTarget,
            soCookie = cookie,
            domain = domain,
            sockType = sockType,
            peer = peer,
        )
    }

    private fun isStatStable(
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        buf: InspectBuffers,
    ): Boolean =
        native.fileSystem.fstat(token, buf.statAfter) is LinuxNative.SyscallResult.Success &&
            buf.statAfter.readLong(Layouts.STAT_DEV_OFFSET) == devBefore &&
            buf.statAfter.readLong(Layouts.STAT_INO_OFFSET) == inoBefore

    private fun readIntSockOpt(
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        optname: Int,
        buf: InspectBuffers,
    ): Int {
        buf.optlen.writeInt(0L, Int.SIZE_BYTES)
        val res = native.networking.getsockopt(token, NativeConstants.SOL_SOCKET, optname, buf.optval, buf.optlen)
        return if (res is LinuxNative.SyscallResult.Success && buf.optlen.readInt(0L) >= Int.SIZE_BYTES) {
            buf.optval.readInt(0L)
        } else {
            -1
        }
    }

    private fun readLongSockOpt(
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        optname: Int,
        buf: InspectBuffers,
    ): Long {
        buf.optlen.writeInt(0L, Long.SIZE_BYTES)
        val res = native.networking.getsockopt(token, NativeConstants.SOL_SOCKET, optname, buf.optval, buf.optlen)
        return if (res is LinuxNative.SyscallResult.Success && buf.optlen.readInt(0L) >= Long.SIZE_BYTES) {
            buf.optval.readLong(0L)
        } else {
            0L
        }
    }

    private fun readPeerEndpoint(
        token: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: InspectBuffers,
    ): NetworkEndpoint? {
        buf.addrLen.writeInt(0L, SockaddrDecoder.MAX_BYTES)
        val res = native.networking.getpeername(token, buf.addrBuf, buf.addrLen)
        if (res !is LinuxNative.SyscallResult.Success) return null
        val len = buf.addrLen.readInt(0L).coerceIn(0, SockaddrDecoder.MAX_BYTES)
        if (len < MIN_SOCKADDR_BYTES) return null
        val bytes = ByteArray(len)
        ManagedSegment.copy(buf.addrBuf, 0L, bytes, 0, len)
        val decoded = SockaddrDecoder.decode(bytes)
        return if (decoded is ConnectResolution.Resolved) decoded.endpoint else null
    }

    private fun classify(
        facts: RawFdFacts,
        config: FdClassifierConfig,
        effectivePeer: NetworkEndpoint?,
    ): FdKind =
        when (facts.fileType) {
            NativeConstants.S_IFSOCK -> classifySocket(effectivePeer, config)
            NativeConstants.S_IFREG -> classifyFilePath(facts.linkTarget)
            S_IFIFO -> FdKind.EVENT_LOOP_SELECTOR
            0 -> if (isSelectorAnonInode(facts.linkTarget)) FdKind.EVENT_LOOP_SELECTOR else FdKind.OTHER
            else -> FdKind.OTHER
        }

    private fun classifySocket(
        peer: NetworkEndpoint?,
        config: FdClassifierConfig,
    ): FdKind =
        when {
            peer == null -> FdKind.EXTERNAL_NETWORK_SOCKET
            peer.port == DNS_PORT -> FdKind.DNS_SOCKET
            else -> classifyNonDnsSocket(peer, config)
        }

    private fun classifyNonDnsSocket(
        peer: NetworkEndpoint,
        config: FdClassifierConfig,
    ): FdKind {
        val unixPath = peer.host.takeIf { it.startsWith(UNIX_HOST_PREFIX) }?.removePrefix(UNIX_HOST_PREFIX)
        return when {
            unixPath != null && DNS_UNIX_PREFIXES.any { unixPath.startsWith(it) } -> FdKind.DNS_SOCKET
            unixPath != null && config.dbUnixPrefixes.any { unixPath.startsWith(it) } -> FdKind.DB_SOCKET
            unixPath == null && peer.port != null && peer.port in config.dbPorts -> FdKind.DB_SOCKET
            else -> FdKind.EXTERNAL_NETWORK_SOCKET
        }
    }

    private fun isSelectorAnonInode(target: String?): Boolean = target != null && SELECTOR_ANON_INODES.any { target.startsWith(it) }

    internal class ObservedFdMetadataResult(
        val fd: Int,
        val kind: FdKind,
        val nonBlocking: Boolean,
        val path: String?,
        val peer: NetworkEndpoint?,
        val soCookie: Long,
        val device: Long,
        val inode: Long,
    ) {
        fun toPublic(): io.mazewall.profiler.api.ObservedFdMetadata =
            io.mazewall.profiler.api.ObservedFdMetadata(
                fd = fd,
                kind = kind,
                nonBlocking = nonBlocking,
                path = path,
                peer = peer,
                soCookie = soCookie,
                device = device,
                inode = inode,
            )
    }

    private class ObservedEndpointMemory(
        val dev: Long,
        val ino: Long,
        val endpoint: NetworkEndpoint,
    )

    private class RawFdFacts(
        val dev: Long,
        val ino: Long,
        val fileType: Int,
        val nonBlocking: Boolean,
        val linkTarget: String?,
        val soCookie: Long,
        val domain: Int,
        val sockType: Int,
        val peer: NetworkEndpoint?,
    ) {
        fun withNonBlocking(value: Boolean): RawFdFacts =
            RawFdFacts(
                dev = dev,
                ino = ino,
                fileType = fileType,
                nonBlocking = value,
                linkTarget = linkTarget,
                soCookie = soCookie,
                domain = domain,
                sockType = sockType,
                peer = peer,
            )
    }

    private class InspectBuffers(
        arena: NativeArena,
    ) {
        val statBefore: ManagedSegment = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
        val statAfter: ManagedSegment = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
        val optval: ManagedSegment = arena.allocate(Long.SIZE_BYTES.toLong(), ALIGN_8)
        val optlen: ManagedSegment = arena.allocate(Int.SIZE_BYTES.toLong(), ALIGN_4)
        val addrBuf: ManagedSegment = arena.allocate(SockaddrDecoder.MAX_BYTES.toLong(), ALIGN_8)
        val addrLen: ManagedSegment = arena.allocate(Int.SIZE_BYTES.toLong(), ALIGN_4)
        val linkBuf: ManagedSegment = arena.allocate(LINK_BUFFER_BYTES, 1L)
    }

    companion object {
        private const val S_IFIFO = 0x1000
        private const val DNS_PORT = 53
        private const val UNIX_HOST_PREFIX = "unix:"
        private const val LINK_BUFFER_BYTES = 512L
        private const val MIN_SOCKADDR_BYTES = 2
        private const val ALIGN_4 = 4L
        private const val ALIGN_8 = 8L

        private val DNS_UNIX_PREFIXES =
            listOf(
                "/run/systemd/resolve/",
                "/var/run/nscd/",
                "/run/nscd/",
            )

        private val ETC_RESOLVER_PATHS =
            setOf(
                "/etc/hosts",
                "/etc/resolv.conf",
                "/etc/nsswitch.conf",
            )

        private val CHAR_DEVICE_PATHS =
            setOf(
                "/dev/null",
                "/dev/urandom",
                "/dev/random",
            )

        private val SELECTOR_ANON_INODES =
            listOf(
                "anon_inode:[eventpoll]",
                "anon_inode:[eventfd]",
                "anon_inode:[signalfd]",
                "anon_inode:[timerfd]",
            )

        private val TEMP_DIR_PREFIX: String =
            System.getProperty("java.io.tmpdir", "/tmp").let { if (it.endsWith('/')) it else "$it/" }

        private val CLASSPATH_DIR_ROOTS: List<String> = discoverClasspathDirRoots()

        internal fun discoverClasspathDirRoots(
            classpathProperty: String? = System.getProperty("java.class.path"),
            excludedWorkingDir: String? = canonicalWorkingDirectory(),
        ): List<String> {
            if (classpathProperty.isNullOrBlank()) return emptyList()
            val normalizedExcluded = excludedWorkingDir?.let { if (it.endsWith('/')) it else "$it/" }
            return classpathProperty
                .split(File.pathSeparatorChar)
                .mapNotNullTo(LinkedHashSet()) { canonicalDirectoryRoot(it, normalizedExcluded) }
                .toList()
        }

        private fun canonicalWorkingDirectory(): String? {
            val raw: String? = System.getProperty("user.dir")
            return raw?.let(::canonicalizeDirectoryPath)
        }

        private fun canonicalizeDirectoryPath(rawEntry: String): String? {
            val path =
                if (rawEntry.isBlank()) {
                    null
                } else {
                    try {
                        Path.of(rawEntry)
                    } catch (_: InvalidPathException) {
                        null
                    }
                }
            if (path == null || !Files.isDirectory(path)) return null
            val canonical =
                try {
                    path.toRealPath()
                } catch (_: IOException) {
                    path.toAbsolutePath().normalize()
                }.toString()
            return if (canonical.endsWith('/')) canonical else "$canonical/"
        }

        private fun canonicalDirectoryRoot(
            rawEntry: String,
            excludedWorkingDir: String?,
        ): String? {
            val canonical = canonicalizeDirectoryPath(rawEntry) ?: return null
            val isWorkingDirOrAncestor = excludedWorkingDir != null && excludedWorkingDir.startsWith(canonical)
            val isTempRoot = canonical == "/tmp/" || canonical == "/var/tmp/" || canonical == TEMP_DIR_PREFIX
            return if (canonical == "/" || isWorkingDirOrAncestor || isTempRoot) {
                null
            } else {
                canonical
            }
        }

        fun classifyFilePath(
            path: String?,
            classpathDirRoots: List<String> = CLASSPATH_DIR_ROOTS,
        ): FdKind {
            if (path == null) return FdKind.REGULAR_FILE_APP
            val lower = path.lowercase(Locale.ROOT)
            return when {
                lower in CHAR_DEVICE_PATHS -> FdKind.OTHER
                lower in ETC_RESOLVER_PATHS -> FdKind.REGULAR_FILE_ETC_RESOLVER
                lower.endsWith(".jar") ||
                    lower.endsWith(".jmod") ||
                    lower.endsWith(".class") ||
                    "/lib/modules" in lower ||
                    isUnderDirectoryRoot(path, classpathDirRoots) ->
                    FdKind.REGULAR_FILE_CLASSPATH
                path.startsWith("/tmp/") || path.startsWith("/var/tmp/") || path.startsWith(TEMP_DIR_PREFIX) ->
                    FdKind.REGULAR_FILE_TEMP
                else -> FdKind.REGULAR_FILE_APP
            }
        }

        internal fun isUnderDirectoryRoot(
            path: String,
            roots: List<String>,
        ): Boolean {
            if (roots.isEmpty() || !path.startsWith('/') || ".." in path.split('/')) return false
            val normalized =
                try {
                    Path.of(path).normalize().toString()
                } catch (_: InvalidPathException) {
                    return false
                }
            return roots.any { rawRoot ->
                if (rawRoot.isEmpty()) {
                    false
                } else {
                    val root = if (rawRoot.endsWith('/')) rawRoot else "$rawRoot/"
                    normalized.startsWith(root) ||
                        (normalized.length == root.length - 1 && root.startsWith(normalized))
                }
            }
        }
    }
}
