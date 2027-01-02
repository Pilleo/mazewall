@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

private const val LINUX_ENOTCONN = 107

class FdDescriptorTableTest {
    @Test
    fun `reclassifies recycled fd integer when st_ino changes without close trap and recognizes systemd-resolved DNS`() {
        val state =
            FakeFdState(
                mode = NativeConstants.S_IFSOCK or 0x1FF,
                dev = 1L,
                ino = 100L,
                flFlags = NativeConstants.O_NONBLOCK.toInt(),
                cookie = 0xCAFEBABEL,
                domain = NativeConstants.AF_INET,
                sockType = NativeConstants.SOCK_STREAM,
                peerIp = byteArrayOf(127, 0, 0, 1),
                peerPort = 5432,
                linkTarget = "socket:[100]",
            )
        val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val target = state.linkTarget?.toByteArray(StandardCharsets.UTF_8) ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    val len = target.size.coerceAtMost(bufsiz.toInt())
                    ManagedSegment.copy(target, 0, buf, 0L, len)
                    return LinuxNative.SyscallResult.Success(len.toLong())
                }
            }
        val engine = MockNativeEngine(fileSystem = fs)
        fs.onFstat = { _, buf ->
            buf.writeLong(Layouts.STAT_DEV_OFFSET, state.dev)
            buf.writeLong(Layouts.STAT_INO_OFFSET, state.ino)
            buf.writeInt(Layouts.STAT_MODE_OFFSET, state.mode)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onFcntl = { _, cmd, _ ->
            if (cmd == NativeConstants.F_GETFL) LinuxNative.SyscallResult.Success(state.flFlags.toLong()) else LinuxNative.SyscallResult.Success(0L)
        }
        engine.networking.onGetsockopt = { _, level, optname, optval, optlen ->
            if (level != NativeConstants.SOL_SOCKET) {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
            } else {
                when (optname) {
                    NativeConstants.SO_COOKIE -> {
                        optval.writeLong(0L, state.cookie)
                        optlen.writeInt(0L, Long.SIZE_BYTES)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    NativeConstants.SO_DOMAIN -> {
                        optval.writeInt(0L, state.domain)
                        optlen.writeInt(0L, Int.SIZE_BYTES)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    NativeConstants.SO_TYPE -> {
                        optval.writeInt(0L, state.sockType)
                        optlen.writeInt(0L, Int.SIZE_BYTES)
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    else -> LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
                }
            }
        }
        engine.networking.onGetpeername = { _, addr, addrlen ->
            val ip = state.peerIp
            if (ip == null) {
                LinuxNative.SyscallResult.Error(LINUX_ENOTCONN, -1L)
            } else {
                writeIpv4Sockaddr(addr, ip, state.peerPort)
                addrlen.writeInt(0L, 16)
                LinuxNative.SyscallResult.Success(0L)
            }
        }

        val config = FdClassifierConfig(dbPorts = setOf(5432), dbUnixPrefixes = setOf("/var/run/postgresql/"))
        val table = FdDescriptorTable(engine, fdDirProvider = { arrayOf("12") })

        val dbMeta = table.inspect(fd = 12, config = config)
        assertNotNull(dbMeta)
        assertEquals(FdKind.DB_SOCKET, dbMeta!!.kind)
        assertTrue(dbMeta.nonBlocking)
        assertEquals(0xCAFEBABEL, dbMeta.soCookie)
        assertEquals(NetworkEndpoint("127.0.0.1", 5432), dbMeta.peer)

        // Recycle fd=12 to a regular temp file (new st_ino, no close(2) trap!)
        state.mode = NativeConstants.S_IFREG or 0x1A4
        state.ino = 200L
        state.flFlags = 0
        state.linkTarget = "/tmp/cache.bin"
        val fileMeta = table.inspect(fd = 12, config = config)
        assertNotNull(fileMeta)
        assertEquals(FdKind.REGULAR_FILE_TEMP, fileMeta!!.kind)
        assertFalse(fileMeta.nonBlocking)
        assertEquals("/tmp/cache.bin", fileMeta.path)
        assertEquals(0L, fileMeta.soCookie)

        // systemd-resolved AF_UNIX DNS via connect target override
        state.mode = NativeConstants.S_IFSOCK or 0x1FF
        state.ino = 300L
        state.domain = NativeConstants.AF_UNIX
        state.peerIp = null
        state.linkTarget = "socket:[300]"
        val dnsUnix = table.inspect(fd = 12, config = config, connectTarget = NetworkEndpoint("unix:/run/systemd/resolve/io.systemd.Resolve", null))
        assertEquals(FdKind.DNS_SOCKET, dnsUnix!!.kind)

        // UDP port 53 DNS socket
        state.ino = 301L
        state.domain = NativeConstants.AF_INET
        state.sockType = NativeConstants.SOCK_DGRAM
        state.peerIp = byteArrayOf(127, 0, 0, 53)
        state.peerPort = 53
        assertEquals(FdKind.DNS_SOCKET, table.inspect(fd = 12, config = config)!!.kind)

        // /etc/resolv.conf
        state.mode = NativeConstants.S_IFREG or 0x1A4
        state.ino = 400L
        state.linkTarget = "/etc/resolv.conf"
        assertEquals(FdKind.REGULAR_FILE_ETC_RESOLVER, table.inspect(fd = 12, config = config)!!.kind)

        // Classpath JAR (must reside under java.home or canonical classpath roots)
        state.ino = 401L
        state.linkTarget = "${System.getProperty("java.home")}/lib/jrt-fs.jar"
        assertEquals(FdKind.REGULAR_FILE_CLASSPATH, table.inspect(fd = 12, config = config)!!.kind)

        // Arbitrary .jar outside classpath / java.home is treated as app file (fail-closed)
        state.ino = 402L
        state.linkTarget = "/opt/app/lib/postgresql-42.7.jar"
        assertEquals(FdKind.REGULAR_FILE_APP, table.inspect(fd = 12, config = config)!!.kind)

        // Event loop selector (anon_inode:[eventpoll])
        state.mode = 0
        state.ino = 500L
        state.linkTarget = "anon_inode:[eventpoll]"
        assertEquals(FdKind.EVENT_LOOP_SELECTOR, table.inspect(fd = 12, config = config)!!.kind)

        // FIFO wakeup pipe (S_IFIFO = 0x1000)
        state.mode = 0x1000 or 0x180
        state.ino = 501L
        state.linkTarget = "pipe:[501]"
        assertEquals(FdKind.EVENT_LOOP_SELECTOR, table.inspect(fd = 12, config = config)!!.kind)

        // App regular file + snapshotLiveDescriptors
        state.mode = NativeConstants.S_IFREG or 0x1A4
        state.ino = 600L
        state.linkTarget = "/data/orders.log"
        assertEquals(FdKind.REGULAR_FILE_APP, table.inspect(fd = 12, config = config)!!.kind)
        val live = table.snapshotLiveDescriptors()
        assertEquals(1, live.size)
        assertEquals(600L, live.single().ino)
        assertEquals("/data/orders.log", live.single().linkTarget)

        // Unconnected UDP DNS socket: sendto supplies :53, subsequent recvfrom sees getpeername ENOTCONN (peer=null)
        state.mode = NativeConstants.S_IFSOCK or 0x1FF
        state.ino = 700L
        state.domain = NativeConstants.AF_INET
        state.sockType = NativeConstants.SOCK_DGRAM
        state.peerIp = null
        state.peerPort = 0
        state.linkTarget = "socket:[700]"
        val udpSend = table.inspect(fd = 12, config = config, connectTarget = NetworkEndpoint("127.0.0.53", 53))
        assertEquals(FdKind.DNS_SOCKET, udpSend!!.kind)
        val udpRecv = table.inspect(fd = 12, config = config, connectTarget = null)
        assertEquals(FdKind.DNS_SOCKET, udpRecv!!.kind)
    }

    @Test
    fun `classifies dev char devices as OTHER while keeping proc self fd as REGULAR_FILE_APP`() {
        assertEquals(FdKind.OTHER, FdDescriptorTable.classifyFilePath("/dev/null"))
        assertEquals(FdKind.OTHER, FdDescriptorTable.classifyFilePath("/dev/urandom"))
        assertEquals(FdKind.OTHER, FdDescriptorTable.classifyFilePath("/dev/random"))
        assertEquals(FdKind.REGULAR_FILE_APP, FdDescriptorTable.classifyFilePath("/proc/self/fd"))
        assertEquals(FdKind.REGULAR_FILE_APP, FdDescriptorTable.classifyFilePath("/proc/self/fd/3"))
    }

    @Test
    fun `classifies exploded classpath directory roots as REGULAR_FILE_CLASSPATH without allowing traversal or sibling prefixes`() {
        val tempDir = java.nio.file.Files
            .createTempDirectory("mw-cp-root")
        val fakeJar = tempDir.resolve("dep.jar")
        java.nio.file.Files
            .writeString(fakeJar, "jar")
        try {
            val discovered =
                FdDescriptorTable.discoverClasspathDirRoots(
                    "${tempDir.toAbsolutePath()}${java.io.File.pathSeparator}${fakeJar.toAbsolutePath()}",
                )
            val canonicalRoot = tempDir.toRealPath().toString()
            assertEquals(listOf("$canonicalRoot/"), discovered)

            val roots = listOf("/app/target/classes/")
            assertEquals(
                FdKind.REGULAR_FILE_CLASSPATH,
                FdDescriptorTable.classifyFilePath("/app/target/classes/templates/owners/ownerDetails.html", roots),
            )
            assertEquals(
                FdKind.REGULAR_FILE_CLASSPATH,
                FdDescriptorTable.classifyFilePath("/app/target/classes", roots),
            )
            assertEquals(
                FdKind.REGULAR_FILE_APP,
                FdDescriptorTable.classifyFilePath("/app/target/classes-other/data.txt", roots),
            )
            assertEquals(
                FdKind.REGULAR_FILE_APP,
                FdDescriptorTable.classifyFilePath("/app/target/classes/../../etc/shadow", roots),
            )
        } finally {
            java.nio.file.Files
                .deleteIfExists(fakeJar)
            java.nio.file.Files
                .deleteIfExists(tempDir)
        }
    }

    @Test
    fun `rejects parent traversal segments before normalize and excludes canonical user dir from classpath directory roots`() {
        val roots = listOf("/app/target/classes/")
        assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/app/target/classes/symlink_inside_cp/../secret.txt", roots))
        assertEquals(
            FdKind.REGULAR_FILE_APP,
            FdDescriptorTable.classifyFilePath("/app/target/classes/symlink_inside_cp/../secret.txt", roots),
        )
        assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/app/target/classes/sub/foo..bar.properties", roots))

        val userDir = checkNotNull(System.getProperty("user.dir"))
        val userDirParent =
            java.nio.file.Path
                .of(userDir)
                .toAbsolutePath()
                .normalize()
                .parent
                ?.toString()
        val tempClassesDir =
            java.nio.file.Files
                .createTempDirectory("mw-cp-classes")
        try {
            val entries =
                listOfNotNull(
                    ".",
                    userDir,
                    userDirParent,
                    "/tmp",
                    tempClassesDir.toAbsolutePath().toString(),
                )
            val cp = entries.joinToString(java.io.File.pathSeparator)
            val discovered = FdDescriptorTable.discoverClasspathDirRoots(cp)
            val expectedRoot = "${tempClassesDir.toRealPath()}/"
            assertEquals(listOf(expectedRoot), discovered)
            assertFalse(FdDescriptorTable.isUnderDirectoryRoot("/app/classe", listOf("/app/classes")))
            assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/app/classes", listOf("/app/classes")))
            assertTrue(FdDescriptorTable.isUnderDirectoryRoot("/app/classes/App.class", listOf("/app/classes")))
        } finally {
            java.nio.file.Files
                .deleteIfExists(tempClassesDir)
        }
    }

    @Test
    fun `classifies live PortalBlob anonymous memfd as OTHER while keeping untrusted memfd and path operands REGULAR_FILE_APP`() {
        val fs = MockNativeFileSystem()
        val engine = MockNativeEngine(fileSystem = fs)
        fs.onFstat = { _, buf ->
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 900L)
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG or 0x180)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onFcntl = { _, cmd, _ ->
            if (cmd == NativeConstants.F_GETFL) LinuxNative.SyscallResult.Success(0L) else LinuxNative.SyscallResult.Success(0L)
        }
        val table = FdDescriptorTable(engine)
        val config = FdClassifierConfig()
        val portalBlobTarget = "/memfd:mazewall-portal-blob (deleted)"
        val untrustedTarget = "/memfd:untrusted (deleted)"

        val portalMeta = table.inspectBorrowedUnCached(40, 41, portalBlobTarget, config, connectTarget = null)
        val untrustedMeta = table.inspectBorrowedUnCached(42, 43, untrustedTarget, config, connectTarget = null)

        assertNotNull(portalMeta)
        assertNotNull(untrustedMeta)
        assertEquals(FdKind.OTHER, portalMeta!!.kind)
        assertEquals(FdKind.REGULAR_FILE_APP, untrustedMeta!!.kind)
        assertEquals(FdKind.REGULAR_FILE_APP, FdDescriptorTable.classifyFilePath(portalBlobTarget))
        assertEquals(FdKind.REGULAR_FILE_APP, FdDescriptorTable.classifyFilePath(untrustedTarget))
    }

    private fun writeIpv4Sockaddr(
        addr: ManagedSegment,
        ip: ByteArray,
        port: Int,
    ) {
        addr.writeShort(0L, NativeConstants.AF_INET.toShort())
        val portBe = ((port ushr 8) and 0xFF) or ((port and 0xFF) shl 8)
        addr.writeShort(2L, portBe.toShort())
        ManagedSegment.copy(ip, 0, addr, 4L, 4)
    }

    private class FakeFdState(
        var mode: Int,
        var dev: Long,
        var ino: Long,
        var flFlags: Int,
        var cookie: Long,
        var domain: Int,
        var sockType: Int,
        var peerIp: ByteArray?,
        var peerPort: Int,
        var linkTarget: String?,
    )
}
