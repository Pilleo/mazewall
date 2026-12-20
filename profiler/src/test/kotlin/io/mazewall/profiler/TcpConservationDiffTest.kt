@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.scoped

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.MockNativeFileSystem
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.writeByte
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.memory.writeShort
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.profiler.api.IoUringActivityKind
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.SocketIdentity
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.charset.StandardCharsets
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TcpConservationDiffTest {
    private fun ok(value: Long = 0L): LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(value)

    private fun err(errno: Int): LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(errno, -errno.toLong())

    @Test
    fun `logicalBytes subtracts retransmissions clamps negative delta and treats notsent_bytes as unsigned`() {
        assertEquals(1024L, TcpConservationDiff.logicalBytes(bytesSent = 1000L, bytesRetrans = 100L, notsentBytesUnsignedInt = 124))
        // Bit 31 set: 0x8000_0000 unsigned = 2_147_483_648L.
        assertEquals(2_147_483_648L, TcpConservationDiff.logicalBytes(0L, 0L, Int.MIN_VALUE))
        // Retransmissions exceeding bytesSent clamp at 0 instead of eroding notsent_bytes.
        assertEquals(64L, TcpConservationDiff.logicalBytes(bytesSent = 10L, bytesRetrans = 50L, notsentBytesUnsignedInt = 64))
    }

    @Test
    fun `normalizeIpHost and hostsMatch handle compressed IPv6 mapped IPv4 zone IDs and loopback`() {
        assertTrue(hostsMatch("2001:db8::1", "2001:db8:0:0:0:0:0:1"))
        assertTrue(hostsMatch("[2001:db8::1]", "2001:db8:0:0:0:0:0:1"))
        assertTrue(hostsMatch("fe80::1%eth0", "fe80:0:0:0:0:0:0:1"))
        assertTrue(hostsMatch("::ffff:127.0.0.1", "localhost"))
        assertTrue(hostsMatch("127.0.1.1", "::1"))
        assertTrue(hostsMatch("127.0.0.1", "0:0:0:0:0:0:0:1"))
        assertFalse(hostsMatch("2001:db8::1", "2001:db8::2"))
        assertFalse(hostsMatch("10.0.0.1", "10.0.0.2"))
    }

    @Test
    fun `diff handles transfers vanished sockets exclusions ports wildcard and closed io_uring`() {
        val dbKey = SocketIdentity(1L, 100L)
        val idleKey = SocketIdentity(2L, 200L)
        val harnessKey = SocketIdentity(3L, 300L)
        val serverAcceptedKey = SocketIdentity(4L, 400L)
        val newKey = SocketIdentity(5L, 500L)
        val jdwpLocalKey = SocketIdentity(6L, 600L)
        val jdwpRemoteKey = SocketIdentity(7L, 700L)

        val before = TcpSnapshot(
            sockets = mapOf(
                dbKey to TcpSocketRecord(10, dbKey, 1, TcpEndpoint("127.0.0.1", 40001), TcpEndpoint("127.0.0.1", 5432), 100L),
                idleKey to TcpSocketRecord(11, idleKey, 1, TcpEndpoint("127.0.0.1", 40002), TcpEndpoint("10.0.0.9", 443), 50L),
                harnessKey to TcpSocketRecord(12, harnessKey, 1, TcpEndpoint("127.0.0.1", 40003), TcpEndpoint("127.0.0.1", 50000), 10L),
                serverAcceptedKey to TcpSocketRecord(13, serverAcceptedKey, 1, TcpEndpoint("127.0.0.1", 8080), TcpEndpoint("127.0.0.1", 41000), 0L),
                jdwpLocalKey to TcpSocketRecord(15, jdwpLocalKey, 1, TcpEndpoint("127.0.0.1", 5005), TcpEndpoint("127.0.0.1", 42000), 0L),
                jdwpRemoteKey to TcpSocketRecord(16, jdwpRemoteKey, 1, TcpEndpoint("127.0.0.1", 43000), TcpEndpoint("127.0.0.1", 5006), 0L),
            ),
            listeningPorts = setOf(8080),
            preExistingIoUringFds = setOf(8),
        )
        val after = TcpSnapshot(
            sockets = mapOf(
                dbKey to TcpSocketRecord(10, dbKey, 1, TcpEndpoint("127.0.0.1", 40001), TcpEndpoint("127.0.0.1", 5432), 250L),
                harnessKey to TcpSocketRecord(12, harnessKey, 1, TcpEndpoint("127.0.0.1", 40003), TcpEndpoint("127.0.0.1", 50000), 999L),
                serverAcceptedKey to TcpSocketRecord(13, serverAcceptedKey, 1, TcpEndpoint("127.0.0.1", 8080), TcpEndpoint("127.0.0.1", 41000), 500L),
                newKey to TcpSocketRecord(14, newKey, 1, TcpEndpoint("127.0.0.1", 40005), TcpEndpoint("127.0.0.1", 6379), 77L),
                jdwpLocalKey to TcpSocketRecord(15, jdwpLocalKey, 1, TcpEndpoint("127.0.0.1", 5005), TcpEndpoint("127.0.0.1", 42000), 120L),
                jdwpRemoteKey to TcpSocketRecord(16, jdwpRemoteKey, 1, TcpEndpoint("127.0.0.1", 43000), TcpEndpoint("127.0.0.1", 5006), 140L),
            ),
            listeningPorts = setOf(8080),
            preExistingIoUringFds = setOf(9),
        )

        val delta = TcpConservationDiff.diff(
            before = before,
            after = after,
            excludedSocketKeys = setOf(harnessKey),
            excludedEndpoints = emptySet(),
            excludeInJvmListeningSockets = true,
            excludedLocalPorts = setOf(5005),
            excludedRemotePorts = setOf(5006),
        )
        assertEquals(2, delta.transfers.size)
        assertTrue(delta.transfers.any { it.remotePort == 5432 && it.bytesDelta == 150L })
        assertTrue(delta.transfers.any { it.remotePort == 6379 && it.bytesDelta == 77L })
        assertEquals(listOf(SbobEffect.VanishedSocket("10.0.0.9", 443, idleKey)), delta.vanished)
        assertEquals(
            listOf(
                SbobEffect.IoUringActivity(fd = 8, kind = IoUringActivityKind.PRE_EXISTING_FD),
                SbobEffect.IoUringActivity(fd = 9, kind = IoUringActivityKind.PRE_EXISTING_FD),
            ),
            delta.ioUringActivities,
        )

        // Wildcard port == null excludes all ports on that host.
        val withWildcard = TcpConservationDiff.diff(
            before = before,
            after = after,
            excludedSocketKeys = setOf(harnessKey),
            excludedEndpoints = setOf(NetworkEndpoint("localhost"), NetworkEndpoint("10.0.0.9", 443)),
            excludeInJvmListeningSockets = false,
            excludedLocalPorts = setOf(5005),
            excludedRemotePorts = setOf(5006),
        )
        assertTrue(withWildcard.vanished.isEmpty())
        assertTrue(withWildcard.transfers.isEmpty())
    }

    @Test
    fun `sensor reads TCP sockets detects dev-ino recycling and checks io_uring only on anon_inode`() {
        val mockFs = object : MockNativeFileSystem() {
            override fun readlink(
                path: ManagedSegment,
                buf: ManagedSegment,
                bufsiz: Long,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                val target = "anon_inode:[io_uring]".toByteArray(StandardCharsets.UTF_8)
                for (i in target.indices) buf.writeByte(i.toLong(), target[i])
                return ok(target.size.toLong())
            }
        }
        val mock = MockNativeEngine(fileSystem = mockFs)
        val fstatCount = HashMap<Int, Int>()
        mockFs.onFstat = { fd, statBuf ->
            val call = fstatCount.merge(fd.value, 1, Int::plus) ?: 1
            when (fd.value) {
                20 -> { // Established TCP socket (stable dev + ino)
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1001L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
                }
                21 -> { // Listening socket (stable dev + ino)
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1002L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
                }
                22 -> { // Recycled st_dev on second fstat for established socket
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, if (call == 2) 99L else 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1003L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
                }
                24 -> { // Recycled st_ino on second fstat for listening socket
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, if (call == 2) 9999L else 1004L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
                }
                25 -> { // Regular file (S_IFREG): must NOT trigger readlink
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1005L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, 0x8000)
                }
                else -> { // anon_inode io_uring fd (file-type bits == 0)
                    statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
                    statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1006L)
                    statBuf.writeInt(Layouts.STAT_MODE_OFFSET, 0)
                }
            }
            ok()
        }
        mock.networking.onGetsockopt = { fd, level, optname, optval, optlen ->
            when {
                level == NativeConstants.IPPROTO_TCP && optname == NativeConstants.TCP_INFO -> {
                    optlen.writeInt(0L, Layouts.TCP_INFO_PREFIX_SIZE.toInt())
                    val state = if (fd.value == 21 || fd.value == 24) NativeConstants.TCP_LISTEN else 1
                    optval.writeByte(Layouts.TCP_INFO_STATE_OFFSET, state.toByte())
                    optval.writeLong(Layouts.TCP_INFO_BYTES_SENT_OFFSET, 500L)
                    optval.writeLong(Layouts.TCP_INFO_BYTES_RETRANS_OFFSET, 20L)
                    optval.writeInt(Layouts.TCP_INFO_NOTSENT_BYTES_OFFSET, 5)
                    ok()
                }
                level == NativeConstants.SOL_SOCKET && optname == NativeConstants.SO_COOKIE -> {
                    optlen.writeInt(0L, Long.SIZE_BYTES)
                    optval.writeLong(0L, 42L)
                    ok()
                }
                else -> err(NativeConstants.ENOPROTOOPT)
            }
        }
        mock.networking.onGetpeername = { _, addr, len ->
            writeIpv4Sockaddr(addr, len, 5432)
            ok()
        }
        mock.networking.onGetsockname = { fd, addr, len ->
            writeIpv4Sockaddr(
                addr,
                len,
                if (fd.value == 21) {
                8080
            } else if (fd.value == 24) {
                9090
            } else {
                45000
            },
            )
            ok()
        }

        val sensor = TcpConservationSensor(mock) { arrayOf("20", "21", "22", "23", "24", "25", "not-an-fd") }
        val snap = sensor.snapshot()
        assertEquals(setOf(8080), snap.listeningPorts)
        assertEquals(setOf(23), snap.preExistingIoUringFds)
        assertEquals(1, snap.sockets.size)
        assertEquals(485L, snap.sockets[SocketIdentity(42L, 1001L)]?.logicalBytes)
    }

    @Test
    fun `sensor fails closed on missing proc fd truncated tcp_info bad SO_COOKIE optlen and SO_COOKIE denials`() {
        val mockFs = MockNativeFileSystem()
        val mock = MockNativeEngine(fileSystem = mockFs)
        assertThrows<IllegalStateException> {
            TcpConservationSensor(mock) { null }.snapshot()
        }

        mockFs.onFstat = { _, statBuf ->
            statBuf.writeLong(Layouts.STAT_DEV_OFFSET, 10L)
            statBuf.writeLong(Layouts.STAT_INO_OFFSET, 1001L)
            statBuf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
            ok()
        }

        // Truncated tcp_info fails closed.
        mock.networking.onGetsockopt = { _, level, optname, _, optlen ->
            if (level == NativeConstants.IPPROTO_TCP && optname == NativeConstants.TCP_INFO) {
                optlen.writeInt(0L, 16)
                ok()
            } else {
                err(NativeConstants.ENOPROTOOPT)
            }
        }
        assertThrows<IllegalStateException> {
            TcpConservationSensor(mock) { arrayOf("20") }.snapshot()
        }

        // SO_COOKIE ENOPROTOOPT fails closed (never silently drops all TCP sockets).
        mock.networking.onGetsockopt = { _, level, optname, optval, optlen ->
            when {
                level == NativeConstants.IPPROTO_TCP && optname == NativeConstants.TCP_INFO -> {
                    optlen.writeInt(0L, Layouts.TCP_INFO_PREFIX_SIZE.toInt())
                    optval.writeByte(Layouts.TCP_INFO_STATE_OFFSET, 1)
                    ok()
                }
                level == NativeConstants.SOL_SOCKET && optname == NativeConstants.SO_COOKIE ->
                    err(NativeConstants.ENOPROTOOPT)
                else -> err(NativeConstants.ENOPROTOOPT)
            }
        }
        assertThrows<UnsupportedKernelFeatureException> {
            TcpConservationSensor(mock) { arrayOf("20") }.snapshot()
        }

        // SO_COOKIE short optlen fails closed.
        mock.networking.onGetsockopt = { _, level, optname, optval, optlen ->
            when {
                level == NativeConstants.IPPROTO_TCP && optname == NativeConstants.TCP_INFO -> {
                    optlen.writeInt(0L, Layouts.TCP_INFO_PREFIX_SIZE.toInt())
                    optval.writeByte(Layouts.TCP_INFO_STATE_OFFSET, 1)
                    ok()
                }
                level == NativeConstants.SOL_SOCKET && optname == NativeConstants.SO_COOKIE -> {
                    optlen.writeInt(0L, 4)
                    optval.writeLong(0L, 42L)
                    ok()
                }
                else -> err(NativeConstants.ENOPROTOOPT)
            }
        }
        assertThrows<IllegalStateException> {
            TcpConservationSensor(mock) { arrayOf("20") }.snapshot()
        }

        // SO_COOKIE EBADF/ENOTSOCK skips raced/non-socket FD cleanly.
        mock.networking.onGetsockopt = { _, level, optname, optval, optlen ->
            when {
                level == NativeConstants.IPPROTO_TCP && optname == NativeConstants.TCP_INFO -> {
                    optlen.writeInt(0L, Layouts.TCP_INFO_PREFIX_SIZE.toInt())
                    optval.writeByte(Layouts.TCP_INFO_STATE_OFFSET, 1)
                    ok()
                }
                level == NativeConstants.SOL_SOCKET && optname == NativeConstants.SO_COOKIE ->
                    err(NativeConstants.EBADF)
                else -> err(NativeConstants.ENOPROTOOPT)
            }
        }
        assertTrue(TcpConservationSensor(mock) { arrayOf("20") }.snapshot().sockets.isEmpty())
    }

    private fun writeIpv4Sockaddr(
        addr: ManagedSegment,
        len: ManagedSegment,
        port: Int,
    ) {
        addr.writeShort(0L, NativeConstants.AF_INET.toShort())
        addr.writeByte(2L, ((port ushr 8) and 0xFF).toByte())
        addr.writeByte(3L, (port and 0xFF).toByte())
        addr.writeByte(4L, 127)
        addr.writeByte(5L, 0)
        addr.writeByte(6L, 0)
        addr.writeByte(7L, 1)
        len.writeInt(0L, 16)
    }
}
