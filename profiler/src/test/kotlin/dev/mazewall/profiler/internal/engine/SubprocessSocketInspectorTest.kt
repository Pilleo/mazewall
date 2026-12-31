package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeNetworking
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.compiler.ObservedTransportProtocol
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

class SubprocessSocketInspectorTest {
    @ParameterizedTest(name = "classifySocket(domain={0}, type={1}, proto={2}) -> {3}")
    @MethodSource("classifyCases")
    internal fun `classifySocket maps address families types flags and protocols`(
        domain: Int?,
        type: Int?,
        protocol: Int?,
        expected: SocketKind,
    ) {
        assertEquals(expected, SubprocessSocketInspector.classifySocket(domain, type, protocol))
    }

    @Test
    fun `tagEndpoint and toObservedTransportProtocol cover every SocketKind variant`() {
        val inet = NetworkEndpoint("10.20.30.40", 443)
        assertEquals(inet, SubprocessSocketInspector.tagEndpoint(inet, SocketKind.Tcp))
        assertEquals(NetworkEndpoint("udp:10.20.30.40", 443), SubprocessSocketInspector.tagEndpoint(inet, SocketKind.Udp))
        assertEquals(NetworkEndpoint("sctp:10.20.30.40", 443), SubprocessSocketInspector.tagEndpoint(inet, SocketKind.Sctp))
        assertEquals(NetworkEndpoint("raw:10.20.30.40", 443), SubprocessSocketInspector.tagEndpoint(inet, SocketKind.Raw))
        assertEquals(inet, SubprocessSocketInspector.tagEndpoint(inet, SocketKind.LocalOrNetlink))
        assertEquals(inet, SubprocessSocketInspector.tagEndpoint(inet, SocketKind.Unknown))

        val unix = NetworkEndpoint("unix:/run/app.sock", null)
        assertEquals(unix, SubprocessSocketInspector.tagEndpoint(unix, SocketKind.Udp))
        assertEquals(unix, SubprocessSocketInspector.tagEndpoint(unix, SocketKind.Raw))

        assertEquals(ObservedTransportProtocol.TCP, SocketKind.Tcp.toObservedTransportProtocol())
        assertEquals(ObservedTransportProtocol.UDP, SocketKind.Udp.toObservedTransportProtocol())
        assertEquals(ObservedTransportProtocol.SCTP, SocketKind.Sctp.toObservedTransportProtocol())
        assertEquals(null, SocketKind.Raw.toObservedTransportProtocol())
        assertEquals(null, SocketKind.LocalOrNetlink.toObservedTransportProtocol())
        assertEquals(null, SocketKind.Unknown.toObservedTransportProtocol())
    }

    @Test
    fun `inspectRemoteSocketKind returns Unknown for negative fd without calling pidfdOpen`() {
        var pidfdOpenCalls = 0
        val engine = MockNativeEngine().apply {
            process.onPidfdOpen = { _, _ ->
                pidfdOpenCalls++
                error("must not call pidfdOpen for negative fd")
            }
        }
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64001)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val kind = SubprocessSocketInspector.inspectRemoteSocketKind(engine, listener, 1L, Tid(42), -1)
                assertEquals(SocketKind.Unknown, kind)
            }
        }
        assertEquals(0, pidfdOpenCalls)
    }

    @ParameterizedTest(name = "inspectRemoteSocketKind returns {3} for valid remote socket")
    @MethodSource("remoteKindCases")
    internal fun `inspectRemoteSocketKind inspects remote socket and closes dupFd and pidfd`(
        domain: Int,
        type: Int,
        protocol: Int,
        expected: SocketKind,
    ) {
        val closed = mutableListOf<Int>()
        val engine = createInspectorEngine(
            domain = domain,
            type = type,
            protocol = protocol,
            closed = closed,
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64010)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val kind = SubprocessSocketInspector.inspectRemoteSocketKind(engine, listener, 99L, Tid(123), 7)
                assertEquals(expected, kind)
            }
        }
        assertEquals(listOf(64012, 64011), closed)
    }

    @Test
    fun `inspectRemoteSocketKind falls back to proc tgid and tid on EINVAL from PIDFD_THREAD`() {
        val observedPidfdOpens = mutableListOf<Pair<Int, Int>>()
        val closed = mutableListOf<Int>()
        val engine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_DGRAM,
            protocol = NativeConstants.IPPROTO_UDP,
            closed = closed,
            onPidfdOpen = { pid, flags ->
                observedPidfdOpens += pid to flags
                if (flags == NativeConstants.PIDFD_THREAD) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                } else {
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(64021L).testAcquisition()
                }
            },
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64020)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val fromProc =
                    SubprocessSocketInspector.inspectRemoteSocketKind(
                        engine = engine,
                        listenerFd = listener,
                        notifId = 1L,
                        tid = Tid(500),
                        targetFd = 4,
                        procStatusReader = { 499 },
                    )
                assertEquals(SocketKind.Udp, fromProc)
                assertEquals(listOf(500 to NativeConstants.PIDFD_THREAD, 499 to 0), observedPidfdOpens)

                observedPidfdOpens.clear()
                closed.clear()
                val fromTid =
                    SubprocessSocketInspector.inspectRemoteSocketKind(
                        engine = engine,
                        listenerFd = listener,
                        notifId = 2L,
                        tid = Tid(501),
                        targetFd = 4,
                        procStatusReader = { null },
                    )
                assertEquals(SocketKind.Udp, fromTid)
                assertEquals(listOf(501 to NativeConstants.PIDFD_THREAD, 501 to 0), observedPidfdOpens)
            }
        }
    }

    @Test
    fun `inspectRemoteSocketKind returns Unknown on non-EINVAL pidfdOpen error without fallback`() {
        var procRead = false
        val engine = MockNativeEngine().apply {
            process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.ESRCH, -1L) }
        }
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64030)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val kind =
                    SubprocessSocketInspector.inspectRemoteSocketKind(
                        engine = engine,
                        listenerFd = listener,
                        notifId = 1L,
                        tid = Tid(77),
                        targetFd = 3,
                        procStatusReader = {
                            procRead = true
                            77
                        },
                    )
                assertEquals(SocketKind.Unknown, kind)
            }
        }
        assertFalse(procRead)
    }

    @Test
    fun `inspectRemoteSocketKind fails closed on pre-dup ID_VALID failure and closes pidfd`() {
        val closed = mutableListOf<Int>()
        var pidfdGetFdCalled = false
        val engine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_STREAM,
            protocol = 0,
            closed = closed,
            idValidResults = ArrayDeque(listOf(LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L))),
            onPidfdGetFd = { _, _, _ ->
                pidfdGetFdCalled = true
                error("must not call pidfdGetFd after failed ID_VALID")
            },
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64040)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(SocketKind.Unknown, SubprocessSocketInspector.inspectRemoteSocketKind(engine, listener, 1L, Tid(88), 3))
            }
        }
        assertFalse(pidfdGetFdCalled)
        assertEquals(listOf(64011), closed)
    }

    @Test
    fun `inspectRemoteSocketKind fails closed on pidfdGetFd error and closes pidfd`() {
        val closed = mutableListOf<Int>()
        val engine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_STREAM,
            protocol = 0,
            closed = closed,
            onPidfdGetFd = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L) },
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64050)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(SocketKind.Unknown, SubprocessSocketInspector.inspectRemoteSocketKind(engine, listener, 1L, Tid(89), 3))
            }
        }
        assertEquals(listOf(64011), closed)
    }

    @Test
    fun `inspectRemoteSocketKind fails closed on post-getsockopt ID_VALID TOCTOU and closes both fds`() {
        val closed = mutableListOf<Int>()
        val engine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_STREAM,
            protocol = 0,
            closed = closed,
            idValidResults =
                ArrayDeque(
                    listOf(
                        LinuxNative.SyscallResult.Success(0L),
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L),
                    ),
                ),
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64060)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(SocketKind.Unknown, SubprocessSocketInspector.inspectRemoteSocketKind(engine, listener, 1L, Tid(90), 3))
            }
        }
        assertEquals(listOf(64012, 64011), closed)
    }

    @Test
    fun `inspectRemoteSocketKind returns Unknown when getsockopt errors or returns short optlen`() {
        val closedOnErr = mutableListOf<Int>()
        val errEngine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_STREAM,
            protocol = 0,
            closed = closedOnErr,
            getsockoptOverride = { _, _, _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.ENOTSOCK, -1L) },
        )
        val closedOnShort = mutableListOf<Int>()
        val shortEngine = createInspectorEngine(
            domain = NativeConstants.AF_INET,
            type = NativeConstants.SOCK_STREAM,
            protocol = 0,
            closed = closedOnShort,
            getsockoptOverride = { _, _, _, optval, optlen ->
                optval.writeInt(0L, NativeConstants.AF_INET)
                optlen.writeInt(0L, 2)
                LinuxNative.SyscallResult.Success(0L)
            },
        )
        val listener = TestFileDescriptors.replace<FileDescriptorRole.SeccompNotif>(64070)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(SocketKind.Unknown, SubprocessSocketInspector.inspectRemoteSocketKind(errEngine, listener, 1L, Tid(91), 3))
                assertEquals(SocketKind.Unknown, SubprocessSocketInspector.inspectRemoteSocketKind(shortEngine, listener, 2L, Tid(92), 3))
            }
        }
        assertTrue(closedOnErr.size == 2)
        assertTrue(closedOnShort.size == 2)
    }

    private fun createInspectorEngine(
        domain: Int,
        type: Int,
        protocol: Int,
        closed: MutableList<Int>,
        idValidResults: ArrayDeque<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>> =
            ArrayDeque(listOf(LinuxNative.SyscallResult.Success(0L), LinuxNative.SyscallResult.Success(0L))),
        onPidfdOpen: (Int, Int) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _ ->
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(64011L).testAcquisition()
        },
        onPidfdGetFd: (
            FileDescriptor<*, FdState.Open, FdOwnership>,
            Int,
            Int,
        ) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { _, _, _ ->
            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(64012L).testAcquisition()
        },
        getsockoptOverride: (
            (
                FileDescriptor<*, FdState.Open, FdOwnership>,
                Int,
                Int,
                ManagedSegment,
                ManagedSegment,
            ) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>
        )? = null,
    ): MockNativeEngine {
        val net = object : MockNativeNetworking() {
            override fun getsockopt(
                sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
                level: Int,
                optname: Int,
                optval: ManagedSegment,
                optlen: ManagedSegment,
            ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                getsockoptOverride?.let { return it(sockfd, level, optname, optval, optlen) }
                val value =
                    when (optname) {
                        NativeConstants.SO_DOMAIN -> domain
                        NativeConstants.SO_TYPE -> type
                        NativeConstants.SO_PROTOCOL -> protocol
                        else -> return LinuxNative.SyscallResult.Error(NativeConstants.EINVAL, -1L)
                    }
                optval.writeInt(0L, value)
                optlen.writeInt(0L, Int.SIZE_BYTES)
                return LinuxNative.SyscallResult.Success(0L)
            }
        }
        return MockNativeEngine(networking = net).apply {
            process.onPidfdOpen = onPidfdOpen
            process.onPidfdGetFd = onPidfdGetFd
            onIoctl = { _, req, _ ->
                if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                    idValidResults.removeFirstOrNull() ?: LinuxNative.SyscallResult.Success(0L)
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
            fileSystem.onClose = { fd ->
                closed += fd.value
                LinuxNative.SyscallResult.Success(0L)
            }
        }
    }

    companion object {
        @JvmStatic
        fun classifyCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(NativeConstants.AF_UNIX, NativeConstants.SOCK_STREAM, 0, SocketKind.LocalOrNetlink),
                Arguments.of(NativeConstants.AF_NETLINK, NativeConstants.SOCK_DGRAM, 0, SocketKind.LocalOrNetlink),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM, 0, SocketKind.Tcp),
                Arguments.of(
                    NativeConstants.AF_INET6,
                    NativeConstants.SOCK_STREAM or NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC,
                    NativeConstants.IPPROTO_TCP,
                    SocketKind.Tcp,
                ),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM, NativeConstants.IPPROTO_SCTP, SocketKind.Sctp),
                Arguments.of(NativeConstants.AF_INET6, NativeConstants.SOCK_SEQPACKET, NativeConstants.IPPROTO_SCTP, SocketKind.Sctp),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_SEQPACKET, 0, SocketKind.Unknown),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_DGRAM, NativeConstants.IPPROTO_UDP, SocketKind.Udp),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_RAW, 1, SocketKind.Raw),
                Arguments.of(NativeConstants.AF_INET, null, 0, SocketKind.Unknown),
                Arguments.of(NativeConstants.AF_INET, 9999, 0, SocketKind.Unknown),
                Arguments.of(null, NativeConstants.SOCK_STREAM, 0, SocketKind.Unknown),
                Arguments.of(9999, NativeConstants.SOCK_STREAM, 0, SocketKind.Unknown),
            )

        @JvmStatic
        fun remoteKindCases(): Stream<Arguments> =
            Stream.of(
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM, 0, SocketKind.Tcp),
                Arguments.of(NativeConstants.AF_INET6, NativeConstants.SOCK_DGRAM, NativeConstants.IPPROTO_UDP, SocketKind.Udp),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM, NativeConstants.IPPROTO_SCTP, SocketKind.Sctp),
                Arguments.of(NativeConstants.AF_INET, NativeConstants.SOCK_RAW, 1, SocketKind.Raw),
            )
    }
}
