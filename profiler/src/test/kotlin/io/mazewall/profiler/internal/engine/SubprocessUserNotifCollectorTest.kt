@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.engine

import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.NativeDescriptorReceipt
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ProfileObservation
import io.mazewall.profiler.api.SubprocessIoUringMode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class SubprocessUserNotifCollectorTest {
    @Test
    fun `evaluateSessionGate enforces 3-rule CLONE_VFORK state machine`() {
        val spawner = Tid(100)
        val child = Tid(200)
        val grandchild = Tid(300)
        val awaiting = SessionGateState.AwaitingInitialChildExec(spawner)
        val observing = SessionGateState.ObservingChildTree(spawner)

        assertEquals(
            SessionGateState.Uninitialized to GateAction.CONTINUE_AND_DISCARD,
            SubprocessUserNotifCollector.evaluateSessionGate(SessionGateState.Uninitialized, child, Syscall.EXECVE),
        )
        assertEquals(
            awaiting to GateAction.CONTINUE_AND_DISCARD,
            SubprocessUserNotifCollector.evaluateSessionGate(awaiting, spawner, Syscall.OPENAT),
        )
        assertEquals(
            awaiting to GateAction.CONTINUE_AND_DISCARD,
            SubprocessUserNotifCollector.evaluateSessionGate(awaiting, child, Syscall.OPENAT),
        )
        assertEquals(
            observing to GateAction.RECORD_AND_CONTINUE,
            SubprocessUserNotifCollector.evaluateSessionGate(awaiting, child, Syscall.EXECVE),
        )
        assertEquals(
            observing to GateAction.RECORD_AND_CONTINUE,
            SubprocessUserNotifCollector.evaluateSessionGate(observing, grandchild, Syscall.CONNECT),
        )
        assertEquals(
            observing to GateAction.CONTINUE_AND_DISCARD,
            SubprocessUserNotifCollector.evaluateSessionGate(observing, spawner, Syscall.OPENAT),
        )
    }

    @Test
    fun `decodeOpenHowFlags validates size extension tail and high flag bits`() {
        val valid = ByteArray(24)
        ByteBuffer.wrap(valid).order(ByteOrder.nativeOrder()).putLong(0, 0x42L)
        assertEquals(0x42L, SubprocessUserNotifCollector.decodeOpenHowFlags(valid, 24L))
        assertNull(SubprocessUserNotifCollector.decodeOpenHowFlags(valid, 16L))
        assertNull(SubprocessUserNotifCollector.decodeOpenHowFlags(valid, 4097L))

        val extendedNonZero = ByteArray(32)
        extendedNonZero[24] = 1
        assertNull(SubprocessUserNotifCollector.decodeOpenHowFlags(extendedNonZero, 32L))

        val extendedZero = ByteArray(32)
        ByteBuffer.wrap(extendedZero).order(ByteOrder.nativeOrder()).putLong(0, 1L)
        assertEquals(1L, SubprocessUserNotifCollector.decodeOpenHowFlags(extendedZero, 32L))

        val highBits = ByteArray(24)
        ByteBuffer.wrap(highBits).order(ByteOrder.nativeOrder()).putLong(0, 1L shl 32)
        assertNull(SubprocessUserNotifCollector.decodeOpenHowFlags(highBits, 24L))
    }

    @Test
    fun `socket inspector classifies and tags TCP UDP SCTP RAW and local sockets`() {
        assertEquals(SocketKind.Tcp, SubprocessSocketInspector.classifySocket(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC, 0))
        assertEquals(SocketKind.Udp, SubprocessSocketInspector.classifySocket(NativeConstants.AF_INET6, NativeConstants.SOCK_DGRAM, NativeConstants.IPPROTO_UDP))
        assertEquals(SocketKind.Sctp, SubprocessSocketInspector.classifySocket(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM, NativeConstants.IPPROTO_SCTP))
        assertEquals(SocketKind.Raw, SubprocessSocketInspector.classifySocket(NativeConstants.AF_INET, NativeConstants.SOCK_RAW, 1))
        assertEquals(SocketKind.LocalOrNetlink, SubprocessSocketInspector.classifySocket(NativeConstants.AF_NETLINK, NativeConstants.SOCK_RAW, 0))

        assertEquals(NetworkEndpoint("127.0.0.1", 8080), SubprocessSocketInspector.tagEndpoint(NetworkEndpoint("127.0.0.1", 8080), SocketKind.Tcp))
        assertEquals(NetworkEndpoint("udp:127.0.0.53", 53), SubprocessSocketInspector.tagEndpoint(NetworkEndpoint("127.0.0.53", 53), SocketKind.Udp))
        assertEquals(NetworkEndpoint("sctp:10.0.0.1", 9000), SubprocessSocketInspector.tagEndpoint(NetworkEndpoint("10.0.0.1", 9000), SocketKind.Sctp))
        assertEquals(NetworkEndpoint("unix:/tmp/s.sock", null), SubprocessSocketInspector.tagEndpoint(NetworkEndpoint("unix:/tmp/s.sock", null), SocketKind.Udp))
    }

    @Test
    fun `collector handles POLLIN before POLLHUP io_uring DENY ID_VALID TOCTOU and maxObservations cap`() {
        val arch = Arch.AMD64
        val spawnerTid = Tid(10)
        val childTid = Tid(20)
        val steps =
            ArrayDeque(
                listOf(
                    // Both POLLIN and POLLHUP set on first wakeup: POLLIN MUST be drained before exiting on POLLHUP!
                    Triple(
                        (NativeConstants.POLLIN.toInt() or NativeConstants.POLLHUP.toInt()).toShort(),
                        1L,
                        Triple(childTid.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                    ),
                    Triple(
                        NativeConstants.POLLIN,
                        2L,
                        Triple(childTid.value, Syscall.IO_URING_SETUP.numberFor(arch), longArrayOf(8L, 0x200L, 0L, 0L, 0L, 0L)),
                    ),
                    // Invalidated by TOCTOU (ID_VALID returns ENOENT on id=3) — MUST be checked before maxObservations=2 fills!
                    Triple(
                        NativeConstants.POLLIN,
                        3L,
                        Triple(childTid.value, Syscall.OPENAT.numberFor(arch), longArrayOf(-100L, 0x100L, 0L, 0L, 0L, 0L)),
                    ),
                    // Valid observation filling maxObservations=2.
                    Triple(
                        NativeConstants.POLLIN,
                        4L,
                        Triple(childTid.value, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L, 0L, 0L, 0L)),
                    ),
                    // Dropped due to maxObservations=2 cap.
                    Triple(
                        NativeConstants.POLLIN,
                        5L,
                        Triple(childTid.value, Syscall.OPENAT.numberFor(arch), longArrayOf(-100L, 0x100L, 0L, 0L, 0L, 0L)),
                    ),
                ),
            )

        val engine = MockNativeEngine()
        val sentReplies = mutableListOf<Triple<Long, Int, Int>>()
        val idValidIds = mutableListOf<Long>()
        var nextNotif: Triple<Long, Int, LongArray>? = null
        var readyCalls = 0
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            val next = steps.removeFirstOrNull()
            if (next != null) {
                pfd0.setRevents(next.first)
                nextNotif = Triple(next.second, next.third.first, longArrayOf(next.third.second.toLong()) + next.third.third)
            } else {
                pfd0.setRevents(NativeConstants.POLLHUP)
                nextNotif = null
            }
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            when (req) {
                NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                    val data = nextNotif
                    if (data == null) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    } else {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.third[0].toInt())
                        for (i in 0..5) {
                            seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.third[i + 1])
                        }
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID -> {
                    val id = seg.readLong(0L)
                    idValidIds += id
                    if (id == 3L) {
                        LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> {
                    val id = seg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET)
                    val err = seg.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET)
                    val flags = seg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET)
                    sentReplies += Triple(id, err, flags)
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }

        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/usr/bin/app"

                context(arena: NativeArena)
                override fun resolveLink(
                    tid: Tid,
                    link: String,
                ): String? = "/tmp"
            }

        val listenerFd = NativeDescriptorReceipt.acquired(25).consume(FileDescriptorRole.SeccompNotif)
        val result =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = 2,
                ioUringMode = SubprocessIoUringMode.DENY,
                memoryReader = reader,
            ).collect(listenerFd, spawnerTid, onReady = { readyCalls++ })

        assertEquals(1, readyCalls)
        assertTrue(result.drainComplete)
        assertEquals(1, result.deniedIoUringAttempts)
        assertTrue(result.truncatedByLimit)
        assertEquals(1, result.droppedEvents)
        assertTrue(3L in idValidIds, "ID_VALID must be called for id=3 before hitting maxObservations cap")
        assertEquals(2, result.observations.size)
        assertEquals(
            listOf(Syscall.EXECVE.name, Syscall.SOCKET.name),
            result.observations.map { (it as ProfileObservation.Syscall).name },
        )
        assertEquals(
            listOf(
                Triple(1L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
                Triple(2L, -NativeConstants.EPERM, 0),
                Triple(3L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
                Triple(4L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
                Triple(5L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
            ),
            sentReplies,
        )
    }

    @Test
    fun `collector io_uring ALLOW records until cap and emits limit warning`() {
        val arch = Arch.AMD64
        val spawnerTid = Tid(10)
        val childTid = Tid(20)
        val steps =
            ArrayDeque(
                listOf(
                    Triple(
                        NativeConstants.POLLIN,
                        1L,
                        Triple(childTid.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                    ),
                    Triple(
                        NativeConstants.POLLIN,
                        2L,
                        Triple(childTid.value, Syscall.IO_URING_SETUP.numberFor(arch), longArrayOf(8L, 0x200L, 0L, 0L, 0L, 0L)),
                    ),
                    Triple(
                        NativeConstants.POLLIN,
                        3L,
                        Triple(childTid.value, Syscall.IO_URING_ENTER.numberFor(arch), longArrayOf(3L, 1L, 0L, 0L, 0L, 0L)),
                    ),
                ),
            )
        val engine = MockNativeEngine()
        val sentReplies = mutableListOf<Triple<Long, Int, Int>>()
        var nextNotif: Triple<Long, Int, LongArray>? = null
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            val next = steps.removeFirstOrNull()
            if (next != null) {
                pfd0.setRevents(next.first)
                nextNotif = Triple(next.second, next.third.first, longArrayOf(next.third.second.toLong()) + next.third.third)
            } else {
                pfd0.setRevents(NativeConstants.POLLHUP)
                nextNotif = null
            }
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            when (req) {
                NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                    val data = nextNotif
                    if (data == null) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    } else {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.third[0].toInt())
                        for (i in 0..5) {
                            seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.third[i + 1])
                        }
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> {
                    sentReplies +=
                        Triple(
                            seg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET),
                            seg.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET),
                            seg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET),
                        )
                    LinuxNative.SyscallResult.Success(0L)
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }

        val listenerFd = NativeDescriptorReceipt.acquired(25).consume(FileDescriptorRole.SeccompNotif)
        val result =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = 2,
                ioUringMode = SubprocessIoUringMode.ALLOW,
            ).collect(listenerFd, spawnerTid)

        assertEquals(0, result.deniedIoUringAttempts)
        assertTrue(result.truncatedByLimit)
        assertEquals(1, result.droppedEvents)
        assertTrue(result.warnings.any { it.contains("USER_NOTIF observation limit reached (2)") })
        assertEquals(2, result.observations.size)
        assertEquals(
            listOf(Syscall.EXECVE.name, Syscall.IO_URING_SETUP.name),
            result.observations.map { (it as ProfileObservation.Syscall).name },
        )
        assertEquals(
            listOf(
                Triple(1L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
                Triple(2L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
                Triple(3L, 0, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()),
            ),
            sentReplies,
        )
    }

    @Test
    fun `SubprocessSocketInspector checks ID_VALID before pidfd_getfd`() {
        val engine = MockNativeEngine()
        var pidfdGetFdCalled = false
        engine.process.onPidfdOpen = { _, _ ->
            LinuxNative.SyscallResult.Success(40L, listOf(NativeDescriptorReceipt.acquired(40)))
        }
        engine.process.onPidfdGetFd = { _, _, _ ->
            pidfdGetFdCalled = true
            LinuxNative.SyscallResult.Success(41L, listOf(NativeDescriptorReceipt.acquired(41)))
        }
        engine.onIoctl = { _, req, _ ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val listenerFd = NativeDescriptorReceipt.acquired(25).consume(FileDescriptorRole.SeccompNotif)
        NativeArena.ofConfined().use { arena ->
            context(arena) {
                val kind = SubprocessSocketInspector.inspectRemoteSocketKind(engine, listenerFd, 99L, Tid(100), 3)
                assertEquals(SocketKind.Unknown, kind)
                assertEquals(false, pidfdGetFdCalled, "pidfd_getfd must not be called when ID_VALID fails")
            }
        }
    }

    @Test
    fun `EXECVE invalidates tidSocketCache before subsequent CONNECT`() {
        val arch = Arch.AMD64
        val spawnerTid = Tid(10)
        val childTid = Tid(20)
        var overrideCalls = 0
        val steps =
            ArrayDeque(
                listOf(
                    Triple(NativeConstants.POLLIN, 1L, Triple(childTid.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L))),
                    Triple(
                        NativeConstants.POLLIN,
                        2L,
                        Triple(
                            childTid.value,
                            Syscall.SOCKET.numberFor(arch),
                            longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L, 0L, 0L, 0L),
                        ),
                    ),
                    Triple(NativeConstants.POLLIN, 3L, Triple(childTid.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L))),
                    Triple(NativeConstants.POLLIN, 4L, Triple(childTid.value, Syscall.CONNECT.numberFor(arch), longArrayOf(3L, 0x300L, 16L, 0L, 0L, 0L))),
                ),
            )
        val sockaddr =
            byteArrayOf(
                2,
                0, // AF_INET (LE)
                0x1F,
                0x90.toByte(), // port 8080
                10,
                0,
                0,
                1, // 10.0.0.1 (non-loopback so socket kind is resolved)
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        val engine = MockNativeEngine()
        var nextNotif: Triple<Long, Int, LongArray>? = null
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            val next = steps.removeFirstOrNull()
            if (next != null) {
                pfd0.setRevents(next.first)
                nextNotif = Triple(next.second, next.third.first, longArrayOf(next.third.second.toLong()) + next.third.third)
            } else {
                pfd0.setRevents(NativeConstants.POLLHUP)
                nextNotif = null
            }
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            when (req) {
                NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> {
                    val data = nextNotif
                    if (data == null) {
                        LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                    } else {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second)
                        seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.third[0].toInt())
                        for (i in 0..5) {
                            seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.third[i + 1])
                        }
                        LinuxNative.SyscallResult.Success(0L)
                    }
                }
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/usr/bin/app"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = if (remoteAddr == 0x300L && len == 16) sockaddr else null
            }
        val listenerFd = NativeDescriptorReceipt.acquired(25).consume(FileDescriptorRole.SeccompNotif)
        val result =
            SubprocessUserNotifCollector(
                engine = engine,
                arch = arch,
                maxObservations = 10,
                ioUringMode = SubprocessIoUringMode.DENY,
                memoryReader = reader,
                socketKindOverride = { _, _, _, _ ->
                    overrideCalls++
                    SocketKind.Udp
                },
            ).collect(listenerFd, spawnerTid)

        assertEquals(1, overrideCalls, "CONNECT after EXECVE must re-inspect socket kind instead of reusing pre-exec cache")
        assertTrue(result.observations.any { it is ProfileObservation.Connect && it.endpoint.host.startsWith("udp:10.0.0.1") })
    }
}
