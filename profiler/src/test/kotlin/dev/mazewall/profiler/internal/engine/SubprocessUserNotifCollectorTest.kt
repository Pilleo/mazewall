@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.internal.engine

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.ProfileObservation
import dev.mazewall.profiler.api.SubprocessIoUringMode
import dev.mazewall.profiler.compiler.ObservedBindKind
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
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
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

        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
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
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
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

        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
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
            LinuxNative.SyscallResult.Success(40L, listOf(NativeDescriptorReceipt.acquired(40, synthetic = true)))
        }
        engine.process.onPidfdGetFd = { _, _, _ ->
            pidfdGetFdCalled = true
            LinuxNative.SyscallResult.Success(41L, listOf(NativeDescriptorReceipt.acquired(41, synthetic = true)))
        }
        engine.onIoctl = { _, req, _ ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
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
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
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
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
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

    @Test
    fun `cross-thread socket kinds and child EXECVE latch sessionSocketCache to Heterogeneous`() {
        val arch = Arch.current()
        val spawner = Tid(100)
        val tidA = 200
        val tidB = 201
        val sockaddr =
            byteArrayOf(
                NativeConstants.AF_INET.toByte(),
                0,
                0x00,
                0x50,
                10,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        var overrideCalls = 0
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
        val items =
            listOf(
                Triple(tidA, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(tidA, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L, 0L, 0L, 0L)),
                Triple(tidB, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L, 0L, 0L, 0L)),
                // Child EXECVE + TCP SOCKET must NOT reset sessionSocketCache back to Homogeneous(Tcp).
                Triple(tidB, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(tidB, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L, 0L, 0L, 0L)),
                Triple(tidA, Syscall.CONNECT.numberFor(arch), longArrayOf(7L, 0x300L, 16L, 0L, 0L, 0L)),
            )
        val result =
            collectNotifications(
                arch = arch,
                spawner = spawner,
                items = items,
                reader = reader,
                socketKindOverride = { _, _, _, _ ->
                    overrideCalls++
                    SocketKind.Udp
                },
            )
        assertEquals(1, overrideCalls, "Cross-thread UDP socket and child EXECVE must force pidfd_getfd inspection")
        assertTrue(result.observations.any { it is ProfileObservation.Connect && it.endpoint.host.startsWith("udp:10.0.0.1") })
    }

    @Test
    fun `evaluateSessionGate accepts EXECVEAT as initial child exec`() {
        val spawner = Tid(100)
        val child = Tid(200)
        val awaiting = SessionGateState.AwaitingInitialChildExec(spawner)
        val observing = SessionGateState.ObservingChildTree(spawner)
        assertEquals(
            observing to GateAction.RECORD_AND_CONTINUE,
            SubprocessUserNotifCollector.evaluateSessionGate(awaiting, child, Syscall.EXECVEAT),
        )
    }

    @Test
    fun `requestStop writes wakeup counter when live and is safe after close`() {
        val engine = MockNativeEngine()
        var writes = 0
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        engine.memory.onWrite = { _, _, _ ->
            writes++
            LinuxNative.SyscallResult.Success(8L)
        }
        val collector = SubprocessUserNotifCollector(engine, Arch.AMD64, 10, SubprocessIoUringMode.DENY)
        collector.requestStop()
        assertEquals(1, writes)
        collector.retire()
        collector.requestStop()
        assertEquals(1, writes)
    }

    @Test
    fun `poll errors and ready poll flags handle EINTR fatal POLLERR POLLNVAL stop-fd and empty revents`() {
        val arch = Arch.AMD64
        val spawner = Tid(10)
        // EINTR then empty revents then POLLERR
        val rErr =
            runPollScenario(
                arch,
                spawner,
                listOf(
                    { _, _ -> err(NativeConstants.EINTR) },
                    { fds, _ ->
                        PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(0)
                        ok(1L)
                    },
                    { fds, _ ->
                        PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLERR)
                        ok(1L)
                    },
                ),
            )
        assertFalse(rErr.drainComplete)
        assertTrue(rErr.warnings.any { it.contains("POLLERR") })

        // Fatal poll errno
        val rFatal = runPollScenario(arch, spawner, listOf { _, _ -> err(NativeConstants.EIO) })
        assertFalse(rFatal.drainComplete)
        assertTrue(rFatal.warnings.any { it.contains("errno=${NativeConstants.EIO}") })

        // POLLNVAL
        val rNval =
            runPollScenario(
                arch,
                spawner,
                listOf { fds, _ ->
                    PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLNVAL)
                    ok(1L)
                },
            )
        assertFalse(rNval.drainComplete)

        // stop-fd POLLIN
        val rStop =
            runPollScenario(
                arch,
                spawner,
                listOf { fds, _ ->
                    PollFdSegment.of(fds.asSlice(Layouts.POLLFD_SIZE, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                    ok(1L)
                },
            )
        assertFalse(rStop.drainComplete)
    }

    @Test
    fun `receiveAndHandleOnce handles EAGAIN EINTR EBADF and fatal errno`() {
        val arch = Arch.AMD64
        val spawner = Tid(10)
        val recvResults =
            ArrayDeque(
                listOf(
                    err(NativeConstants.EAGAIN),
                    err(NativeConstants.EINTR),
                    err(NativeConstants.EBADF),
                ),
            )
        val closed =
            runPollScenario(
                arch,
                spawner,
                listOf(
                    { fds, _ ->
                        PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                        ok(1L)
                    },
                    { fds, _ ->
                        PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                        ok(1L)
                    },
                    { fds, _ ->
                        PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                        ok(1L)
                    },
                ),
                onRecv = { recvResults.removeFirst() },
            )
        assertFalse(closed.drainComplete)
        assertTrue(closed.warnings.any { it.contains("EBADF") })

        val failed =
            runPollScenario(
                arch,
                spawner,
                listOf { fds, _ ->
                    PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLIN)
                    ok(1L)
                },
                onRecv = { err(NativeConstants.EINVAL) },
            )
        assertFalse(failed.drainComplete)
        assertTrue(failed.warnings.any { it.contains("errno=${NativeConstants.EINVAL}") })
    }

    @Test
    fun `extractBind extractOpen extractPathBearing extractSocket cache and extractConnect cover all branches`() {
        val arch = Arch.AMD64
        val child = Tid(20)
        val unixSock = byteArrayOf(1, 0) + "/tmp/test.sock".encodeToByteArray() + byteArrayOf(0)
        val inetLoopback = byteArrayOf(2, 0, 0x00, 0x50, 127, 0, 0, 1) + ByteArray(8)
        val inetRemote = byteArrayOf(2, 0, 0x1F, 0x90.toByte(), 10, 0, 0, 2) + ByteArray(8)
        val openHow = ByteArray(24)
        ByteBuffer.wrap(openHow).order(ByteOrder.nativeOrder()).putLong(0, 0x02L)
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/tmp/file"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? =
                    when (remoteAddr) {
                        0x10L -> unixSock.copyOf(len)
                        0x20L -> inetLoopback.copyOf(len)
                        0x30L -> inetRemote.copyOf(len)
                        0x40L -> openHow
                        else -> null
                    }

                context(arena: NativeArena)
                override fun resolveExecutable(tid: Tid): String? = "/usr/bin/app"
            }

        val notifications =
            listOf(
                Triple(child.value, 999999, LongArray(6)), // unknown syscall -> CONTINUE_AND_DISCARD
                Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(3L, 0x10L, unixSock.size.toLong(), 0L, 0L, 0L)),
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(3L, 0x20L, 16L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(3L, 0x99L, 16L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.OPEN.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.OPENAT2.numberFor(arch), longArrayOf(-100L, 0x100L, 0x40L, 24L, 0L, 0L)),
                Triple(child.value, Syscall.CREAT.numberFor(arch), longArrayOf(0x100L, 0x1B6L, 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.UNLINKAT.numberFor(arch), longArrayOf(-100L, 0x100L, 0L, 0L, 0L, 0L)),
                // Socket cache transitions: Homogeneous(Tcp) -> same -> Heterogeneous -> stays Heterogeneous
                Triple(child.value, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_STREAM.toLong(), 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.CONNECT.numberFor(arch), longArrayOf(3L, 0x30L, 16L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_DGRAM.toLong(), 0L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.SOCKET.numberFor(arch), longArrayOf(NativeConstants.AF_INET.toLong(), NativeConstants.SOCK_RAW.toLong(), 1L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.CONNECT.numberFor(arch), longArrayOf(3L, 0x20L, 16L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.CONNECT.numberFor(arch), longArrayOf(3L, 0x30L, 16L, 0L, 0L, 0L)),
                Triple(child.value, Syscall.CONNECT.numberFor(arch), longArrayOf(3L, 0x99L, 16L, 0L, 0L, 0L)),
            )

        val result =
            collectNotifications(arch, Tid(10), notifications, reader) { _, _, _, _ ->
                SocketKind.Unknown
            }
        assertTrue(result.observations.any { it is ProfileObservation.Syscall && it.name == Syscall.CREAT.name && it.paths == listOf("/tmp/test.sock") })
        assertTrue(result.observations.any { it is ProfileObservation.Syscall && it.name == Syscall.BIND.name })
        assertTrue(result.observations.any { it is ProfileObservation.Syscall && it.name == Syscall.OPEN.name })
        assertTrue(result.observations.any { it is ProfileObservation.Syscall && it.name == Syscall.OPENAT2.name })
        assertTrue(result.observations.any { it is ProfileObservation.Syscall && it.name == Syscall.UNLINKAT.name })
        assertTrue(result.observations.any { it is ProfileObservation.Connect && it.endpoint.host == "127.0.0.1" })
        assertTrue(result.warnings.any { it.contains("could not verify socket protocol") })
    }

    @Test
    fun `extractOpen with uninspectable OPENAT2 flags marks drainComplete false`() {
        val arch = Arch.AMD64
        val child = Tid(20)
        val reader =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readStringFromProcess(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = "/tmp/file"

                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = null
            }
        val result =
            collectNotifications(
                arch,
                Tid(10),
                listOf(
                    Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                    Triple(child.value, Syscall.OPENAT2.numberFor(arch), longArrayOf(-100L, 0x100L, 0x40L, 24L, 0L, 0L)),
                ),
                reader,
            )
        assertFalse(result.drainComplete)
        assertTrue(result.warnings.any { it.contains("OPENAT2 open flags could not be verified") })
    }

    @Test
    fun `failed BIND with Homogeneous LocalOrNetlink cache emits UNRESOLVED without downgrading to NETLINK`() {
        val arch = Arch.AMD64
        val child = Tid(20)
        var inspectCalls = 0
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
                ): ByteArray? = null
            }
        val notifications =
            listOf(
                Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(
                    child.value,
                    Syscall.SOCKET.numberFor(arch),
                    longArrayOf(NativeConstants.AF_NETLINK.toLong(), NativeConstants.SOCK_RAW.toLong(), 0L, 0L, 0L, 0L),
                ),
                // Unreadable sockaddr -> ConnectResolution.Failed must emit UNRESOLVED directly.
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(3L, 0x99L, 16L, 0L, 0L, 0L)),
            )
        val result =
            collectNotifications(arch, Tid(10), notifications, reader) { _, _, _, _ ->
                inspectCalls++
                SocketKind.LocalOrNetlink
            }
        val bind =
            result.observations
                .filterIsInstance<ProfileObservation.Syscall>()
                .single { it.name == Syscall.BIND.name }
        assertEquals(ObservedBindKind.UNRESOLVED, bind.bindKind)
        assertEquals(0, inspectCalls, "Failed BIND must fail closed as UNRESOLVED without inspecting socket kind")
    }

    @Test
    fun `Inet BIND and CONNECT bypass Homogeneous LocalOrNetlink cache and never emit NETLINK`() {
        val arch = Arch.AMD64
        val child = Tid(20)
        val inetLoopback = byteArrayOf(2, 0, 0x1F, 0x90.toByte(), 127, 0, 0, 1) + ByteArray(8)
        val inetRemote = byteArrayOf(2, 0, 0x00, 0x35, 10, 0, 0, 2) + ByteArray(8)
        val inspectedKinds = ArrayDeque(listOf(SocketKind.Udp, SocketKind.LocalOrNetlink, SocketKind.Udp))
        var inspectCalls = 0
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
                ): ByteArray? =
                    when (remoteAddr) {
                        0x20L -> inetLoopback.copyOf(len)
                        0x30L -> inetRemote.copyOf(len)
                        else -> null
                    }
            }
        val notifications =
            listOf(
                Triple(child.value, Syscall.EXECVE.numberFor(arch), longArrayOf(0x100L, 0L, 0L, 0L, 0L, 0L)),
                Triple(
                    child.value,
                    Syscall.SOCKET.numberFor(arch),
                    longArrayOf(NativeConstants.AF_NETLINK.toLong(), NativeConstants.SOCK_RAW.toLong(), 0L, 0L, 0L, 0L),
                ),
                // Inherited INET UDP FD bound while cache is Homogeneous(LocalOrNetlink) -> must inspect via pidfd_getfd.
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(4L, 0x20L, 16L, 0L, 0L, 0L)),
                // Even if inspection returns LocalOrNetlink for an INET sockaddr, must map to INET_OTHER (never NETLINK).
                Triple(child.value, Syscall.BIND.numberFor(arch), longArrayOf(5L, 0x20L, 16L, 0L, 0L, 0L)),
                // Inherited INET UDP FD connect -> must inspect and tag udp:10.0.0.2.
                Triple(child.value, Syscall.CONNECT.numberFor(arch), longArrayOf(6L, 0x30L, 16L, 0L, 0L, 0L)),
            )
        val result =
            collectNotifications(arch, Tid(10), notifications, reader) { _, _, _, _ ->
                inspectCalls++
                inspectedKinds.removeFirst()
            }
        val binds =
            result.observations
                .filterIsInstance<ProfileObservation.Syscall>()
                .filter { it.name == Syscall.BIND.name }
        assertEquals(3, inspectCalls, "LocalOrNetlink cache must latch Heterogeneous and inspect every INET BIND/CONNECT")
        assertEquals(listOf(ObservedBindKind.INET_UDP, ObservedBindKind.INET_OTHER), binds.map { it.bindKind })
        val connect = result.observations.filterIsInstance<ProfileObservation.Connect>().single()
        assertEquals(NetworkEndpoint("udp:10.0.0.2", 53), connect.endpoint)
    }

    private fun ok(value: Long): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Success(value)

    private fun err(errno: Int): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(errno, -1L)

    private fun runPollScenario(
        arch: Arch,
        spawner: Tid,
        pollSteps: List<(ManagedSegment, Long) -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>,
        onRecv: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = { err(NativeConstants.EAGAIN) },
    ): SubprocessCollectionResult {
        val queue = ArrayDeque(pollSteps)
        val engine = MockNativeEngine()
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        engine.onPoll = { fds, nfds, _ ->
            queue.removeFirstOrNull()?.invoke(fds, nfds) ?: run {
                PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE)).setRevents(NativeConstants.POLLHUP)
                LinuxNative.SyscallResult.Success(1L)
            }
        }
        engine.onIoctl = { _, req, _ ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) onRecv() else LinuxNative.SyscallResult.Success(0L)
        }
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        return SubprocessUserNotifCollector(engine, arch, 32, SubprocessIoUringMode.DENY).collect(listenerFd, spawner)
    }

    private fun collectNotifications(
        arch: Arch,
        spawner: Tid,
        items: List<Triple<Int, Int, LongArray>>,
        reader: ProfilerMemoryReader,
        socketKindOverride: (
            (
            Tid,
            Int,
            Long,
            FileDescriptor<FileDescriptorRole.SeccompNotif, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned>,
        ) -> SocketKind
        )? = null,
    ): SubprocessCollectionResult {
        val queue = ArrayDeque(items.mapIndexed { idx, triple -> (idx + 1L) to triple })
        var current: Pair<Long, Triple<Int, Int, LongArray>>? = null
        val engine = MockNativeEngine()
        engine.subprocess.onEventfd = { _, _ ->
            LinuxNative.SyscallResult.Success(30L, listOf(NativeDescriptorReceipt.acquired(30, synthetic = true)))
        }
        engine.onPoll = { fds, _, _ ->
            val pfd0 = PollFdSegment.of(fds.asSlice(0L, Layouts.POLLFD_SIZE))
            current = queue.removeFirstOrNull()
            pfd0.setRevents(if (current != null) NativeConstants.POLLIN else NativeConstants.POLLHUP)
            LinuxNative.SyscallResult.Success(1L)
        }
        engine.onIoctl = { _, req, seg ->
            if (req == NativeConstants.SECCOMP_IOCTL_NOTIF_RECV) {
                val data = current
                if (data == null) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EAGAIN, -1L)
                } else {
                    seg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, data.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, data.second.first)
                    seg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, data.second.second)
                    for (i in 0..5) {
                        seg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * 8L, data.second.third[i])
                    }
                    LinuxNative.SyscallResult.Success(0L)
                }
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val listenerFd = NativeDescriptorReceipt.acquired(25, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        return SubprocessUserNotifCollector(engine, arch, 64, SubprocessIoUringMode.DENY, reader, socketKindOverride).collect(listenerFd, spawner)
    }
}
