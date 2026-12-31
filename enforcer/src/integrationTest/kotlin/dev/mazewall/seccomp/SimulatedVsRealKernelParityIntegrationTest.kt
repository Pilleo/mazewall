package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.IoctlCommand
import dev.mazewall.ffi.IoctlPayload
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.SeccompNotifAddFdSegment
import dev.mazewall.ffi.memory.fill
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.typed
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.seccomp.UserNotifReply
import dev.mazewall.platform.seccomp.UserNotifReplyResult
import dev.mazewall.platform.seccomp.UserNotifValidation
import dev.mazewall.platform.seccomp.daemon.EventFdCompletionWakeup
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sim.SimulatedLinuxKernel
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Differential parity suite verifying [SimulatedLinuxKernel] matches real Linux kernel
 * `USER_NOTIF` and `eventfd2` semantics on all 7 core contract scenarios.
 */
@EnabledIfLinuxAndSupported
class SimulatedVsRealKernelParityIntegrationTest {
    @Test
    fun `SimulatedLinuxKernel matches real Linux kernel on USER_NOTIF and eventfd2 parity scenarios`() {
        val real = LinuxNative.snapshot()
        val sim = SimulatedLinuxKernel()
        try {
            verifyEventFdStickyParity(real, sim)
            prewarmClasses(real)
            verifyEmptyListenerAndNotificationLifecycle(real, sim)
        } finally {
            sim.closeAllRemainingDescriptors()
        }
    }

    private fun prewarmClasses(real: NativeEngine) {
        NativeArena.ofConfined().use { arena ->
            val path = arena.allocateFrom("/dev/null")
            val fd = real.fileSystem.openat(FileDescriptor.AT_FDCWD, path, OpenFlags.RDONLY).getFdOrThrow("warmup /dev/null", FileDescriptorRole.Generic)
            fd.close(real.fileSystem)
            SeccompNotifAddFdSegment.of(arena.allocate(Layouts.SECCOMP_NOTIF_ADDFD))
            PollFdSegment.of(arena.allocate(Layouts.POLLFD))
        }
        checkNotNull(UserNotifReply.javaClass.name)
        checkNotNull(UserNotifValidation.javaClass.name)
    }

    private fun verifyEventFdStickyParity(
        real: NativeEngine,
        sim: SimulatedLinuxKernel,
    ) {
        val realWake = EventFdCompletionWakeup.create(real)
        val simWake = EventFdCompletionWakeup.create(sim)
        try {
            assertFalse(pollEventFdReadable(real, realWake.pollFd))
            assertFalse(pollEventFdReadable(sim, simWake.pollFd))
            realWake.signal()
            simWake.signal()
            assertTrue(pollEventFdReadable(real, realWake.pollFd))
            assertTrue(pollEventFdReadable(sim, simWake.pollFd))
        } finally {
            realWake.retire()
            simWake.retire()
        }
        val rHandle = real.subprocess.eventfd(0, NativeConstants.EFD_NONBLOCK or NativeConstants.EFD_CLOEXEC).getFdOrThrow("real eventfd", FileDescriptorRole.Generic)
        val sHandle = sim.subprocess.eventfd(0, NativeConstants.EFD_NONBLOCK or NativeConstants.EFD_CLOEXEC).getFdOrThrow("sim eventfd", FileDescriptorRole.Generic)
        try {
            NativeArena.ofConfined().use { arena ->
                val buf = arena.allocate(Long.SIZE_BYTES.toLong(), Long.SIZE_BYTES.toLong())
                buf.writeLong(0L, 1L)
                real.memory.write(rHandle, buf, Long.SIZE_BYTES.toLong()).getOrThrow("real write")
                sim.memory.write(sHandle, buf, Long.SIZE_BYTES.toLong()).getOrThrow("sim write")

                // Sticky POLLIN observed twice without drain
                assertEquals(pollEventFdReadable(real, rHandle.value), pollEventFdReadable(sim, sHandle.value))
                assertEquals(pollEventFdReadable(real, rHandle.value), pollEventFdReadable(sim, sHandle.value))

                val realRead1 = real.memory.read(rHandle, buf, Long.SIZE_BYTES.toLong()).getOrThrow("real read")
                val simRead1 = sim.memory.read(sHandle, buf, Long.SIZE_BYTES.toLong()).getOrThrow("sim read")
                assertEquals(realRead1, simRead1)

                val realErr = errorOf(real.memory.read(rHandle, buf, Long.SIZE_BYTES.toLong()))
                val simErr = errorOf(sim.memory.read(sHandle, buf, Long.SIZE_BYTES.toLong()))
                assertEquals(NativeConstants.EAGAIN, realErr)
                assertEquals(realErr, simErr)
            }
        } finally {
            if (rHandle.isLiveForIo()) rHandle.close(real.fileSystem)
            if (sHandle.isLiveForIo()) sHandle.close(sim.fileSystem)
        }
    }

    private fun verifyEmptyListenerAndNotificationLifecycle(
        real: NativeEngine,
        sim: SimulatedLinuxKernel,
    ) {
        val arch = Arch.current()
        val policy =
            PolicyDefinition<PolicyScope.ProcessWideSafe>(
                defaultAction = SeccompAction.ACT_ALLOW,
                syscallActions = mapOf(Syscall.OPENAT to SeccompAction.ACT_NOTIFY),
                allowMmapExec = true,
                allowNonThreadClone = true,
                allowUnsafePrctl = true,
            )
        val prog = BpfFilter.build(arch, policy, warnOnUnsafePrctl = false, profilingMode = true)
        assertEquals(NativeConstants.SECCOMP_RET_USER_NOTIF, BpfSimulator.simulate(prog.instructions, arch[Syscall.OPENAT], arch.audit))

        val simListener = sim.allocateOwnedListener()
        val listenerRef = AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?>(null)
        val installed = CountDownLatch(1)
        val proceedToOpen = CountDownLatch(1)
        val traceeErr = AtomicReference<Throwable?>(null)
        val traceeResults = arrayOfNulls<LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>>(3)
        val traceeThread =
            Thread.ofPlatform().name("parity-tracee").start {
                try {
                    NativeArena.ofConfined().use { arena ->
                        val path = arena.allocateFrom("/dev/null")
                        val sockFprog = with(arena) { real.memory.newSockFProg(prog.instructions) }
                        real.process.prctl(PrctlCommand.SetNoNewPrivs(true)).getOrThrow("PR_SET_NO_NEW_PRIVS")
                        listenerRef.set(UserNotifValidation.installUserNotifFilter(real, arch, sockFprog))
                        installed.countDown()
                        proceedToOpen.await(5, TimeUnit.SECONDS)

                        val first = real.fileSystem.openat(FileDescriptor.AT_FDCWD, path, OpenFlags.RDONLY)
                        traceeResults[0] = first
                        if (first is LinuxNative.SyscallResult.Success) {
                            first.getFdOrThrow("first openat", FileDescriptorRole.Generic).close(real.fileSystem)
                        }

                        val second = real.fileSystem.openat(FileDescriptor.AT_FDCWD, path, OpenFlags.RDONLY)
                        traceeResults[1] = second
                        if (second is LinuxNative.SyscallResult.Success) {
                            second.getFdOrThrow("second openat continue", FileDescriptorRole.Generic).close(real.fileSystem)
                        }

                        val third = real.fileSystem.openat(FileDescriptor.AT_FDCWD, path, OpenFlags.RDONLY)
                        traceeResults[2] = third
                        if (third is LinuxNative.SyscallResult.Success) {
                            third.getFdOrThrow("third openat addfd", FileDescriptorRole.Generic).close(real.fileSystem)
                        }
                    }
                } catch (t: Throwable) {
                    traceeErr.set(t)
                    installed.countDown()
                }
            }
        try {
            assertTrue(installed.await(5, TimeUnit.SECONDS))
            traceeErr.get()?.let { throw it }
            val realListener = checkNotNull(listenerRef.get())
            verifyParityOnLiveListeners(real, realListener, sim, simListener, proceedToOpen, traceeErr, traceeThread)
            if (realListener.isLiveForIo()) realListener.close(real.fileSystem)
            traceeThread.join(5_000L)
            assertEquals(null, traceeErr.get())
            assertEquals(NativeConstants.EPERM, errorOf(checkNotNull(traceeResults[0])))
            assertTrue(traceeResults[1] is LinuxNative.SyscallResult.Success)
            assertTrue(traceeResults[2] is LinuxNative.SyscallResult.Success)
            sim.close(simListener)
            assertEquals(0, sim.openFdCount(), "SimulatedLinuxKernel leaked open fds after parity test")
        } finally {
            proceedToOpen.countDown()
            listenerRef.get()?.let { if (it.isLiveForIo()) it.close(real.fileSystem) }
            traceeThread.join(2_000L)
        }
    }

    private fun verifyParityOnLiveListeners(
        real: NativeEngine,
        realListener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        sim: SimulatedLinuxKernel,
        simListener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        proceedToOpen: CountDownLatch,
        traceeErr: AtomicReference<Throwable?>,
        traceeThread: Thread,
    ) {
        NativeArena.ofConfined().use { arena ->
            val notif = arena.allocate(Layouts.SECCOMP_NOTIF)
            val resp = arena.allocate(Layouts.SECCOMP_NOTIF_RESP)
            // 1. Empty listener: poll(0) reports not readable on both real and sim;
            // nonblocking NOTIF_RECV on sim returns ENOENT (matching Linux seccomp_notify_recv when empty/canceled).
            assertFalse(pollEventFdReadable(real, realListener.value))
            assertFalse(pollEventFdReadable(sim, simListener.value))
            val simEmptyErr = errorOf(sim.raw.ioctl(simListener, IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV, notif.typed<IoctlPayload.SeccompNotif>()))
            assertEquals(NativeConstants.ENOENT, simEmptyErr)

            proceedToOpen.countDown()

            // 2. Receive notification, verify ID_VALID, CONTINUE|error -> EINVAL, reply -EPERM, post-reply ENOENT
            val simNotif1 = sim.enqueueNotification(simListener, nr = Arch.current()[Syscall.OPENAT])
            val realId1 = recvWait(real, realListener, notif, traceeErr, traceeThread)
            val simId1 = recvWait(sim, simListener, notif, null, null)
            assertEquals(simNotif1.id, simId1)
            assertTrue(UserNotifValidation.isNotificationValid(real.raw, realListener, realId1, arena))
            assertTrue(UserNotifValidation.isNotificationValid(sim.raw, simListener, simId1, arena))

            val realInvalidErr = sendInvalidContinueWithError(real, realListener, resp, realId1)
            val simInvalidErr = sendInvalidContinueWithError(sim, simListener, resp, simId1)
            assertEquals(NativeConstants.EINVAL, realInvalidErr)
            assertEquals(realInvalidErr, simInvalidErr)

            UserNotifReply.encodeError(resp, realId1, NativeConstants.EPERM)
            assertEquals(UserNotifReplyResult.Sent, UserNotifReply.send(real.raw, realListener, resp))
            UserNotifReply.encodeError(resp, simId1, NativeConstants.EPERM)
            assertEquals(UserNotifReplyResult.Sent, UserNotifReply.send(sim.raw, simListener, resp))

            assertFalse(UserNotifValidation.isNotificationValid(real.raw, realListener, realId1, arena))
            assertFalse(UserNotifValidation.isNotificationValid(sim.raw, simListener, simId1, arena))
            assertEquals(UserNotifReplyResult.NotificationGone, UserNotifReply.send(real.raw, realListener, resp))
            assertEquals(UserNotifReplyResult.NotificationGone, UserNotifReply.send(sim.raw, simListener, resp))

            // 3. Invalid srcfd on ADDFD -> EBADF, then clean CONTINUE
            sim.enqueueNotification(simListener, nr = Arch.current()[Syscall.OPENAT])
            val realId2 = recvWait(real, realListener, notif, traceeErr, traceeThread)
            val simId2 = recvWait(sim, simListener, notif, null, null)
            assertEquals(NativeConstants.EBADF, sendAddFd(arena, real, realListener, realId2, 999_999))
            assertEquals(NativeConstants.EBADF, sendAddFd(arena, sim, simListener, simId2, 999_999))
            UserNotifReply.encodeContinue(resp, realId2)
            assertEquals(UserNotifReplyResult.Sent, UserNotifReply.send(real.raw, realListener, resp))
            UserNotifReply.encodeContinue(resp, simId2)
            assertEquals(UserNotifReplyResult.Sent, UserNotifReply.send(sim.raw, simListener, resp))

            // 4. Valid ADDFD | SECCOMP_ADDFD_FLAG_SEND injects fd >= 0 and completes notification
            val hostRealFd = real.fileSystem.openat(FileDescriptor.AT_FDCWD, arena.allocateFrom("/dev/null"), OpenFlags.RDONLY).getFdOrThrow("host /dev/null", FileDescriptorRole.Generic)
            val hostSimFd = sim.allocateOwnedRegularFile("/dev/null")
            try {
                sim.enqueueNotification(simListener, nr = Arch.current()[Syscall.OPENAT])
                val realId3 = recvWait(real, realListener, notif, traceeErr, traceeThread)
                val simId3 = recvWait(sim, simListener, notif, null, null)
                val realInjected = sendAddFdSuccess(arena, real, realListener, realId3, hostRealFd.value)
                val simInjected = sendAddFdSuccess(arena, sim, simListener, simId3, hostSimFd.value)
                assertTrue(realInjected >= 0L)
                assertTrue(simInjected >= 0L)
                assertFalse(UserNotifValidation.isNotificationValid(real.raw, realListener, realId3, arena))
                assertFalse(UserNotifValidation.isNotificationValid(sim.raw, simListener, simId3, arena))
            } finally {
                if (hostRealFd.isLiveForIo()) hostRealFd.close(real.fileSystem)
                sim.close(hostSimFd)
            }
        }
    }

    private fun recvWait(
        engine: NativeEngine,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notif: dev.mazewall.ffi.memory.ManagedSegment,
        traceeErr: AtomicReference<Throwable?>?,
        traceeThread: Thread?,
    ): Long {
        val fatalMask = NativeConstants.POLLHUP.toInt() or NativeConstants.POLLERR.toInt() or NativeConstants.POLLNVAL.toInt()
        var lastPoll = "none"
        var lastRevents = 0
        var lastIoctl = "none"
        NativeArena.ofConfined().use { arena ->
            val pollSeg = arena.allocate(Layouts.POLLFD)
            val slot = PollFdSegment.of(pollSeg)
            slot.setFd(listener.value)
            slot.setEvents(NativeConstants.POLLIN)
            val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (System.nanoTime() < deadlineNanos) {
                traceeErr?.get()?.let { throw AssertionError("Tracee failed before USER_NOTIF", it) }
                slot.setRevents(0)
                val ready = engine.raw.poll(pollSeg, 1L, 50)
                lastPoll = ready.toString()
                lastRevents = slot.getRevents().toInt()
                if ((lastRevents and fatalMask) != 0) {
                    error("Listener poll saw fatal revents=$lastRevents traceeState=${traceeThread?.state} lastIoctl=$lastIoctl")
                }
                if (ready is LinuxNative.SyscallResult.Success && ready.value > 0L) {
                    notif.fill(0)
                    val res = engine.raw.ioctl(listener, IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV, notif.typed<IoctlPayload.SeccompNotif>())
                    lastIoctl = res.toString()
                    if (res is LinuxNative.SyscallResult.Success) return notif.readLong(0L)
                }
            }
        }
        error("Timed out waiting for USER_NOTIF (lastPoll=$lastPoll, lastRevents=$lastRevents, lastIoctl=$lastIoctl, traceeState=${traceeThread?.state})")
    }

    private fun sendInvalidContinueWithError(
        engine: NativeEngine,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        resp: dev.mazewall.ffi.memory.ManagedSegment,
        id: Long,
    ): Int {
        resp.fill(0)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET, id)
        resp.writeLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET, -1L)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET, -NativeConstants.EPERM)
        resp.writeInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET, NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt())
        return errorOf(engine.raw.ioctl(listener, IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND, resp.typed<IoctlPayload.SeccompNotifResp>()))
    }

    private fun sendAddFd(
        arena: NativeArena,
        engine: NativeEngine,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        id: Long,
        srcFd: Int,
    ): Int {
        val add = SeccompNotifAddFdSegment.of(arena.allocate(Layouts.SECCOMP_NOTIF_ADDFD))
        add.managed.fill(0)
        add.setId(id)
        add.setFlags(NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt())
        add.setSrcfd(srcFd)
        add.setNewfdFlags(0)
        return errorOf(engine.raw.ioctl(listener, IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD, add.managed.typed<IoctlPayload.SeccompNotifAddFd>()))
    }

    private fun sendAddFdSuccess(
        arena: NativeArena,
        engine: NativeEngine,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        id: Long,
        srcFd: Int,
    ): Long {
        val add = SeccompNotifAddFdSegment.of(arena.allocate(Layouts.SECCOMP_NOTIF_ADDFD))
        add.managed.fill(0)
        add.setId(id)
        add.setFlags(NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt())
        add.setSrcfd(srcFd)
        add.setNewfdFlags(NativeConstants.O_CLOEXEC)
        return engine.raw
            .ioctl(listener, IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD, add.managed.typed<IoctlPayload.SeccompNotifAddFd>())
            .getOrThrow("ADDFD send")
    }

    private fun pollEventFdReadable(
        engine: NativeEngine,
        rawFd: Int,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val seg = arena.allocate(Layouts.POLLFD)
            val slot = PollFdSegment.of(seg)
            slot.setFd(rawFd)
            slot.setEvents(NativeConstants.POLLIN)
            slot.setRevents(0)
            engine.raw.poll(seg, 1L, 0).getOrThrow("poll eventfd") > 0L &&
                (slot.getRevents().toInt() and NativeConstants.POLLIN.toInt()) != 0
        }

    private fun errorOf(res: LinuxNative.SyscallResult<Long, *>): Int =
        when (res) {
            is LinuxNative.SyscallResult.Error -> res.errno
            is LinuxNative.SyscallResult.Success -> error("Expected syscall error, got success=${res.value}")
        }
}
