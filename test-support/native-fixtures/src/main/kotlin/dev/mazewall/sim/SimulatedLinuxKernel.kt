package dev.mazewall.sim

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeByte
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeFileSystem
import dev.mazewall.platform.engine.NativeMemory
import dev.mazewall.platform.engine.NativeNetworking
import dev.mazewall.platform.engine.NativeProcess
import dev.mazewall.platform.engine.NativeSubprocess
import dev.mazewall.platform.engine.RawSyscallOperations
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.FdEpoch
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.BpfInstruction
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private typealias SimResult = LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>

/**
 * Deterministic in-process Linux kernel simulator implementing [NativeEngine] and [SocketManager]
 * for exact `USER_NOTIF`, `eventfd2`, `pidfd`, `poll(2)`, and aggressive FD-recycling tests.
 */
public class SimulatedLinuxKernel(
    public val clock: SimulatedMonotonicClock = SimulatedMonotonicClock(),
    public val rng: SimulatedRng = SimulatedRng(0L),
    public val faultProfile: SimulatedFaultProfile = SimulatedFaultProfile.CLEAN,
) : NativeEngine,
    SocketManager {
    private val lock = Any()
    private val fds = LinkedHashMap<Int, SimulatedFd>()
    private val ownedHandles = LinkedHashMap<Int, FileDescriptor<*, FdState.Open, FdOwnership.Owned>>()
    private val freeRecycledFds = ArrayDeque<Int>()
    private val nextFd = AtomicInteger(FIRST_SIM_FD)
    private val nextNotifId = AtomicLong(1L)
    private val trace = ArrayDeque<String>()
    private val recordedInvalidReplies = AtomicInteger(0)
    private val recordedDoubleReplies = AtomicInteger(0)

    override val fileSystem: NativeFileSystem = SimFileSystem()
    override val networking: NativeNetworking = SimNetworking()
    override val process: NativeProcess = SimProcess()
    override val memory: NativeMemory = SimMemory()
    override val raw: RawSyscallOperations = SimRaw()
    override val subprocess: NativeSubprocess = SimSubprocess()

    public fun allocateOwnedSocket(path: String = "/tmp/sim.sock"): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.UnixServerSocket(it, path) } }
        return adoptOwned(rawFd, FileDescriptorRole.UnixSocket)
    }

    public fun allocateOwnedStreamSocket(): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.UnixStreamSocket(it) } }
        return adoptOwned(rawFd, FileDescriptorRole.UnixSocket)
    }

    public fun allocateOwnedListener(): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned> {
        val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.SeccompNotifListener(it) } }
        return adoptOwned(rawFd, FileDescriptorRole.SeccompNotif)
    }

    public fun allocateOwnedPidFd(pid: Int = 4242): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned> {
        val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.PidFd(it, pid) } }
        return adoptOwned(rawFd, FileDescriptorRole.Pid)
    }

    public fun allocateOwnedRegularFile(label: String = "sim-file"): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> {
        val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.RegularFile(it, label) } }
        return adoptOwned(rawFd, FileDescriptorRole.Generic)
    }

    public fun enqueueNotification(
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>,
        pid: Int = 4242,
        arch: Int = Arch.AMD64.audit,
        nr: Int = 257,
        args: LongArray = LongArray(6),
    ): SimNotif =
        synchronized(lock) {
            val listener = fds[listenerFd.value] as? SimulatedFd.SeccompNotifListener
                ?: error("Unknown simulated listener fd=${listenerFd.value}")
            val notif = SimNotif(nextNotifId.getAndIncrement(), pid, arch, nr, args.copyOf())
            listener.pending.addLast(notif)
            record("enqueue(id=${notif.id}, listener=${listenerFd.value}, nr=$nr)")
            notif
        }

    public fun killNotification(
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>,
        notifId: Long,
    ): Boolean =
        synchronized(lock) {
            val listener = fds[listenerFd.value] as? SimulatedFd.SeccompNotifListener ?: return false
            val target = listener.inFlight[notifId] ?: listener.pending.firstOrNull { it.id == notifId } ?: return false
            target.killed = true
            listener.inFlight.remove(notifId)
            record("kill(id=$notifId)")
            true
        }

    public fun markProducerExited(listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>) {
        synchronized(lock) {
            val listener = fds[listenerFd.value] as? SimulatedFd.SeccompNotifListener ?: return
            listener.producerExited = true
            record("producerExit(listener=${listenerFd.value})")
        }
    }

    public fun enqueueSocketByte(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, *>,
        value: Byte,
    ) {
        synchronized(lock) {
            val sock = fds[socketFd.value] as? SimulatedFd.UnixStreamSocket ?: return
            sock.readQueue.addLast(value)
        }
    }

    public fun enqueueReceivedDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, *>,
        receivedRawFd: Int,
    ) {
        synchronized(lock) {
            val sock = fds[socketFd.value] as? SimulatedFd.UnixStreamSocket ?: return
            sock.pendingReceivedFds.addLast(receivedRawFd)
        }
    }

    public fun closeSocketPeer(socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, *>) {
        synchronized(lock) {
            val sock = fds[socketFd.value] as? SimulatedFd.UnixStreamSocket ?: return
            sock.peerClosed = true
        }
    }

    public fun markPidExited(pidFd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>) {
        synchronized(lock) {
            val pfd = fds[pidFd.value] as? SimulatedFd.PidFd ?: return
            pfd.exited = true
        }
    }

    public fun setServerReadable(
        serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, *>,
        readable: Boolean,
    ) {
        synchronized(lock) {
            val srv = fds[serverFd.value] as? SimulatedFd.UnixServerSocket ?: return
            srv.readable = readable
        }
    }

    public fun setEventFdError(
        rawFd: Int,
        mask: Int,
    ) {
        synchronized(lock) {
            val ev = fds[rawFd] as? SimulatedFd.EventFd ?: return
            ev.errorMask = mask
        }
    }

    public fun listenerSnapshot(listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>): List<SimReply> =
        synchronized(lock) {
            (fds[listenerFd.value] as? SimulatedFd.SeccompNotifListener)?.replies?.toList() ?: emptyList()
        }

    public fun dequeuedNotifications(listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>): List<SimNotif> =
        synchronized(lock) {
            (fds[listenerFd.value] as? SimulatedFd.SeccompNotifListener)?.dequeuedNotifs?.toList() ?: emptyList()
        }

    public fun openFdCount(): Int = synchronized(lock) { fds.size }

    public fun traceSummary(): String = synchronized(lock) { trace.joinToString(" -> ") }

    public fun assertInvariantsAndNoLeaks(listenerForAudit: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, *>? = null) {
        val open = synchronized(lock) { fds.keys.toList() }
        check(open.isEmpty()) { "SimulatedLinuxKernel leaked open fds: $open | trace=${traceSummary()}" }
        check(recordedInvalidReplies.get() == 0) { "SimulatedLinuxKernel saw EINVAL replies | trace=${traceSummary()}" }
        check(recordedDoubleReplies.get() == 0) { "SimulatedLinuxKernel saw double replies | trace=${traceSummary()}" }
        if (listenerForAudit != null) {
            val stranded = dequeuedNotifications(listenerForAudit).filter { !it.killed && !it.replied }
            check(stranded.isEmpty()) { "Stranded non-killed notifications: ${stranded.map { it.id }} | trace=${traceSummary()}" }
        }
    }

    public fun closeAllRemainingDescriptors() {
        val toClose =
            synchronized(lock) {
                fds.clear()
                ownedHandles.values.toList().also { ownedHandles.clear() }
            }
        toClose.forEach { handle ->
            val _ = FdEpoch.retire(handle.value, handle.generation)
        }
    }

    override fun createUnixServer(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = allocateOwnedSocket(socketPath)

    override fun accept(serverFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> =
        allocateOwnedStreamSocket()

    override fun connect(socketPath: String): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = allocateOwnedStreamSocket()

    override fun sendDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        fdToSend: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): Boolean = true

    override fun recvDescriptor(
        socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
    ): FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>? {
        val rawFd =
            synchronized(lock) {
                val sock = fds[socketFd.value] as? SimulatedFd.UnixStreamSocket ?: return null
                sock.pendingReceivedFds.pollFirst() ?: return null
            }
        return adoptOwned(rawFd, FileDescriptorRole.SeccompNotif)
    }

    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
        if (fd.claimForClose()) {
            synchronized(lock) { removeFd(fd.value) }
        }
    }

    private fun allocateRawFd(factory: (Int) -> SimulatedFd): Int {
        val chosen =
            if (faultProfile.recycleFdsAggressively && freeRecycledFds.isNotEmpty()) {
                freeRecycledFds.removeFirst()
            } else {
                nextFd.getAndIncrement()
            }
        fds[chosen] = factory(chosen)
        return chosen
    }

    private fun removeFd(rawFd: Int): Boolean {
        val removed = fds.remove(rawFd) ?: return false
        ownedHandles.remove(rawFd)
        record("close(fd=$rawFd, type=${removed::class.simpleName})")
        if (rawFd in FIRST_SIM_FD until MAX_SIM_FD) {
            freeRecycledFds.addLast(rawFd)
        }
        return true
    }

    private fun <R : FileDescriptorRole> adoptOwned(
        rawFd: Int,
        role: R,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =
        TestFileDescriptors.adopt(rawFd, role).also { handle ->
            synchronized(lock) { ownedHandles[rawFd] = handle }
        }

    private fun record(entry: String) {
        if (trace.size >= MAX_TRACE_ENTRIES) trace.removeFirst()
        trace.addLast(entry)
    }

    private fun success(
        value: Long = 0L,
        receipts: List<NativeDescriptorReceipt> = emptyList(),
    ): SimResult =
        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(value).also {
            if (receipts.isNotEmpty()) it.descriptorReceipts = receipts
        }

    private fun errorResult(errno: Int): SimResult = LinuxNative.SyscallResult.Error(errno, -1L)

    private fun handleNotifRecv(
        listener: SimulatedFd.SeccompNotifListener,
        arg: ManagedSegment,
    ): SimResult {
        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
        val notif = listener.pending.pollFirst() ?: return errorResult(NativeConstants.ENOENT)
        notif.dequeued = true
        listener.dequeuedNotifs.add(notif)
        if (notif.killed || rng.chance(faultProfile.traceeDeathRate)) {
            notif.killed = true
            record("recv-killed(id=${notif.id})")
            return errorResult(NativeConstants.ENOENT)
        }
        listener.inFlight[notif.id] = notif
        arg.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, notif.id)
        arg.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, notif.pid)
        arg.writeInt(Layouts.SECCOMP_NOTIF_FLAGS_OFFSET, 0)
        arg.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, notif.nr)
        arg.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, notif.arch)
        for (i in 0 until 6) {
            arg.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + i * Long.SIZE_BYTES, notif.args[i])
        }
        record("recv(id=${notif.id})")
        return success(0L)
    }

    private fun handleNotifIdValid(
        listener: SimulatedFd.SeccompNotifListener,
        arg: ManagedSegment,
    ): SimResult {
        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
        val id = arg.readLong(0L)
        val notif = listener.inFlight[id] ?: return errorResult(NativeConstants.ENOENT)
        if (notif.killed || notif.replied) return errorResult(NativeConstants.ENOENT)
        return success(0L)
    }

    private fun handleNotifSend(
        listener: SimulatedFd.SeccompNotifListener,
        arg: ManagedSegment,
    ): SimResult {
        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
        val id = arg.readLong(Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET)
        val value = arg.readLong(Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET)
        val error = arg.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET)
        val flags = arg.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET)
        val isContinue = (flags and NativeConstants.SECCOMP_USER_NOTIF_FLAG_CONTINUE.toInt()) != 0
        if (isContinue && (error != 0 || value != 0L)) {
            listener.einvalCount++
            recordedInvalidReplies.incrementAndGet()
            return errorResult(NativeConstants.EINVAL)
        }
        val notif = listener.inFlight.remove(id) ?: return errorResult(NativeConstants.ENOENT)
        if (notif.replied) {
            listener.doubleReplyCount++
            recordedDoubleReplies.incrementAndGet()
            return errorResult(NativeConstants.ENOENT)
        }
        if (notif.killed) return errorResult(NativeConstants.ENOENT)
        notif.replied = true
        listener.replies.add(SimReply(id, value, error, flags))
        record("send(id=$id, err=$error, flags=$flags)")
        return success(0L)
    }

    private fun handleNotifAddFd(
        listener: SimulatedFd.SeccompNotifListener,
        arg: ManagedSegment,
    ): SimResult {
        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
        val id = arg.readLong(Layouts.SECCOMP_NOTIF_ADDFD_ID_OFFSET)
        val flags = arg.readInt(Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET)
        val srcFd = arg.readInt(Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET)
        if (!fds.containsKey(srcFd)) return errorResult(NativeConstants.EBADF)
        val notif = listener.inFlight[id] ?: return errorResult(NativeConstants.ENOENT)
        if (notif.killed || notif.replied) return errorResult(NativeConstants.ENOENT)
        val targetFd = listener.nextTraceeFd++
        if ((flags and NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt()) != 0) {
            notif.replied = true
            listener.inFlight.remove(id)
            listener.replies.add(SimReply(id, targetFd.toLong(), 0, flags, injectedFd = targetFd))
            record("addfd-send(id=$id, src=$srcFd, target=$targetFd)")
        }
        return success(targetFd.toLong())
    }

    private fun evalPollSlot(
        slot: PollFdSegment,
        allowSpurious: Boolean,
    ): Boolean {
        val rawFd = slot.getFd()
        if (rawFd < 0) return false
        val events = slot.getEvents().toInt()
        val entry = fds[rawFd]
        val revents =
            when (entry) {
                null -> NativeConstants.POLLNVAL.toInt()
                is SimulatedFd.UnixServerSocket -> if (entry.readable) NativeConstants.POLLIN.toInt() and events else 0
                is SimulatedFd.UnixStreamSocket -> streamRevents(entry, events)
                is SimulatedFd.SeccompNotifListener -> listenerRevents(entry, events)
                is SimulatedFd.EventFd -> eventFdRevents(entry, events)
                is SimulatedFd.PidFd -> if (entry.exited) NativeConstants.POLLIN.toInt() and events else 0
                is SimulatedFd.RegularFile -> NativeConstants.POLLIN.toInt() and events
            }
        val effective = if (revents != 0) {
            revents
        } else if (allowSpurious) {
            NativeConstants.POLLIN.toInt() and events
        } else {
            0
        }
        slot.setRevents(effective.toShort())
        return effective != 0
    }

    private fun streamRevents(
        entry: SimulatedFd.UnixStreamSocket,
        events: Int,
    ): Int {
        var mask = entry.errorMask
        if (entry.peerClosed) mask = mask or NativeConstants.POLLHUP.toInt()
        if (entry.readQueue.isNotEmpty() || entry.pendingReceivedFds.isNotEmpty()) mask = mask or (NativeConstants.POLLIN.toInt() and events)
        if (entry.writable) mask = mask or (NativeConstants.POLLOUT.toInt() and events)
        return mask
    }

    private fun listenerRevents(
        entry: SimulatedFd.SeccompNotifListener,
        events: Int,
    ): Int {
        var mask = 0
        if (entry.pending.isNotEmpty()) mask = mask or (NativeConstants.POLLIN.toInt() and events)
        if (entry.producerExited) mask = mask or NativeConstants.POLLHUP.toInt()
        return mask
    }

    private fun eventFdRevents(
        entry: SimulatedFd.EventFd,
        events: Int,
    ): Int =
        if (entry.errorMask != 0) {
            entry.errorMask
        } else if (entry.counter > 0L) {
            NativeConstants.POLLIN.toInt() and events
        } else {
            0
        }

    private inner class SimRaw : RawSyscallOperations {
        override fun syscall(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
            a5: NativeArg,
            a6: NativeArg,
        ): SimResult =
            if (nr == EVENTFD2_NR_AMD64 || nr == EVENTFD2_NR_AARCH64) {
                subprocess.eventfd(a1.asLong.toInt(), a2.asLong.toInt())
            } else {
                errorResult(NativeConstants.ENOSYS)
            }

        override fun syscall4(
            nr: Long,
            a1: NativeArg,
            a2: NativeArg,
            a3: NativeArg,
            a4: NativeArg,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: ManagedSegment,
        ): SimResult =
            synchronized(lock) {
                val listener = fds[fd.value] as? SimulatedFd.SeccompNotifListener ?: return errorResult(NativeConstants.EBADF)
                when (request) {
                    NativeConstants.SECCOMP_IOCTL_NOTIF_RECV -> handleNotifRecv(listener, arg)
                    NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID -> handleNotifIdValid(listener, arg)
                    NativeConstants.SECCOMP_IOCTL_NOTIF_SEND -> handleNotifSend(listener, arg)
                    NativeConstants.SECCOMP_IOCTL_NOTIF_ADDFD -> handleNotifAddFd(listener, arg)
                    else -> errorResult(NativeConstants.EINVAL)
                }
            }

        override fun ioctl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            request: Long,
            arg: Long,
        ): SimResult = errorResult(NativeConstants.EINVAL)

        override fun fcntl(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            cmd: Int,
            arg: Long,
        ): SimResult =
            synchronized(lock) {
                val entry = fds[fd.value] ?: return errorResult(NativeConstants.EBADF)
                when (cmd) {
                    NativeConstants.F_GETFD -> success(NativeConstants.FD_CLOEXEC.toLong())
                    NativeConstants.F_SETFD -> success(0L)
                    NativeConstants.F_GETFL -> {
                        val nb = (entry as? SimulatedFd.SeccompNotifListener)?.nonBlocking == true
                        success(if (nb) NativeConstants.O_NONBLOCK else 0L)
                    }
                    NativeConstants.F_SETFL -> {
                        if (entry is SimulatedFd.SeccompNotifListener) {
                            entry.nonBlocking = (arg and NativeConstants.O_NONBLOCK) != 0L
                        }
                        success(0L)
                    }
                    else -> errorResult(NativeConstants.EINVAL)
                }
            }

        override fun poll(
            fds: ManagedSegment,
            nfds: Long,
            timeout: Int,
        ): SimResult =
            synchronized(lock) {
                if (faultProfile.clockStepMillis > 0L) {
                    val _ = clock.advanceMillis(faultProfile.clockStepMillis)
                }
                if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
                val allowSpurious = rng.chance(faultProfile.spuriousPollWakeRate)
                var ready = 0L
                for (i in 0 until nfds.toInt()) {
                    val slot = PollFdSegment.of(fds.asSlice(Layouts.POLLFD_SIZE * i, Layouts.POLLFD_SIZE))
                    if (evalPollSlot(slot, allowSpurious)) ready++
                }
                if (ready == 0L && timeout > 0) {
                    val _ = clock.advanceMillis(timeout.toLong())
                }
                success(ready)
            }
    }

    private inner class SimFileSystem : NativeFileSystem {
        override fun open(
            path: ManagedSegment,
            flags: OpenFlags,
            mode: Int,
        ): SimResult = errorResult(NativeConstants.ENOENT)

        override fun openat(
            dirfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            path: ManagedSegment,
            flags: OpenFlags,
            mode: Int,
        ): SimResult = errorResult(NativeConstants.ENOENT)

        override fun readlink(
            path: ManagedSegment,
            buf: ManagedSegment,
            bufsiz: Long,
        ): SimResult = errorResult(NativeConstants.ENOENT)

        override fun mmap(
            addr: Long,
            length: Long,
            prot: MmapProt,
            flags: MmapFlags,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            offset: Long,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): SimResult {
            if (!fd.claimForClose()) return errorResult(NativeConstants.EBADF)
            return synchronized(lock) {
                if (removeFd(fd.value)) success(0L) else errorResult(NativeConstants.EBADF)
            }
        }
    }

    private inner class SimNetworking : NativeNetworking {
        override fun socketpair(
            domain: Int,
            type: Int,
            protocol: Int,
            sv: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun socket(
            domain: Int,
            type: Int,
            protocol: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun bind(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            addr: ManagedSegment,
            addrlen: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun listen(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            backlog: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun accept(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            addr: ManagedSegment,
            addrlen: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun accept4(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            addr: ManagedSegment,
            addrlen: ManagedSegment,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.EAGAIN)

        override fun connect(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            addr: ManagedSegment,
            addrlen: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun sendmsg(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            msg: ManagedSegment,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun recvmsg(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            msg: ManagedSegment,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun recv(
            sockfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            len: Long,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.EAGAIN)
    }

    private inner class SimProcess : NativeProcess {
        override fun gettid(): Tid = Tid(1000)

        override fun prctl(command: PrctlCommand): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun pidfdOpen(
            pid: Pid,
            flags: Int,
        ): SimResult {
            val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.PidFd(it, pid.value) } }
            return success(rawFd.toLong(), listOf(NativeDescriptorReceipt.acquired(rawFd, synthetic = true)))
        }

        override fun pidfdGetFd(
            pidfd: FileDescriptor<*, FdState.Open, FdOwnership>,
            targetFd: Int,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun archPrctl(
            code: Int,
            addr: Long,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun archPrctl(
            code: Int,
            addr: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)
    }

    private inner class SimMemory : NativeMemory {
        override fun processVmReadv(
            pid: Pid,
            localIov: ManagedSegment,
            liovcnt: Long,
            remoteIov: ManagedSegment,
            riovcnt: Long,
            flags: Long,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun processVmWritev(
            pid: Pid,
            localIov: ManagedSegment,
            liovcnt: Long,
            remoteIov: ManagedSegment,
            riovcnt: Long,
            flags: Long,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun read(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): SimResult =
            synchronized(lock) {
                when (val entry = fds[fd.value]) {
                    null -> errorResult(NativeConstants.EBADF)
                    is SimulatedFd.EventFd -> {
                        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
                        if (entry.counter == 0L) return errorResult(NativeConstants.EAGAIN)
                        val value = entry.counter
                        entry.counter = 0L
                        buf.writeLong(0L, value)
                        success(Long.SIZE_BYTES.toLong())
                    }
                    is SimulatedFd.UnixStreamSocket -> {
                        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
                        val next = entry.readQueue.pollFirst() ?: return if (entry.peerClosed) success(0L) else errorResult(NativeConstants.EAGAIN)
                        buf.writeByte(0L, next)
                        success(1L)
                    }
                    else -> errorResult(NativeConstants.EAGAIN)
                }
            }

        override fun write(
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            buf: ManagedSegment,
            count: Long,
        ): SimResult =
            synchronized(lock) {
                when (val entry = fds[fd.value]) {
                    null -> errorResult(NativeConstants.EBADF)
                    is SimulatedFd.EventFd -> {
                        if (rng.chance(faultProfile.eintrRate)) return errorResult(NativeConstants.EINTR)
                        val delta = buf.readLong(0L)
                        if (delta == -1L) return errorResult(NativeConstants.EINVAL)
                        entry.counter = entry.counter + delta
                        success(Long.SIZE_BYTES.toLong())
                    }
                    is SimulatedFd.UnixStreamSocket -> {
                        if (rng.chance(faultProfile.eagainRate)) return errorResult(NativeConstants.EAGAIN)
                        success(count)
                    }
                    else -> success(count)
                }
            }

        context(arena: NativeArena)
        override fun newSockFProg(filters: List<BpfInstruction>): ManagedSegment = arena.allocate(Layouts.SOCK_FPROG)
    }

    private inner class SimSubprocess : NativeSubprocess {
        override fun spawnCapabilities(): SpawnCapabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = false)

        override fun posixSpawnAttrInit(attr: ManagedSegment): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnAttrDestroy(attr: ManagedSegment): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnAttrSetFlags(
            attr: ManagedSegment,
            flags: Short,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnAttrSetPgroup(
            attr: ManagedSegment,
            pgroup: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnAttrSetSigmask(
            attr: ManagedSegment,
            sigmask: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnAttrSetSigdefault(
            attr: ManagedSegment,
            sigdefault: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsInit(actions: ManagedSegment): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsDestroy(actions: ManagedSegment): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsAddDup2(
            actions: ManagedSegment,
            fildes: Int,
            newfildes: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsAddClose(
            actions: ManagedSegment,
            fildes: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsAddChdirNp(
            actions: ManagedSegment,
            path: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawnFileActionsAddCloseFromNp(
            actions: ManagedSegment,
            fromFd: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun posixSpawn(
            pidOut: ManagedSegment,
            executablePath: ManagedSegment,
            fileActions: ManagedSegment,
            attrp: ManagedSegment,
            argv: ManagedSegment,
            envp: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun sigEmptySet(set: ManagedSegment): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun sigAddSet(
            set: ManagedSegment,
            signum: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun pipe2(
            fdsOut: ManagedSegment,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun epollCreate1(flags: Int): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun epollCtl(
            epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
            op: Int,
            targetFd: Int,
            event: ManagedSegment,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun epollWait(
            epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
            events: ManagedSegment,
            maxEvents: Int,
            timeoutMillis: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun waitidPidfd(
            pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
            siginfo: ManagedSegment,
            options: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun pidfdSendSignal(
            pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership>,
            signal: Int,
            info: ManagedSegment,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun closeRange(
            first: Int,
            last: Int,
            flags: Int,
        ): SimResult = errorResult(NativeConstants.ENOSYS)

        override fun eventfd(
            initval: Int,
            flags: Int,
        ): SimResult {
            val rawFd = synchronized(lock) { allocateRawFd { SimulatedFd.EventFd(it, initval.toLong()) } }
            return success(rawFd.toLong(), listOf(NativeDescriptorReceipt.acquired(rawFd, synthetic = true)))
        }
    }

    public companion object {
        public const val FIRST_SIM_FD: Int = 20_000
        public const val MAX_SIM_FD: Int = 30_000
        private const val MAX_TRACE_ENTRIES = 64
        private const val EVENTFD2_NR_AMD64 = 290L
        private const val EVENTFD2_NR_AARCH64 = 19L
    }
}
