package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.PortalWorkerContainment
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.landlock.Landlock
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.retireAfter
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.seccomp.ProtectedProcessTarget
import io.mazewall.seccomp.PureJavaBpfEngine
import io.mazewall.seccomp.SealedSpawnerSeccompComposer
import io.mazewall.seccomp.SeccompPlatformProbe
import io.mazewall.seccomp.SubprocessSeccompComposer
import java.nio.file.Path

/**
 * Pure-JVM (`-Xint`) entrypoint for the opt-in `SealedProcessSpawner` child helper.
 *
 * Installs `PR_SET_DUMPABLE = 0`, verifies pre-exec Layer 1 Landlock via kernel probes, pins the
 * host process via `pidfd_open` + `getppid`, installs Layer 1 `TSYNC` Seccomp, and runs a
 * multiplexed `epoll` loop serving sealed catalog spawns over `SOCK_SEQPACKET`.
 */
@OptIn(MazewallExperimental::class)
internal object SealedSpawnerMain {
    private const val CONTROL_SOCKET_RAW_FD = 3
    private const val DUPED_CONTROL_MIN_FD = 4
    private const val CONTROL_EVENT_TOKEN = 1L
    private const val HOST_PIDFD_TOKEN = 2L
    private const val EPOLL_EVENT_CAPACITY = 4
    private const val DEFAULT_POLL_TIMEOUT_MS = 1000

    @JvmStatic
    @JvmName("main")
    internal fun main(args: Array<String>) {
        require(args.isEmpty()) { "SealedSpawnerMain does not accept arguments (received ${args.size})" }
        val engine = LinuxNative.snapshot()
        val arch = Arch.current()
        val selfPid = ProcessHandle.current().pid().toInt()
        val selfPgid = engine.process
            .getpgid(0)
            .getOrThrow("getpgid(0)")
            .toInt()
        val helperTarget = ProtectedProcessTarget(selfPid, selfPgid)

        val landlockAbi = Landlock.getAbiVersion()
        lockNonDumpable(engine)
        val controlSocket = SeqpacketSocket.adoptInherited(engine, CONTROL_SOCKET_RAW_FD, DUPED_CONTROL_MIN_FD)
        val transport = SeqpacketSpawnerTransport(engine, controlSocket)
        val bootstrap = KernelHelperBootstrap(engine, arch, landlockAbi)
        val spawner = DefaultHelperChildSpawner(engine, arch, landlockAbi)
        val server = SealedSpawnerServer(engine, transport, bootstrap, spawner, helperTarget)

        transport.retireAfter {
            try {
                if (server.performInitialSeal()) {
                    runEventLoop(engine, transport, server)
                }
            } finally {
                server.closeAllActiveAndMarkClosed()
            }
        }
    }

    private fun lockNonDumpable(engine: NativeEngine) {
        engine.process.prctl(PrctlCommand.SetDumpable(false)).getOrThrow("prctl(PR_SET_DUMPABLE, 0)")
        val dumpable = engine.process.prctl(PrctlCommand.GetDumpable).getOrThrow("prctl(PR_GET_DUMPABLE)")
        check(dumpable == 0L) { "Helper PR_GET_DUMPABLE remained $dumpable after PR_SET_DUMPABLE(0)" }
    }

    private fun runEventLoop(
        engine: NativeEngine,
        transport: SealedSpawnerTransport,
        server: SealedSpawnerServer,
    ) {
        val hostPidfd = requireNotNull(server.hostPidFileDescriptor()) { "Missing pinned host pidfd" }
        val epfd =
            engine.subprocess
                .epollCreate1(NativeConstants.EPOLL_CLOEXEC)
                .getFdOrThrow("epoll_create1(helper)", FileDescriptorRole.Epoll)
        epfd.use(engine.fileSystem) { loopEpoll ->
            registerLoopDescriptors(engine, loopEpoll, transport.rawFd, hostPidfd.value)
            NativeArena.ofConfined().use { arena ->
                val events = EpollEventSegment.allocateArray(arena, EPOLL_EVENT_CAPACITY)
                loopUntilExit(engine, loopEpoll, events, server)
            }
        }
    }

    private fun registerLoopDescriptors(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        controlFd: Int,
        hostPidFd: Int,
    ) {
        addEpollInterest(engine, epfd, controlFd, CONTROL_EVENT_TOKEN, NativeConstants.EPOLLIN or NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)
        addEpollInterest(engine, epfd, hostPidFd, HOST_PIDFD_TOKEN, NativeConstants.EPOLLIN)
    }

    private fun addEpollInterest(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        fd: Int,
        token: Long,
        eventsMask: Int,
    ) {
        NativeArena.ofConfined().use { arena ->
            val ev = EpollEventSegment.allocate(arena)
            ev.setEvents(eventsMask)
            ev.setData(token)
            engine.subprocess.epollCtl(epfd, NativeConstants.EPOLL_CTL_ADD, fd, ev.managed).getOrThrow("epoll_ctl(ADD)")
        }
    }

    private fun loopUntilExit(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
        server: SealedSpawnerServer,
    ) {
        var keepRunning = true
        while (keepRunning) {
            val timeoutMs = server.enforceDeadlinesAndNextTimeoutMs(DEFAULT_POLL_TIMEOUT_MS)
            val readyCount = pollOnce(engine, epfd, events, timeoutMs)
            val _ = server.enforceDeadlinesAndNextTimeoutMs(DEFAULT_POLL_TIMEOUT_MS)
            for (i in 0 until readyCount) {
                val token = events.getData(i)
                val revents = events.getEvents(i)
                if (token == HOST_PIDFD_TOKEN) {
                    keepRunning = false
                } else if (token == CONTROL_EVENT_TOKEN && !handleControlReady(revents, server)) {
                    keepRunning = false
                }
            }
        }
    }

    private fun pollOnce(
        engine: NativeEngine,
        epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership>,
        events: EpollEventSegment,
        timeoutMs: Int,
    ): Int {
        while (true) {
            when (val res = engine.subprocess.epollWait(epfd, events.managed, EPOLL_EVENT_CAPACITY, timeoutMs)) {
                is LinuxNative.SyscallResult.Success -> return res.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    res.throwErrno("epoll_wait(helper)")
                }
            }
        }
    }

    private fun handleControlReady(
        revents: Int,
        server: SealedSpawnerServer,
    ): Boolean {
        if ((revents and NativeConstants.EPOLLIN) != 0) {
            return server.processNextControlPacket()
        }
        return (revents and (NativeConstants.EPOLLHUP or NativeConstants.EPOLLERR)) == 0
    }

    private class KernelHelperBootstrap(
        private val engine: NativeEngine,
        private val arch: Arch,
        private val landlockAbi: Int,
    ) : SealedHelperBootstrap {
        override fun initializeCeiling(
            sealRequest: SealedSpawnerRequest.SealCatalog,
            helperTarget: ProtectedProcessTarget,
        ): InitializedHelperCeiling {
            val ppidBefore = engine.process
                .getppid()
                .getOrThrow("getppid(before pidfd)")
                .toInt()
            check(ppidBefore == sealRequest.hostPid) {
                "Unexpected parent PID before pidfd pinning: expected=${sealRequest.hostPid}, actual=$ppidBefore"
            }
            val hostPidfd =
                engine.process
                    .pidfdOpen(Pid(sealRequest.hostPid), 0)
                    .getFdOrThrow("pidfd_open(hostPid=${sealRequest.hostPid})", FileDescriptorRole.Pid)
            return ResourceRetirement.runWithRollback(
                action = {
                    val ppidAfter = engine.process
                        .getppid()
                        .getOrThrow("getppid(after pidfd)")
                        .toInt()
                    check(ppidAfter == sealRequest.hostPid) {
                        "Parent PID changed while pinning host pidfd: $ppidAfter"
                    }
                    PortalWorkerContainment.verifyPreExecLandlockActive(
                        native = engine,
                        probeCanary = sealRequest.probeCanaryPath?.let(Path::of),
                    )
                    check(landlockAbi >= 1) { "Landlock ABI v1+ required in helper (got v$landlockAbi)" }
                    check(SeccompPlatformProbe.isSeccompTsyncSupported(engine)) {
                        "SECCOMP_FILTER_FLAG_TSYNC required in sealed spawner helper"
                    }
                    warmupHelperSubsystems()
                    installLayer1Seccomp(
                        sealRequest,
                        hostTarget = ProtectedProcessTarget(sealRequest.hostPid, sealRequest.hostPgid),
                        helperTarget = helperTarget,
                    )
                    SealedSpawnerHelperState.markSealed()
                    InitializedHelperCeiling(hostPidfd = hostPidfd, landlockAbi = landlockAbi)
                },
                rollback = {
                    if (hostPidfd.isLiveForIo()) hostPidfd.close(engine.fileSystem)
                },
            )
        }

        private fun warmupHelperSubsystems() {
            // Initialize shared epoll thread & preload spawn classes before TSYNC lockdown.
            check(SubprocessEpollPoller.shared().allocateToken() > 0L)
            check(SubprocessSeccompComposer.hashCode() != 0)
        }

        private fun installLayer1Seccomp(
            sealRequest: SealedSpawnerRequest.SealCatalog,
            hostTarget: ProtectedProcessTarget,
            helperTarget: ProtectedProcessTarget,
        ) {
            val allowTcp = sealRequest.entries.any { it.networkPolicy is ProcessNetworkPolicy.AllowTcpConnect }
            val allowDynLibs = sealRequest.entries.any { it.includeSystemLibraries }
            val allowChildFork = sealRequest.entries.any { !it.denyChildProcessFork }
            val program =
                SealedSpawnerSeccompComposer.compile(
                    arch = arch,
                    hostTarget = hostTarget,
                    allowTcpConnect = allowTcp,
                    allowDynamicSharedLibs = allowDynLibs,
                    allowChildFork = allowChildFork,
                    helperTarget = helperTarget,
                )
            SubprocessSeccompComposer.withPreparedProgram(program, engine) { sockFprog ->
                val _ = PureJavaBpfEngine.installFilter(arch, sockFprog, io.mazewall.seccomp.SeccompInstallMode.ProcessWideTsync, native = engine)
            }
        }
    }

    private class DefaultHelperChildSpawner(
        private val engine: NativeEngine,
        private val arch: Arch,
        private val landlockAbi: Int,
    ) : HelperChildSpawner {
        override fun spawn(
            spec: ProcessSandboxSpec,
            hostTarget: ProtectedProcessTarget,
            helperTarget: ProtectedProcessTarget,
            denyChildProcessFork: Boolean,
        ): HelperSpawnedChild =
            SealedHelperProcessPreparation.startFromSealedHelper(
                spec = spec,
                hostTarget = hostTarget,
                helperTarget = helperTarget,
                denyChildProcessFork = denyChildProcessFork,
                engine = engine,
                poller = SubprocessEpollPoller.shared(),
                landlockAbi = landlockAbi,
                arch = arch,
            )
    }
}
