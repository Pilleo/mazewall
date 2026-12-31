package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.PortalWorkerContainment
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.landlock.Landlock
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.Pid
import dev.mazewall.platform.subprocess.ProcessHardening
import dev.mazewall.platform.subprocess.SeqpacketSidecarLoop
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.ProtectedProcessTarget
import dev.mazewall.seccomp.PureJavaBpfEngine
import dev.mazewall.seccomp.SealedSpawnerSeccompComposer
import dev.mazewall.seccomp.SeccompPlatformProbe
import dev.mazewall.seccomp.SubprocessSeccompComposer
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
        ProcessHardening.lockNonDumpable(engine, roleLabel = "sealed-spawner-helper")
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

    private fun runEventLoop(
        engine: NativeEngine,
        transport: SealedSpawnerTransport,
        server: SealedSpawnerServer,
    ) {
        val hostPidfd = requireNotNull(server.hostPidFileDescriptor()) { "Missing pinned host pidfd" }
        SeqpacketSidecarLoop.run(
            engine = engine,
            controlFd = transport.rawFd,
            hostPidfd = hostPidfd,
            defaultTimeoutMs = DEFAULT_POLL_TIMEOUT_MS,
            enforceDeadlinesAndNextTimeoutMs = server::enforceDeadlinesAndNextTimeoutMs,
            onControlReadable = server::processNextControlPacket,
            label = "helper",
        )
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
                val _ = PureJavaBpfEngine.installFilter(arch, sockFprog, dev.mazewall.seccomp.SeccompInstallMode.ProcessWideTsync, native = engine)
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
