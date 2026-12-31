package dev.mazewall.portal.internal
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.PollFdSegment
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.socket.NonblockingUnixStream
import dev.mazewall.platform.socket.RealSocketManager
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.logging.Level
import java.util.logging.Logger

/** Bounded root service; each accepted control channel owns one worker until broker disconnect. */
internal class PortalIsolatedLauncherService internal constructor(
    private val registry: PortalIsolatedLauncherRegistry,
    private val server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val credentialPool: PortalIsolatedCredentialPool,
    private val backend: PortalIsolatedLauncherBackend,
    private val serviceLock: PortalIsolatedLauncherLock,
    private val shutdownTimeoutMillis: Long = TimeUnit.SECONDS.toMillis(SHUTDOWN_TIMEOUT_SECONDS),
    private val shutdownNowTimeoutMillis: Long = TimeUnit.SECONDS.toMillis(SHUTDOWN_NOW_TIMEOUT_SECONDS),
) : Retireable {
    private sealed interface AcceptLoopState {
        data object NotStarted : AcceptLoopState

        data class Running(
            val thread: Thread,
        ) : AcceptLoopState

        data object Exited : AcceptLoopState
    }

    private enum class CloseStage {
        OPEN,
        SERVER_CLOSED,
        FULLY_CLOSED,
    }

    private val running = AtomicBoolean(true)
    private val acceptLoopState =
        java.util.concurrent.atomic
            .AtomicReference<AcceptLoopState>(AcceptLoopState.NotStarted)
    private val loopExited = CountDownLatch(1)
    private val closeLock = Any()
    private var closeStage: CloseStage = CloseStage.OPEN
    private val executor =
        ThreadPoolExecutor(
            0,
            registry.credentialCount,
            30,
            TimeUnit.SECONDS,
            SynchronousQueue(),
            Thread.ofPlatform().name("portal-isolated-launch-", 0).factory(),
        )

    fun run() {
        acceptLoopState.set(AcceptLoopState.Running(Thread.currentThread()))
        try {
            NativeArena.ofConfined().use { arena ->
                val pollFd = PollFdSegment.of(arena.allocate(Layouts.POLLFD))
                pollFd.setFd(server.value)
                pollFd.setEvents(NativeConstants.POLLIN)
                while (running.get()) {
                    pollNextControl(pollFd)?.let(::dispatchAccepted)
                }
            }
        } finally {
            acceptLoopState.set(AcceptLoopState.Exited)
            loopExited.countDown()
            retire()
        }
    }

    private fun pollNextControl(pollFd: PollFdSegment): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? {
        val engine = LinuxNative.snapshot()
        val count =
            when (val pollRes = engine.raw.poll(pollFd.managed, 1L, ACCEPT_POLL_MS)) {
                is LinuxNative.SyscallResult.Success -> pollRes.value
                is LinuxNative.SyscallResult.Error -> {
                    if (pollRes.errno == NativeConstants.EINTR || !running.get()) return null
                    error("isolated launcher accept poll failed errno=${pollRes.errno}")
                }
            }
        if (count <= 0L || (pollFd.getRevents().toInt() and NativeConstants.POLLIN.toInt()) == 0) {
            return null
        }
        return acceptNonblockingOrNull(engine)
    }

    private fun dispatchAccepted(control: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        try {
            dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = { executor.execute { serveSession(control) } },
                rollback = { attempt { RealSocketManager.close(control) } },
            )
        } catch (_: RejectedExecutionException) {
            // Shutdown race: accepted socket was already closed by rollback.
        }
    }

    private fun acceptNonblockingOrNull(engine: NativeEngine): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? =
        when (val accepted = engine.networking.accept4(server, ManagedSegment.NULL, ManagedSegment.NULL, NativeConstants.SOCK_CLOEXEC)) {
            is LinuxNative.SyscallResult.Success ->
                accepted.getFdOrThrow("isolated launcher accept", FileDescriptorRole.UnixSocket)
            is LinuxNative.SyscallResult.Error -> {
                val transient =
                    accepted.errno == NativeConstants.EAGAIN ||
                        accepted.errno == NativeConstants.EINTR ||
                        accepted.errno == ECONNABORTED
                if (transient || !running.get()) {
                    null
                } else {
                    error("isolated launcher accept4 failed errno=${accepted.errno}")
                }
            }
        }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [worker-boundary] Log launcher session Exceptions without killing accept loop; Errors propagate.
    private fun serveSession(control: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        try {
            PortalIsolatedLauncherSession(
                registry,
                credentialPool,
                backend,
                active = running::get,
            ).serve(control)
        } catch (failure: Exception) {
            LOGGER.log(Level.WARNING, "isolated launcher session failed: ${failure.message ?: failure.javaClass.simpleName}", failure)
        }
    }

    override fun retire() {
        running.set(false)
        val retirement = dev.mazewall.platform.fd
            .ResourceRetirement()
        val loopDidExit = awaitAcceptLoopExit(retirement)
        synchronized(closeLock) {
            if (closeStage == CloseStage.FULLY_CLOSED) {
                retirement.finish()
                return
            }
            // Only close the listening FD once the accept loop is no longer polling it.
            if (loopDidExit && closeStage == CloseStage.OPEN) {
                closeStage = CloseStage.SERVER_CLOSED
                retirement.attempt { RealSocketManager.close(server) }
            }
            val sessionsTerminated = shutdownExecutor(retirement)
            // Keep serviceLock held and socket in place while any session/worker remains alive so
            // a restarted daemon cannot reclaim active worker UIDs/GIDs.
            if (sessionsTerminated && loopDidExit) {
                retirement.attempt { Files.deleteIfExists(registry.socketPath) }
                retirement.attempt { serviceLock.retire() }
                closeStage = CloseStage.FULLY_CLOSED
            }
        }
        retirement.finish()
    }

    private fun awaitAcceptLoopExit(retirement: dev.mazewall.platform.fd.ResourceRetirement): Boolean {
        val thread = when (val current: AcceptLoopState = acceptLoopState.get()) {
            AcceptLoopState.NotStarted, AcceptLoopState.Exited -> return true
            is AcceptLoopState.Running -> current.thread
        }
        if (thread === Thread.currentThread()) return true
        thread.interrupt()
        var exited = false
        retirement.attempt {
            exited = loopExited.await(shutdownTimeoutMillis, TimeUnit.MILLISECONDS)
            check(exited) { "isolated launcher accept loop did not exit before shutdown" }
        }
        return exited
    }

    private fun shutdownExecutor(retirement: dev.mazewall.platform.fd.ResourceRetirement): Boolean {
        executor.shutdown()
        if (executor.isTerminated) return true
        var terminated = false
        retirement.attempt {
            terminated = executor.awaitTermination(shutdownTimeoutMillis, TimeUnit.MILLISECONDS)
            if (!terminated) {
                executor.shutdownNow()
                terminated = executor.awaitTermination(shutdownNowTimeoutMillis, TimeUnit.MILLISECONDS)
            }
            check(terminated) { "isolated launcher sessions did not retire before shutdown" }
        }
        return terminated
    }

    internal fun markLoopStartedForTest(thread: Thread) {
        acceptLoopState.set(AcceptLoopState.Running(thread))
    }

    internal fun markLoopExitedForTest() {
        acceptLoopState.set(AcceptLoopState.Exited)
        loopExited.countDown()
    }

    companion object {
        fun open(registry: PortalIsolatedLauncherRegistry): PortalIsolatedLauncherService {
            val serviceLock = PortalIsolatedLauncherLock.acquire(registry.socketPath, 0)
            var server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
            return dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    PortalIsolatedLauncherRecovery.reconcile(registry)
                    PortalIsolatedLauncherSocket.reconcile(registry.socketPath, 0, registry.brokerGid)
                    val engine = LinuxNative.snapshot()
                    val openedServer = RealSocketManager.capture(engine).createUnixServer(registry.socketPath.toString()).also { server = it }
                    NonblockingUnixStream.setNonblocking(engine.raw, openedServer).getOrThrow("isolated launcher O_NONBLOCK")
                    Files.setAttribute(registry.socketPath, "unix:uid", 0, NOFOLLOW_LINKS)
                    Files.setAttribute(registry.socketPath, "unix:gid", registry.brokerGid.toInt(), NOFOLLOW_LINKS)
                    Files.setPosixFilePermissions(registry.socketPath, PosixFilePermissions.fromString("rw-rw----"))
                    val pool =
                        PortalIsolatedCredentialPool(
                            registry.workerUidStart,
                            registry.workerGidStart,
                            registry.credentialCount,
                        ) { uid, gid ->
                            uid != registry.brokerUid &&
                                gid != registry.brokerGid &&
                                PortalIsolatedHostIdentityCatalog.isAvailable(uid, gid)
                        }
                    PortalIsolatedLauncherService(
                        registry,
                        openedServer,
                        pool,
                        PortalIsolatedLinuxLauncherBackend(registry),
                        serviceLock,
                    )
                },
                rollback = {
                    server?.let { fd -> attempt { RealSocketManager.close(fd) } }
                    attempt { Files.deleteIfExists(registry.socketPath) }
                    attempt { serviceLock.retire() }
                },
            )
        }

        private const val ECONNABORTED = 103
        private const val ACCEPT_POLL_MS = 50
        private const val SHUTDOWN_TIMEOUT_SECONDS = 15L
        private const val SHUTDOWN_NOW_TIMEOUT_SECONDS = 5L
        private val LOGGER = Logger.getLogger(PortalIsolatedLauncherService::class.java.name)
    }
}

/** Entrypoint installed by the operator's root service unit. */
internal object PortalIsolatedLauncherMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1) { "usage: PortalIsolatedLauncherMain /absolute/path/to/launcher.conf" }
        val registry = PortalIsolatedLauncherInstallation.load(Path.of(args.single()))
        PortalIsolatedLauncherService.open(registry).retireAfter { service ->
            val hook = Thread.ofPlatform().unstarted {
                try {
                    service.retire()
                } catch (failure: java.io.IOException) {
                    System.err.println("isolated launcher shutdown failed: ${failure.message ?: failure.javaClass.simpleName}")
                } catch (failure: IllegalStateException) {
                    System.err.println("isolated launcher shutdown failed: ${failure.message ?: failure.javaClass.simpleName}")
                }
            }
            Runtime.getRuntime().addShutdownHook(hook)
            try {
                service.run()
            } finally {
                try {
                    Runtime.getRuntime().removeShutdownHook(hook)
                } catch (_: IllegalStateException) {
                    // JVM shutdown is already executing this hook.
                }
            }
        }
    }
}
