package io.mazewall.portal

import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.socket.RealSocketManager
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.logging.Level
import java.util.logging.Logger

/** Bounded root service; each accepted control channel owns one worker until broker disconnect. */
internal class PortalIsolatedLauncherService private constructor(
    private val registry: PortalIsolatedLauncherRegistry,
    private val server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val credentialPool: PortalIsolatedCredentialPool,
    private val backend: PortalIsolatedLauncherBackend,
    private val serviceLock: PortalIsolatedLauncherLock,
) : AutoCloseable {
    private val running = AtomicBoolean(true)
    private val serverClosed = AtomicBoolean()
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
        try {
            while (running.get()) {
                val control =
                    try {
                        RealSocketManager.accept(server)
                    } catch (failure: IllegalStateException) {
                        if (!running.get()) break
                        throw failure
                    }
                try {
                    executor.execute { serveSession(control) }
                } catch (_: RejectedExecutionException) {
                    RealSocketManager.close(control)
                }
            }
        } finally {
            close()
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [worker-boundary] Log every isolated launcher session Throwable (incl. Error) without terminating the accept loop.
    private fun serveSession(control: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        try {
            PortalIsolatedLauncherSession(
                registry,
                credentialPool,
                backend,
                active = running::get,
            ).serve(control)
        } catch (failure: Throwable) {
            LOGGER.log(Level.WARNING, "isolated launcher session failed: ${failure.message ?: failure.javaClass.simpleName}", failure)
        }
    }

    override fun close() {
        if (!running.compareAndSet(true, false) && serverClosed.get()) return
        val retirement = io.mazewall.platform.fd
            .ResourceRetirement()
        if (serverClosed.compareAndSet(false, true)) {
            retirement.attempt { RealSocketManager.close(server) }
        }
        executor.shutdown()
        retirement.attempt {
            check(executor.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                "isolated launcher sessions did not retire before shutdown"
            }
        }
        retirement.attempt { Files.deleteIfExists(registry.socketPath) }
        retirement.attempt { serviceLock.close() }
        retirement.finish()
    }

    companion object {
        fun open(registry: PortalIsolatedLauncherRegistry): PortalIsolatedLauncherService {
            val serviceLock = PortalIsolatedLauncherLock.acquire(registry.socketPath, 0)
            var server: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null
            return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    PortalIsolatedLauncherRecovery.reconcile(registry)
                    PortalIsolatedLauncherSocket.reconcile(registry.socketPath, 0, registry.brokerGid)
                    val openedServer = RealSocketManager.createUnixServer(registry.socketPath.toString()).also { server = it }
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
                    attempt { serviceLock.close() }
                },
            )
        }

        private const val SHUTDOWN_TIMEOUT_SECONDS = 15L
        private val LOGGER = Logger.getLogger(PortalIsolatedLauncherService::class.java.name)
    }
}

/** Entrypoint installed by the operator's root service unit. */
internal object PortalIsolatedLauncherMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == 1) { "usage: PortalIsolatedLauncherMain /absolute/path/to/launcher.conf" }
        val registry = PortalIsolatedLauncherInstallation.load(Path.of(args.single()))
        val service = PortalIsolatedLauncherService.open(registry)
        val hook = Thread.ofPlatform().unstarted {
            try {
                service.close()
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
