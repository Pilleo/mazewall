package dev.mazewall.ffi.enforcer.networking
import dev.mazewall.enforcer.diagnostics.validateNotVirtual
import dev.mazewall.enforcer.internal.execution.LiveValidationTransport
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.ScopedBpfProgram
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStaticVerifier
import dev.mazewall.seccomp.BpfStatus
import dev.mazewall.seccomp.PureJavaBpfEngine
import dev.mazewall.seccomp.SeccompInstallMode
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Unified orchestrator for installing seccomp notification filters and establishing
 * socket handshakes with the supervisor/profiler daemon.
 *
 * This implementation replicates the coordinator pattern from the original profiler
 * to prevent deadlocks when supervising critical JVM operations (like open/openat).
 */
@MazewallInternal
public object SupervisorSeccompNotifInstaller {
    private val defaultConnect: (String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = { SupervisorSocketUtils.connectDescriptorWithRetry(it) }
    private val defaultSend: (Int, Int) -> Boolean = { socket, listener -> SupervisorSocketUtils.sendDescriptor(socket, listener) }
    private val defaultOnUnsupportedUserNotif: (String) -> Nothing = { msg -> throw MazewallException(msg) }

    private fun probeUserNotifSupported(native: NativeEngine): Boolean {
        if (!System.getProperty("os.name").equals("Linux", ignoreCase = true)) return false
        val arch = try {
            Arch.current()
        } catch (_: UnsupportedOperationException) {
            return false
        }
        val res = native.raw.syscall(
            arch.seccompSyscallNumber.toLong(),
            NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
            NativeArg.LongArg(
                dev.mazewall.seccomp.SeccompInstallMode.ThreadLocalWithListener
                    .kernelFlags(),
            ),
            NativeArg.NullArg,
        )
        return res is LinuxNative.SyscallResult.Error && res.errno == NativeConstants.EFAULT
    }

    private fun seccompSetModeFilter(
        native: NativeEngine,
        arch: Arch,
        flags: Long,
        prog: ManagedSegment,
    ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
        while (true) {
            val result = native.raw.syscall(
                arch.seccompSyscallNumber.toLong(),
                NativeArg.LongArg(NativeConstants.SECCOMP_SET_MODE_FILTER.toLong()),
                NativeArg.LongArg(flags),
                NativeArg.MemoryArg(prog),
            )
            if (result is LinuxNative.SyscallResult.Error && result.errno == NativeConstants.EINTR) {
                continue
            }
            return result
        }
    }

    private fun synchronizeProcessFilter(
        native: NativeEngine,
        arch: Arch,
        dummyBpf: BpfProgram<BpfStatus.Verified>,
        installationGate: SeccompInstallationGate,
    ) {
        val tsyncRes = ScopedBpfProgram.withProgram(dummyBpf, native) { dummyProg ->
            installationGate.commit {
                seccompSetModeFilter(native, arch, NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong(), dummyProg)
            }
        }
        when (tsyncRes) {
            is LinuxNative.SyscallResult.Error ->
                error(
                    "Process-wide profiling TSYNC failed: ${
                        dev.mazewall.seccomp.PureJavaBpfEngine.tsyncFailureDetail(tsyncRes.errno, null)
                    }",
                )

            is LinuxNative.SyscallResult.Success ->
                check(tsyncRes.value <= 0L) {
                    "Process-wide profiling TSYNC failed: ${
                        dev.mazewall.seccomp.PureJavaBpfEngine.tsyncFailureDetail(null, tsyncRes.value)
                    }"
                }
        }
    }

    internal fun reportCoordinatorOutcome(
        retirement: ResourceRetirement,
        handshake: SeccompInstallHandshake,
    ) {
        val reported = retirement.finishFailure() ?: return
        handshake.fail(reported)
        if (reported is Error) {
            // Preserve any earlier absorbing failure alongside a later fatal cleanup.
            retirement.attempt(handshake::checkActive)
            throw checkNotNull(retirement.finishFailure())
        }
    }

    private class CoordinatorHooks(
        val connect: (String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val send: (Int, Int) -> Boolean,
        val listener: ListenerConnection,
        val onUnsupportedUserNotif: (String) -> Nothing = defaultOnUnsupportedUserNotif,
    )

    private fun interface ListenerConnection {
        fun startAndAwait(
            socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            handshake: SeccompInstallHandshake,
        )
    }

    private fun latchListener(start: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, CountDownLatch) -> Unit): ListenerConnection =
        ListenerConnection { socket, handshake ->
            val ready = CountDownLatch(1)
            start(socket, ready)
            handshake.await(ready)
        }

    private sealed interface ValidationMode {
        data object Legacy : ValidationMode

        class Live(
            val receipt: LiveValidationTransport,
        ) : ValidationMode
    }

    /** The caller retains the listener and socket; the same transfer is used by the coordinator. */
    internal fun transferLiveListener(
        native: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        receipt: LiveValidationTransport,
        handshake: SeccompInstallHandshake,
    ): Boolean {
        handshake.checkActive()
        receipt.send(socket, ConfinedDeadline.mint(native) { TimeUnit.MILLISECONDS.toNanos(handshake.remainingMillis().toLong()) })
        handshake.checkActive()
        receipt.requireCurrent()
        handshake.checkActive()
        return SeccompInstallTransport(native, handshake).send(socket, listener)
    }

    private class CoordinatorSession(
        private val native: NativeEngine,
        private val socketPath: String,
        private val listenerFdVal: AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?>,
        private val handshake: SeccompInstallHandshake,
        private val mode: ValidationMode,
        private val hooks: CoordinatorHooks,
    ) {
        fun run() {
            val coordinator = ResourceRetirement()
            coordinator.attempt {
                val transport = SeccompInstallTransport(native, handshake)
                handshake.await(handshake.installed)
                handshake.publishApplied()
                handshake.checkActive()
                val socketFd = if (hooks.connect === defaultConnect) transport.connect(socketPath) else hooks.connect(socketPath)
                transferAndStartListener(transport, socketFd)
                handshake.advance(SeccompInstallStage.Ready)
            }
            reportCoordinatorOutcome(coordinator, handshake)
        }

        private fun transferAndStartListener(
            transport: SeccompInstallTransport,
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ) {
            var socketTransferred = false
            val connection = ResourceRetirement()
            connection.attempt {
                handshake.checkActive()
                // Claim the listener only once the coordinator is ready to use it.
                val fdRef = checkNotNull(listenerFdVal.getAndSet(null)) { "Seccomp listener handoff cancelled" }
                sendAndCloseListener(transport, socketFd, fdRef)
                handshake.advance(SeccompInstallStage.Transferred)
                handshake.checkActive()
                // The callback owns the socket on entry, including startup failure.
                socketTransferred = true
                hooks.listener.startAndAwait(socketFd, handshake)
            }
            if (!socketTransferred) {
                connection.attempt { native.fileSystem.close(socketFd).getOrThrow("close failed coordinator socket") }
            }
            connection.finish()
        }

        private fun sendAndCloseListener(
            transport: SeccompInstallTransport,
            socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            fdRef: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        ) {
            val transfer = ResourceRetirement()
            transfer.attempt {
                val sent = when (mode) {
                    ValidationMode.Legacy -> if (hooks.send === defaultSend) transport.send(socketFd, fdRef) else hooks.send(socketFd.value, fdRef.value)
                    is ValidationMode.Live -> transferLiveListener(native, socketFd, fdRef, mode.receipt, handshake)
                }
                check(sent) { "Failed to send seccomp listener FD to daemon" }
            }
            transfer.attempt { native.fileSystem.close(fdRef).getOrThrow("close transferred seccomp listener") }
            transfer.finish()
        }
    }

    /** Pre-armed pre-Landlock daemon thread so coordinator and listener threads keep Tier-1-only credentials. */
    internal class UncontainedCoordinator private constructor() : Retireable {
        private val started = CountDownLatch(1)
        private val armed = CountDownLatch(1)
        private val claimed = AtomicBoolean(false)
        private val action = AtomicReference<(() -> Unit)?>(null)
        private val thread: Thread = Thread
            .ofPlatform()
            .daemon(true)
            .inheritInheritableThreadLocals(false)
            .name("seccomp-install-coordinator")
            .unstarted {
                started.countDown()
                awaitUninterruptibly(armed)
                action.get()?.invoke()
            }

        private fun begin(): UncontainedCoordinator {
            thread.start()
            awaitUninterruptibly(started)
            return this
        }

        fun dispatch(task: () -> Unit): Thread {
            check(claimed.compareAndSet(false, true)) { "Uncontained coordinator already spent" }
            action.set(task)
            armed.countDown()
            return thread
        }

        override fun retire() {
            if (claimed.compareAndSet(false, true)) {
                armed.countDown()
                joinUninterruptibly(thread)
            }
        }

        internal fun isAliveForTest(): Boolean = thread.isAlive

        companion object {
            fun start(): UncontainedCoordinator = UncontainedCoordinator().begin()

            fun <T> withRunning(block: (UncontainedCoordinator) -> T): T {
                val coordinator = start()
                return dev.mazewall.platform.fd.ResourceRetirement.runWithCleanup(
                    action = { block(coordinator) },
                    cleanup = { attempt(coordinator::retire) },
                )
            }

            private fun awaitUninterruptibly(latch: CountDownLatch) {
                var interrupted = false
                try {
                    while (true) {
                        try {
                            latch.await()
                            return
                        } catch (_: InterruptedException) {
                            interrupted = true
                        }
                    }
                } finally {
                    if (interrupted) Thread.currentThread().interrupt()
                }
            }

            private fun joinUninterruptibly(target: Thread) {
                var interrupted = false
                try {
                    while (target.isAlive) {
                        try {
                            target.join()
                        } catch (_: InterruptedException) {
                            interrupted = true
                        }
                    }
                } finally {
                    if (interrupted) Thread.currentThread().interrupt()
                }
            }
        }
    }

    private fun startCoordinator(
        native: NativeEngine,
        socketPath: String,
        listenerFdVal: AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?>,
        handshake: SeccompInstallHandshake,
        mode: ValidationMode,
        hooks: CoordinatorHooks,
        coordinator: UncontainedCoordinator?,
    ): Thread {
        val task: () -> Unit = {
            CoordinatorSession(native, socketPath, listenerFdVal, handshake, mode, hooks).run()
        }
        return if (coordinator != null) {
            coordinator.dispatch(task)
        } else {
            Thread(task).apply {
                isDaemon = true
                name = "seccomp-install-coordinator"
                start()
            }
        }
    }

    public fun installOwned(
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        processWide: Boolean = false,
        connectWithRetry: (String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = defaultConnect,
        sendDescriptor: (Int, Int) -> Boolean = defaultSend,
        onFilterApplied: () -> Unit = {},
        onSocketConnected: (socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, readyLatch: CountDownLatch) -> Unit,
    ) {
        val native = LinuxNative.snapshot()
        installOwned(
            native,
            probeUserNotifSupported(native),
            socketPath,
            filter,
            processWide,
            connectWithRetry,
            sendDescriptor,
            onFilterApplied,
            onSocketConnected,
        )
    }

    /**
     * Installation under one captured native authority, including the uncontained coordinator.
     * [onSocketConnected] takes ownership of its socket on entry, including callback failure.
     * Custom connect/send callbacks are fault-injection seams. Production uses the defaults,
     * whose nonblocking native I/O and readiness checks share the installation deadline.
     */
    @dev.mazewall.platform.lifecycle.MazewallInternal
    public fun installOwned(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        processWide: Boolean,
        connectWithRetry: (String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = defaultConnect,
        sendDescriptor: (Int, Int) -> Boolean = defaultSend,
        onFilterApplied: () -> Unit = {},
        onSocketConnected: (socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, readyLatch: CountDownLatch) -> Unit,
    ) {
        installOwned(
            native,
            userNotifSupported,
            socketPath,
            filter,
            processWide,
            connectWithRetry,
            sendDescriptor,
            onFilterApplied,
            SeccompInstallationGate.Direct,
            onSocketConnected,
        )
    }

    /** Allocation and coordinator waits stay outside [installationGate]. */
    @dev.mazewall.platform.lifecycle.MazewallInternal
    public fun installOwned(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        processWide: Boolean,
        connectWithRetry: (String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = defaultConnect,
        sendDescriptor: (Int, Int) -> Boolean = defaultSend,
        onFilterApplied: () -> Unit,
        installationGate: SeccompInstallationGate,
        onSocketConnected: (socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, readyLatch: CountDownLatch) -> Unit,
    ) {
        installOwnedInternal(
            native,
            userNotifSupported,
            socketPath,
            filter,
            processWide,
            CoordinatorHooks(connectWithRetry, sendDescriptor, latchListener(onSocketConnected)),
            onFilterApplied,
            installationGate,
            ValidationMode.Legacy,
            coordinator = null,
        )
    }

    internal fun installOwnedForThread(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        onFilterApplied: () -> Unit,
        coordinator: UncontainedCoordinator?,
        onUnsupportedUserNotif: (String) -> Nothing = defaultOnUnsupportedUserNotif,
        onSocketConnected: (socketFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, readyLatch: CountDownLatch) -> Unit,
    ) {
        installOwnedInternal(
            native,
            userNotifSupported,
            socketPath,
            filter,
            processWide = false,
            hooks = CoordinatorHooks(defaultConnect, defaultSend, latchListener(onSocketConnected), onUnsupportedUserNotif),
            onFilterApplied = onFilterApplied,
            installationGate = SeccompInstallationGate.Direct,
            mode = ValidationMode.Legacy,
            coordinator = coordinator,
        )
    }

    /** The socket owner reports startup once. Only a successful startup advances installation. */
    @MazewallInternal
    public fun installOwnedWithStartup(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        processWide: Boolean,
        connectWithRetry: ((String) -> FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>)?,
        onFilterApplied: () -> Unit,
        installationGate: SeccompInstallationGate,
        onUnsupportedUserNotif: (String) -> Nothing = defaultOnUnsupportedUserNotif,
        onSocketConnected: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, ListenerStartupReporter) -> Unit,
    ) {
        val listener = ListenerConnection { socket, handshake ->
            val completed = CountDownLatch(1)
            val outcome = AtomicReference<SeccompListenerStartup>()
            onSocketConnected(socket) { startup ->
                if (outcome.compareAndSet(null, startup)) completed.countDown()
            }
            handshake.await(completed)
            when (val startup = checkNotNull(outcome.get())) {
                SeccompListenerStartup.Ready -> Unit
                is SeccompListenerStartup.Failed -> throw startup.cause
            }
        }
        installOwnedInternal(
            native,
            userNotifSupported,
            socketPath,
            filter,
            processWide,
            CoordinatorHooks(connectWithRetry ?: defaultConnect, defaultSend, listener, onUnsupportedUserNotif),
            onFilterApplied,
            installationGate,
            ValidationMode.Legacy,
            coordinator = null,
        )
    }

    /** Dormant Live route: the receipt is minted by the original domain, never by wire claims. */
    internal fun installLiveOwned(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        receipt: LiveValidationTransport,
        onFilterApplied: () -> Unit,
        installationGate: SeccompInstallationGate,
        coordinator: UncontainedCoordinator? = null,
        onUnsupportedUserNotif: (String) -> Nothing = defaultOnUnsupportedUserNotif,
        onSocketConnected: (FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, CountDownLatch) -> Unit,
    ) {
        installOwnedInternal(
            native,
            userNotifSupported,
            socketPath,
            filter,
            false,
            CoordinatorHooks(defaultConnect, defaultSend, latchListener(onSocketConnected), onUnsupportedUserNotif),
            onFilterApplied,
            installationGate,
            ValidationMode.Live(receipt),
            coordinator,
        )
    }

    private fun installOwnedInternal(
        native: NativeEngine,
        userNotifSupported: Boolean,
        socketPath: String,
        filter: BpfProgram<BpfStatus.Verified>,
        processWide: Boolean,
        hooks: CoordinatorHooks,
        onFilterApplied: () -> Unit,
        installationGate: SeccompInstallationGate,
        mode: ValidationMode,
        coordinator: UncontainedCoordinator?,
    ) {
        validateNotVirtual()
        requireUserNotif(userNotifSupported, hooks.onUnsupportedUserNotif)

        // Mandatory for non-privileged seccomp
        PureJavaBpfEngine.lockNoNewPrivileges(native)

        val arch = Arch.current()

        // Pre-charge BpfProgram classloading to avoid deadlocks under active seccomp filters
        val dummyBpf = BpfStaticVerifier.verify(BpfProgram.dsl(arch) { allow() }).takeIf { processWide }

        val handshake = SeccompInstallHandshake(onFilterApplied)
        val listenerFdVal: AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?> =
            AtomicReference(null)

        // Coordinator thread spawned BEFORE the seccomp filter is active.
        // This ensures the helper is completely uncontained.
        val _ = startCoordinator(
            native,
            socketPath,
            listenerFdVal,
            handshake,
            mode,
            hooks,
            coordinator,
        )

        val installation = ResourceRetirement()
        installation.attempt {
            handshake.checkActive()

            // Install seccomp user notifier filter (applied to the current tracee thread)
            val r = ScopedBpfProgram.withProgram(filter, native) { prog ->
                installationGate.commit {
                    seccompSetModeFilter(
                        native,
                        arch,
                        dev.mazewall.seccomp.SeccompInstallMode.ThreadLocalWithListener
                            .kernelFlags(),
                        prog,
                    )
                }
            }

            when (r) {
                is LinuxNative.SyscallResult.Success -> {
                    listenerFdVal.set(r.getFdOrThrow("install seccomp listener", FileDescriptorRole.SeccompNotif))
                    handshake.advance(SeccompInstallStage.Applied)
                }
                is LinuxNative.SyscallResult.Error ->
                    error("seccomp syscall failed with errno ${r.errno}")
            }

            handshake.installed.countDown()

            // Block tracee thread until the coordinator completes descriptor passing and listener startup
            // We wait uninterruptibly to ensure the handshake completes even if the thread is interrupted
            // during executor shutdown. This prevents state desync between the kernel and JVM.
            handshake.await(handshake.proceed)

            // Step 2: Synchronize filter tree process-wide if processWide is true
            // We run this AFTER the coordinator has connected, handshaked, and started the listener.
            // This prevents the coordinator and listener threads from being subject to the seccomp
            // filter during their startup and handshake, avoiding fatal circular deadlocks.
            if (processWide && dummyBpf != null) {
                synchronizeProcessFilter(native, arch, dummyBpf, installationGate)
            }
        }
        installation.finishFailure()?.let { throw cleanupFailedInstallation(handshake, listenerFdVal, native, it) }
    }

    private fun requireUserNotif(
        supported: Boolean,
        onUnsupported: (String) -> Nothing,
    ) {
        if (!supported) onUnsupported("Seccomp User Notifications are required.")
    }

    internal fun cleanupFailedInstallation(
        handshake: SeccompInstallHandshake,
        listener: AtomicReference<FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>?>,
        native: NativeEngine,
        failure: Throwable,
    ): Throwable {
        handshake.fail(failure)
        handshake.installed.countDown()
        val cleanup = ResourceRetirement()
        cleanup.record(failure)
        cleanup.attempt { listener.getAndSet(null)?.let { native.fileSystem.close(it).getOrThrow("close failed seccomp listener") } }
        // Even a coordinator that never ran cannot erase a completed kernel installation.
        cleanup.attempt(handshake::publishApplied)
        return checkNotNull(cleanup.finishFailure())
    }
}
