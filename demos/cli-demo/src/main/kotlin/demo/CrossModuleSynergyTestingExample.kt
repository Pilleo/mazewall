@file:OptIn(MazewallExperimental::class)
@file:JvmName("CrossModuleSynergyTestingExample")

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalCallback
import dev.mazewall.portal.PortalHandle
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.portals.api.PortalKernelHound
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.ViolationRule
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Comparator
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

private const val SERVER_BACKLOG = 16
private const val SOCKET_TIMEOUT_MS = 5_000
private const val WAIT_TIMEOUT_MS = 3_000L
private const val JOIN_TIMEOUT_MS = 2_000L
private const val ALLOWED_WORKSPACE_TEXT = "workspace-allowed"
private const val SECRET_WORKSPACE_TEXT = "outside-workspace-secret"
private const val PORTAL_GRANT_TEXT = "granted-payload"
private const val PORTAL_CATALOG_TEXT = "catalog-entry"
private const val PORTAL_SECRET_TEXT = "TOP-SECRET-KEY"

internal data class CrossModuleSynergyOutcome(
    val connectLeakCaught: Boolean,
    val connectCleanPassed: Boolean,
    val writeLeakCaught: Boolean,
    val writeCleanPassed: Boolean,
    val descendantCleanOutput: String,
    val descendantDiskViolationHasFrame: Boolean,
    val orphanSubprocessCaught: Boolean,
    val orphanHasDescendantFrame: Boolean,
    val portalCleanPayload: String,
    val portalHostTraversalCaught: Boolean,
    val portalHostTraversalHasNoWorkerFp: Boolean,
    val portalUnclosedHandleCaught: Boolean,
)

@PortalCallback
public fun interface SynergyCatalogCallback {
    public fun readEntry(relativePath: String): String
}

@PortalHandle
public interface SynergySessionHandle : AutoCloseable {
    public fun label(): String

    public override fun close()
}

public interface SynergyPortalContract {
    public fun processWithCatalog(
        grant: Capability.ReadFd,
        relativePath: String,
        callback: SynergyCatalogCallback,
    ): String

    public fun openSession(label: String): SynergySessionHandle
}

internal class SynergyPortalWorker : SynergyPortalContract {
    override fun processWithCatalog(
        grant: Capability.ReadFd,
        relativePath: String,
        callback: SynergyCatalogCallback,
    ): String = "${readGrantText(grant)}|${callback.readEntry(relativePath)}"

    override fun openSession(label: String): SynergySessionHandle =
        object : SynergySessionHandle {
            override fun label(): String = label

            override fun close() = Unit
        }

    private fun readGrantText(grant: Capability.ReadFd): String {
        val buf = grant.asReadOnlyByteBuffer()
        val bytes = ByteArray(buf.remaining())
        buf.get(bytes)
        return String(bytes, StandardCharsets.UTF_8)
    }
}

internal fun buildSynergyCancelIoSpec(scopeName: String): IoBoundarySpec =
    IoBoundarySpec
        .builder()
        .scopeName(scopeName)
        .networkPolicy(NetworkPolicy.unrestricted())
        .diskPolicy(DiskPolicy.unrestricted())
        .forbidFdLeaks(true)
        .orphanWindow(Duration.ZERO)
        .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
        .build()

internal fun buildSynergyDescendantReadSpec(allowedDir: Path): IoBoundarySpec =
    IoBoundarySpec
        .builder()
        .scopeName("demo-094-descendant-read")
        .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(allowedDir.toRealPath().toString())))
        .descendantPolicy(DescendantPolicy.InspectDescendants(ignoreSystemRuntimeReads = true))
        .orphanWindow(Duration.ZERO)
        .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
        .build()

internal fun buildSynergyOrphanSpec(): IoBoundarySpec =
    IoBoundarySpec
        .builder()
        .scopeName("demo-094-descendant-orphan")
        .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
        .orphanWindow(Duration.ZERO)
        .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
        .build()

internal fun buildSynergyHostCallbackSpec(catalogDir: Path): IoBoundarySpec =
    IoBoundarySpec
        .builder()
        .scopeName("portal-host-callback")
        .diskPolicy(
            DiskPolicy.Forbidden(
                allowedReadOnlyPathPrefixes = setOf(catalogDir.toRealPath().toString()),
                ignoreClasspathJars = true,
                allowFileBackedMmap = false,
            ),
        ).networkPolicy(
            NetworkPolicy
                .builder()
                .forbidExternalTcp()
                .forbidDns()
                .build(),
        ).descendantPolicy(DescendantPolicy.ForbidExec)
        .orphanWindow(Duration.ZERO)
        .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
        .build()

/**
 * Runs Stage `09.4` (cross-module Wave 5 synergies: mid-syscall cancellation with `BarrierControl`,
 * descendant subprocess inspection + orphan detection, and Portals v5 two-domain `@PortalCallback` /
 * `@PortalHandle` checks), returning `null` when live Linux `seccomp_unotify` support is unavailable.
 */
internal fun runCrossModuleSynergyDemo(): CrossModuleSynergyOutcome? {
    if (!KernelHound.isUserNotifSupported()) {
        return null
    }
    val cancel = runMidSyscallCancelAct()
    val descendant = runDescendantSubprocessAct()
    val portal = runPortalTwoDomainAct()
    return CrossModuleSynergyOutcome(
        connectLeakCaught = cancel.connectLeakCaught,
        connectCleanPassed = cancel.connectCleanPassed,
        writeLeakCaught = cancel.writeLeakCaught,
        writeCleanPassed = cancel.writeCleanPassed,
        descendantCleanOutput = descendant.cleanOutput,
        descendantDiskViolationHasFrame = descendant.diskViolationHasFrame,
        orphanSubprocessCaught = descendant.orphanCaught,
        orphanHasDescendantFrame = descendant.orphanHasFrame,
        portalCleanPayload = portal.cleanPayload,
        portalHostTraversalCaught = portal.hostTraversalCaught,
        portalHostTraversalHasNoWorkerFp = portal.hostTraversalNoWorkerFp,
        portalUnclosedHandleCaught = portal.unclosedHandleCaught,
    )
}

private data class CancelActResult(
    val connectLeakCaught: Boolean,
    val connectCleanPassed: Boolean,
    val writeLeakCaught: Boolean,
    val writeCleanPassed: Boolean,
)

private data class DescendantActResult(
    val cleanOutput: String,
    val diskViolationHasFrame: Boolean,
    val orphanCaught: Boolean,
    val orphanHasFrame: Boolean,
)

private data class PortalActResult(
    val cleanPayload: String,
    val hostTraversalCaught: Boolean,
    val hostTraversalNoWorkerFp: Boolean,
    val unclosedHandleCaught: Boolean,
)

private fun runMidSyscallCancelAct(): CancelActResult {
    val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    LoopbackDiscardServer(loopback).use { server ->
        val connectMatcher =
            SyscallMatcher.on(
                SyscallTarget.Connect(server.port),
                StackFrameFilter.Matching.of(ConnectClient::class.java.name, "connectAndMaybeLeak"),
            )
        val writeMatcher =
            SyscallMatcher.on(
                SyscallTarget.SocketWrite(server.port),
                StackFrameFilter.Matching.of(WriteClient::class.java.name, "writeAndMaybeLeak"),
            )
        val connectLeak =
            runCancelCase(server, "demo-094-connect-leak", connectMatcher, leakOnCancel = true) { c, l ->
                ConnectClient.connectAndMaybeLeak(loopback, server.port, c, leakOnCancel = true, l)
            }
        val connectClean =
            runCancelCase(server, "demo-094-connect-clean", connectMatcher, leakOnCancel = false) { c, l ->
                ConnectClient.connectAndMaybeLeak(loopback, server.port, c, leakOnCancel = false, l)
            }
        val writeLeak =
            runCancelCase(server, "demo-094-write-leak", writeMatcher, leakOnCancel = true) { c, l ->
                WriteClient.writeAndMaybeLeak(loopback, server.port, c, leakOnCancel = true, l)
            }
        val writeClean =
            runCancelCase(server, "demo-094-write-clean", writeMatcher, leakOnCancel = false) { c, l ->
                WriteClient.writeAndMaybeLeak(loopback, server.port, c, leakOnCancel = false, l)
            }
        return CancelActResult(connectLeak, connectClean, writeLeak, writeClean)
    }
}

private fun runCancelCase(
    server: LoopbackDiscardServer,
    label: String,
    matcher: SyscallMatcher,
    leakOnCancel: Boolean,
    workerAction: (AtomicBoolean, AtomicReference<Socket?>) -> Unit,
): Boolean {
    val cancelled = AtomicBoolean(false)
    val leakedSocket = AtomicReference<Socket?>()
    val workerError = AtomicReference<Throwable?>()
    val expectedAccepted = server.currentAcceptedCount() + 1
    val barrier =
        SyscallBarrier
            .builder()
            .parties(1)
            .timeout(Duration.ofSeconds(3))
            .matcher(matcher)
            .build()
    val ioSpec = buildSynergyCancelIoSpec(label)
    val execute: () -> Unit = {
        KernelHound.assertIoBoundary(ioSpec) {
            executeHeldCancel(server, label, leakOnCancel, expectedAccepted, barrier, cancelled, leakedSocket, workerError, workerAction)
        }
    }
    return try {
        if (leakOnCancel) {
            val err = expectSynergyViolation(label, execute)
            err.violations.any { it.rule == ViolationRule.FD_LEAK_DETECTED && "socket:[" in it.detail }
        } else {
            execute()
            true
        }
    } finally {
        leakedSocket.getAndSet(null)?.close()
        server.closeActiveClients()
        val _ = server.awaitAllClientsClosed(WAIT_TIMEOUT_MS)
    }
}

private fun executeHeldCancel(
    server: LoopbackDiscardServer,
    label: String,
    leakOnCancel: Boolean,
    expectedAccepted: Int,
    barrier: SyscallBarrier,
    cancelled: AtomicBoolean,
    leakedSocket: AtomicReference<Socket?>,
    workerError: AtomicReference<Throwable?>,
    workerAction: (AtomicBoolean, AtomicReference<Socket?>) -> Unit,
) {
    KernelHound.withBarrierControl(barrier) { control ->
        Executors.newSingleThreadExecutor().use { rawPool ->
            val pool = KernelHound.wrap(rawPool)
            val done = CountDownLatch(1)
            val future =
                pool.submit {
                    try {
                        workerAction(cancelled, leakedSocket)
                    } catch (ex: Throwable) {
                        workerError.set(ex)
                    } finally {
                        done.countDown()
                    }
                }
            try {
                val arrivals = control.awaitParties(Duration.ofSeconds(3))
                check(arrivals.size == 1) { "Expected 1 held arrival for $label, got ${arrivals.size}" }
                cancelled.set(true)
                future.cancel(true)
            } finally {
                val _ = control.release()
            }
            check(done.await(WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)) { "Worker did not finish for $label" }
            check(workerError.get() == null) { "Unexpected worker error for $label: ${workerError.get()}" }
            check(server.awaitAcceptedCount(expectedAccepted, WAIT_TIMEOUT_MS)) { "Server did not accept for $label" }
            if (leakOnCancel) {
                // Close server-side accepted FD so /proc/self/fd only observes the leaked client socket.
                server.closeActiveClients()
            }
            check(server.awaitAllClientsClosed(WAIT_TIMEOUT_MS)) { "Accepted server socket stayed open for $label" }
        }
    }
}

private fun runDescendantSubprocessAct(): DescendantActResult {
    val root = Files.createTempDirectory("mazewall-demo-094-desc-").toRealPath()
    val workspaceDir = Files.createDirectory(root.resolve("workspace"))
    val allowedFile = workspaceDir.resolve("allowed.txt")
    val secretFile = root.resolve("secret.txt")
    Files.writeString(allowedFile, ALLOWED_WORKSPACE_TEXT, StandardCharsets.UTF_8)
    Files.writeString(secretFile, SECRET_WORKSPACE_TEXT, StandardCharsets.UTF_8)
    try {
        val readSpec = buildSynergyDescendantReadSpec(workspaceDir)
        val cleanOutput =
            KernelHound.assertIoBoundaryValue(readSpec) {
                val (text, exitCode) = runDescendantCat(allowedFile)
                check(exitCode == 0) { "Allowed /bin/cat exited non-zero ($exitCode)" }
                text
            } ?: error("Expected live Linux seccomp_unotify support for Act 2 clean descendant read")
        check(cleanOutput == ALLOWED_WORKSPACE_TEXT) { "Unexpected descendant output: $cleanOutput" }

        val readErr =
            expectSynergyViolation("descendant read outside workspace") {
                KernelHound.assertIoBoundary(readSpec) {
                    val _ = runDescendantCat(secretFile)
                }
            }
        val diskViolation = readErr.violations.firstOrNull { it.rule == ViolationRule.FORBID_DISK_IO }
        val hasDescendantFrame = diskViolation?.stackTrace?.any { it.className == "<descendant>" } == true
        val orphanResult = verifyOrphanedSubprocessDetection()
        return DescendantActResult(
            cleanOutput = cleanOutput,
            diskViolationHasFrame = hasDescendantFrame,
            orphanCaught = orphanResult.first,
            orphanHasFrame = orphanResult.second,
        )
    } finally {
        deleteDirectoryTree(root)
    }
}

private fun runDescendantCat(targetFile: Path): Pair<String, Int> {
    val proc = ProcessBuilder("/bin/cat", targetFile.toString()).start()
    return try {
        proc.outputStream.use { /* Close stdin immediately so cat cannot block. */ }
        proc.errorStream.use { errStream ->
            proc.inputStream.use { inStream ->
                val text = inStream.bufferedReader(StandardCharsets.UTF_8).readText()
                val _ = errStream.readAllBytes()
                val exitCode = proc.waitFor()
                text to exitCode
            }
        }
    } finally {
        closeProcessStreamsQuietly(proc)
        if (proc.isAlive) {
            proc.destroyForcibly()
        }
    }
}

private fun verifyOrphanedSubprocessDetection(): Pair<Boolean, Boolean> {
    val spawnedHandles = mutableListOf<ProcessHandle>()
    var rootProcess: Process? = null
    return try {
        val orphanErr =
            expectSynergyViolation("orphaned background child process") {
                KernelHound.assertIoBoundary(buildSynergyOrphanSpec()) {
                    val proc = ProcessBuilder("/bin/sh", "-c", "sleep 30 >/dev/null 2>&1 & pid=\$!; echo \$pid; sleep 0.2").start()
                    rootProcess = proc
                    val sleeperPid =
                        proc.inputStream
                            .bufferedReader(StandardCharsets.UTF_8)
                            .use { reader ->
                                reader.readLine()?.trim()?.toLongOrNull()
                            }
                    if (sleeperPid != null) {
                        ProcessHandle.of(sleeperPid).ifPresent(spawnedHandles::add)
                    }
                    proc.toHandle().descendants().forEach(spawnedHandles::add)
                }
            }
        val orphans = orphanErr.violations.filter { it.rule == ViolationRule.ORPHANED_SUBPROCESS }
        orphans.forEach { v -> ProcessHandle.of(v.tid.toLong()).ifPresent(spawnedHandles::add) }
        val hasFrame = orphans.any { v -> v.stackTrace.any { it.className == "<descendant>" } }
        orphans.isNotEmpty() to hasFrame
    } finally {
        rootProcess?.let(::closeProcessStreamsQuietly)
        rootProcess?.toHandle()?.descendants()?.forEach { it.destroyForcibly() }
        spawnedHandles.forEach { it.destroyForcibly() }
        rootProcess?.destroyForcibly()
        val _ = rootProcess?.waitFor(WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        spawnedHandles.forEach(::awaitHandleExit)
    }
}

private fun closeProcessStreamsQuietly(proc: Process) {
    try {
        proc.outputStream.close()
    } catch (_: IOException) {
        // Already closed.
    }
    try {
        proc.inputStream.close()
    } catch (_: IOException) {
        // Already closed.
    }
    try {
        proc.errorStream.close()
    } catch (_: IOException) {
        // Already closed.
    }
}

private fun awaitHandleExit(handle: ProcessHandle) {
    try {
        val _ = handle.onExit().get(WAIT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        // Best-effort cleanup bound elapsed.
    } catch (_: ExecutionException) {
        // Process exit future completed exceptionally.
    } catch (_: CancellationException) {
        // Process exit future was cancelled.
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

private fun runPortalTwoDomainAct(): PortalActResult {
    val root = Files.createTempDirectory("mazewall-demo-094-portal-").toRealPath()
    val grantedFile = root.resolve("granted.txt")
    val catalogDir = Files.createDirectory(root.resolve("catalog"))
    val catalogItem = catalogDir.resolve("item.txt")
    val secretKey = root.resolve("secret-signing.key")
    Files.writeString(grantedFile, PORTAL_GRANT_TEXT, StandardCharsets.UTF_8)
    Files.writeString(catalogItem, PORTAL_CATALOG_TEXT, StandardCharsets.UTF_8)
    Files.writeString(secretKey, PORTAL_SECRET_TEXT, StandardCharsets.UTF_8)
    val hostSpec = buildSynergyHostCallbackSpec(catalogDir)
    val leakedHandles = mutableListOf<SynergySessionHandle>()
    try {
        PortalLoopbackHarness.open(SynergyPortalContract::class.java, SynergyPortalWorker()).use { harness ->
            try {
                harness.openReadOnly(grantedFile).use { grant ->
                    val catalogCallback =
                        PortalKernelHound.wrapCallback(
                            SynergyCatalogCallback::class.java,
                            SynergyCatalogCallback { rel -> readCatalogFile(catalogDir, rel) },
                        )
                    val cleanPayload =
                        PortalKernelHound.assertTwoDomainIoBoundaryValue(
                            harness = harness,
                            hostCallbackSpec = hostSpec,
                            grantedCapabilities = listOf(grant),
                            workerConfigure = { val _ = it.orphanWindow(Duration.ZERO) },
                        ) {
                            harness.service.openSession("clean").use { session ->
                                check(session.label() == "clean") { "Unexpected session label" }
                            }
                            harness.service.processWithCatalog(grant, "item.txt", catalogCallback)
                        } ?: error("Expected live Linux seccomp_unotify support for Act 3 clean portal call")
                    val traversalErr =
                        expectSynergyViolation("confused-deputy host callback path traversal") {
                            val _ =
                                PortalKernelHound.assertTwoDomainIoBoundaryValue(
                                    harness = harness,
                                    hostCallbackSpec = hostSpec,
                                    grantedCapabilities = listOf(grant),
                                    workerConfigure = { val _ = it.orphanWindow(Duration.ZERO) },
                                ) {
                                    harness.service.processWithCatalog(grant, "../secret-signing.key", catalogCallback)
                                }
                        }
                    val hostCaught =
                        traversalErr.violations.any {
                            it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-host-callback]")
                        }
                    val noWorkerFp =
                        traversalErr.violations.none {
                            it.rule == ViolationRule.FORBID_DISK_IO && it.detail.startsWith("[portal-worker]")
                        }
                    val handleErr =
                        expectSynergyViolation("unclosed @PortalHandle leak") {
                            PortalKernelHound.assertTwoDomainIoBoundary(
                                harness = harness,
                                hostCallbackSpec = hostSpec,
                                forbidUnclosedPortalHandles = true,
                                workerConfigure = { val _ = it.orphanWindow(Duration.ZERO) },
                            ) {
                                leakedHandles.add(harness.service.openSession("leaked"))
                            }
                        }
                    val handleCaught = handleErr.violations.any { it.rule == ViolationRule.UNCLOSED_PORTAL_HANDLE }
                    return PortalActResult(cleanPayload, hostCaught, noWorkerFp, handleCaught)
                }
            } finally {
                leakedHandles.forEach { it.close() }
            }
        }
    } finally {
        deleteDirectoryTree(root)
    }
}

private fun readCatalogFile(
    catalogDir: Path,
    relativePath: String,
): String =
    try {
        Files.readString(catalogDir.resolve(relativePath), StandardCharsets.UTF_8)
    } catch (_: IOException) {
        "missing"
    }

private object ConnectClient {
    fun connectAndMaybeLeak(
        addr: InetAddress,
        port: Int,
        cancelled: AtomicBoolean,
        leakOnCancel: Boolean,
        leakedOut: AtomicReference<Socket?>,
    ) {
        val socket = Socket(Proxy.NO_PROXY)
        var keepLeaked = false
        try {
            socket.connect(InetSocketAddress(addr, port), SOCKET_TIMEOUT_MS)
            if ((cancelled.get() || Thread.currentThread().isInterrupted) && leakOnCancel) {
                leakedOut.set(socket)
                keepLeaked = true
            }
        } catch (ex: IOException) {
            if (leakOnCancel) {
                leakedOut.set(socket)
                keepLeaked = true
            } else {
                throw ex
            }
        } finally {
            if (!keepLeaked) {
                socket.close()
            }
        }
    }
}

private object WriteClient {
    fun writeAndMaybeLeak(
        addr: InetAddress,
        port: Int,
        cancelled: AtomicBoolean,
        leakOnCancel: Boolean,
        leakedOut: AtomicReference<Socket?>,
    ) {
        val socket = Socket(Proxy.NO_PROXY)
        var keepLeaked = false
        try {
            socket.connect(InetSocketAddress(addr, port), SOCKET_TIMEOUT_MS)
            val writer = OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8)
            writer.write("SYNERGY-CANCEL\n")
            writer.flush()
            if ((cancelled.get() || Thread.currentThread().isInterrupted) && leakOnCancel) {
                leakedOut.set(socket)
                keepLeaked = true
            }
        } catch (ex: IOException) {
            if (leakOnCancel) {
                leakedOut.set(socket)
                keepLeaked = true
            } else {
                throw ex
            }
        } finally {
            if (!keepLeaked) {
                socket.close()
            }
        }
    }
}

private class LoopbackDiscardServer(
    addr: InetAddress,
) : AutoCloseable {
    private val lock = ReentrantLock()
    private val stateChanged = lock.newCondition()
    private val server = ServerSocket(0, SERVER_BACKLOG, addr)
    private val activeClients = LinkedHashSet<Socket>()
    private val clientThreads = ArrayList<Thread>()
    private var acceptedCount = 0
    private val worker: Thread =
        Thread
            .ofPlatform()
            .daemon(true)
            .name("synergy-discard-accept")
            .start { acceptLoop() }

    val port: Int get() = server.localPort

    fun currentAcceptedCount(): Int = lock.withLock { acceptedCount }

    fun awaitAcceptedCount(
        expected: Int,
        timeoutMs: Long,
    ): Boolean = awaitCondition(timeoutMs) { acceptedCount >= expected }

    fun closeActiveClients() {
        val snapshot = lock.withLock { activeClients.toList() }
        for (sock in snapshot) {
            try {
                sock.close()
            } catch (_: IOException) {
                // Already closed.
            }
        }
    }

    fun awaitAllClientsClosed(timeoutMs: Long): Boolean = awaitCondition(timeoutMs) { activeClients.isEmpty() }

    private fun acceptLoop() {
        while (!server.isClosed) {
            val client =
                try {
                    server.accept()
                } catch (_: IOException) {
                    break
                }
            val thread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("synergy-discard-client")
                    .unstarted { drain(client) }
            lock.withLock {
                acceptedCount += 1
                activeClients += client
                clientThreads += thread
                stateChanged.signalAll()
            }
            thread.start()
        }
    }

    private fun drain(client: Socket) {
        try {
            client.use { socket ->
                try {
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))
                    while (reader.readLine() != null) {
                        // Drain bytes until peer closes.
                    }
                } catch (_: IOException) {
                    // Peer disconnected or closed by closeActiveClients().
                }
            }
        } finally {
            lock.withLock {
                activeClients.remove(client)
                stateChanged.signalAll()
            }
        }
    }

    private fun awaitCondition(
        timeoutMs: Long,
        predicate: () -> Boolean,
    ): Boolean {
        val startNanos = System.nanoTime()
        val maxNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        lock.withLock {
            while (!predicate()) {
                val remaining = maxNanos - (System.nanoTime() - startNanos).coerceAtLeast(0L)
                if (remaining <= 0L) return false
                stateChanged.awaitNanos(remaining)
            }
            return true
        }
    }

    override fun close() {
        try {
            server.close()
        } catch (_: IOException) {
            // Already closed.
        }
        closeActiveClients()
        worker.join(JOIN_TIMEOUT_MS)
        val threads = lock.withLock { clientThreads.toList() }
        threads.forEach { it.join(JOIN_TIMEOUT_MS) }
    }
}

private fun expectSynergyViolation(
    description: String,
    block: () -> Unit,
): MazewallAssertionError {
    try {
        block()
    } catch (err: MazewallAssertionError) {
        return err
    }
    error("Expected MazewallAssertionError for $description")
}

private fun deleteDirectoryTree(root: Path) {
    if (!Files.exists(root)) return
    Files.walk(root).use { stream ->
        stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

/**
 * CLI showcase for Stage `09.4`:
 * - Act 1: `withBarrierControlVoid` + `connectFromStack` / `socketWriteFromStack` catching mid-syscall cancel FD leaks.
 * - Act 2: `inspectDescendantProcesses` + `forbidOrphanedSubprocesses` catching escaped child reads and live orphans.
 * - Act 3: `PortalKernelHound.assertTwoDomainIoBoundary` + `wrapCallback` catching confused-deputy traversal and leaked `@PortalHandle`s.
 */
public fun main() {
    val outcome =
        try {
            runCrossModuleSynergyDemo()
        } finally {
            KernelHound.shutdown()
        }
    if (outcome == null) {
        println(
            "SKIPPED: Linux x86_64/aarch64 seccomp_unotify, SECCOMP_FILTER_FLAG_TSYNC, Landlock ABI v1+, " +
                "or glibc posix_spawn_file_actions_addchdir_np support is unavailable on this platform",
        )
        return
    }
    println(
        "ACT 1 (MID-SYSCALL CANCEL): connectLeakCaught=${outcome.connectLeakCaught}, " +
            "connectCleanPassed=${outcome.connectCleanPassed}, writeLeakCaught=${outcome.writeLeakCaught}, " +
            "writeCleanPassed=${outcome.writeCleanPassed}",
    )
    println(
        "ACT 2 (DESCENDANT SUBPROCESS): cleanOutput='${outcome.descendantCleanOutput}', " +
            "diskViolationHasFrame=${outcome.descendantDiskViolationHasFrame}, " +
            "orphanCaught=${outcome.orphanSubprocessCaught}, orphanHasFrame=${outcome.orphanHasDescendantFrame}",
    )
    println(
        "ACT 3 (PORTAL TWO-DOMAIN): cleanPayload='${outcome.portalCleanPayload}', " +
            "hostTraversalCaught=${outcome.portalHostTraversalCaught}, " +
            "noWorkerFp=${outcome.portalHostTraversalHasNoWorkerFp}, " +
            "unclosedHandleCaught=${outcome.portalUnclosedHandleCaught}",
    )
    println("CLEANUP: KernelHound transitioned to pass-through; child PIDs, handles, and temp fixtures cleaned up")
}
