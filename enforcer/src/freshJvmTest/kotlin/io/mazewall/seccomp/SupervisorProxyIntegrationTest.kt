package io.mazewall.seccomp

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ScopingHandler
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.ContainmentDenial
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.parallel.Isolated
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

@Isolated
@NeedsFreshJvm
class SupervisorProxyIntegrationTest : BaseIntegrationTest() {
    companion object {
        private const val CONTROL_DEADLINE_MILLIS = 250L
        private const val CONTROL_READY_SECONDS = 10L
        private const val EXTERNAL_RETIREMENT_RESERVE_SECONDS = 5L
        private const val RETIREMENT_RESERVE_SECONDS = 10L
        private const val DIAGNOSTIC_SCOPE_SECONDS = 120L
        private var disposableChild = false
        private var childDeadline = Long.MAX_VALUE

        private class DiagnosticScope(
            val deadline: Long,
        ) {
            val futures = mutableListOf<Future<*>>()
            var lateFailure: Throwable? = null
            var interrupted = false
        }

        private val diagnosticScope = ThreadLocal<DiagnosticScope>()

        private class OwnedReadExecutor(
            factory: java.util.concurrent.ThreadFactory = Executors.defaultThreadFactory(),
        ) {
            val worker = AtomicReference<Thread?>()
            val executor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
                factory.newThread(runnable).also { worker.set(it) }
            }
        }

        private fun readDenied(read: () -> String): Boolean = ContainmentDenial.isPermissionDenied(onInterrupt = ::recordScopeInterrupt, operation = read)

        private fun readFastPath(read: () -> String): Boolean {
            val result = runCatching(read)
            result.exceptionOrNull()?.let { throw prioritizedFailure(it) }
            return true
        }

        private fun <T> awaitOwned(
            future: Future<T>,
            onWaitInterrupted: (InterruptedException) -> Unit = {},
        ): T {
            val scope = diagnosticScope.get()
            if (scope != null && scope.futures.none { it === future }) scope.futures.add(future)
            try {
                if (scope == null) return future.get()
                // Leave the original budget's final ten seconds for physical retirement and diagnostics.
                val remaining = scope.deadline - TimeUnit.SECONDS.toNanos(RETIREMENT_RESERVE_SECONDS) - System.nanoTime()
                return future.get(remaining.coerceAtLeast(1), TimeUnit.NANOSECONDS)
            } catch (caught: InterruptedException) {
                onWaitInterrupted(caught)
                throw caught
            }
        }

        private fun awaitRead(
            future: Future<Result<Boolean>>,
            onWaitInterrupted: (InterruptedException) -> Unit = {},
        ): Boolean {
            val result = runCatching { awaitOwned(future, onWaitInterrupted).getOrThrow() }
            result.exceptionOrNull()?.let { throw prioritizedFailure(it) }
            return result.getOrThrow()
        }

        private fun shutdownForDiagnostics(
            owned: OwnedReadExecutor,
            file: File? = null,
            beforeDelete: () -> Unit = {},
        ) {
            val scope = checkNotNull(diagnosticScope.get())
            runCatching { owned.executor.shutdown() }.exceptionOrNull()?.let {
                scope.lateFailure = mergeFailures(scope.lateFailure, it)
            }
            val worker = owned.worker.get()
            retireDiagnosticWorker(scope, worker)
            scope.futures.forEach { consumeDiagnosticOutcome(scope, it) }
            // A deadline is failure, never physical-end proof. Native workers remain
            // owned by the disposable JVM's external Process waiter until reaping.
            if (worker?.isAlive != true) {
                runCatching(beforeDelete).exceptionOrNull()?.let {
                    scope.lateFailure = mergeFailures(scope.lateFailure, it)
                }
                runCatching { file?.delete() }.exceptionOrNull()?.let {
                    scope.lateFailure = mergeFailures(scope.lateFailure, it)
                }
            }
        }

        private fun retireDiagnosticWorker(
            scope: DiagnosticScope,
            worker: Thread?,
        ) {
            // Executor termination is not physical Thread exit; the actual owned thread must join.
            while (worker?.isAlive == true && System.nanoTime() < scope.deadline) {
                try {
                    TimeUnit.NANOSECONDS.timedJoin(worker, (scope.deadline - System.nanoTime()).coerceAtLeast(0))
                } catch (caught: InterruptedException) {
                    scope.interrupted = true
                    scope.lateFailure = mergeFailures(scope.lateFailure, caught)
                }
            }
            if (worker?.isAlive == true) {
                scope.lateFailure = mergeFailures(scope.lateFailure, IllegalStateException("Owned proxy worker physical retirement incomplete"))
            }
        }

        private fun consumeDiagnosticOutcome(
            scope: DiagnosticScope,
            future: Future<*>,
        ) {
            var retry: Boolean
            do {
                val outcome = runCatching { future.get((scope.deadline - System.nanoTime()).coerceAtLeast(0), TimeUnit.NANOSECONDS) }
                val thrown = outcome.exceptionOrNull()
                if (thrown is InterruptedException) scope.interrupted = true
                val failure = thrown ?: (outcome.getOrNull() as? Result<*>)?.exceptionOrNull()
                if (failure != null) scope.lateFailure = mergeFailures(scope.lateFailure, failure)
                retry = thrown is InterruptedException && System.nanoTime() < scope.deadline
            } while (retry)
        }

        private fun recordScopeInterrupt() {
            val scope = diagnosticScope.get()
            if (scope == null) Thread.currentThread().interrupt() else scope.interrupted = true
        }

        private fun prioritizedFailure(failure: Throwable): Throwable = ContainmentDenial.prioritizeFailure(failure, onInterrupt = ::recordScopeInterrupt)

        private fun mergeFailures(
            previous: Throwable?,
            next: Throwable,
        ): Throwable = ContainmentDenial.mergeFailures(previous, next, onInterrupt = ::recordScopeInterrupt)

        private fun readDaemonLog(read: () -> String): String {
            val result = runCatching(read)
            result.exceptionOrNull()?.let { throw prioritizedFailure(it) }
            return result.getOrThrow()
        }

        private fun <T> withDiagnosticCleanup(
            action: () -> T,
            cleanup: () -> Unit,
            deadline: Long = minOf(System.nanoTime() + TimeUnit.SECONDS.toNanos(DIAGNOSTIC_SCOPE_SECONDS), childDeadline),
        ): T {
            val previousScope = diagnosticScope.get()
            val scope = DiagnosticScope(deadline)
            diagnosticScope.set(scope)
            scope.interrupted = Thread.interrupted()
            try {
                val result = runCatching(action)
                var failure = result.exceptionOrNull()?.let(::prioritizedFailure)
                if (Thread.interrupted()) scope.interrupted = true
                val cleanupResult = runCatching(cleanup)
                scope.lateFailure?.let { failure = mergeFailures(failure, it) }
                cleanupResult.exceptionOrNull()?.let { failure = mergeFailures(failure, it) }
                if (Thread.interrupted()) scope.interrupted = true
                failure?.let { throw it }
                return result.getOrThrow()
            } finally {
                if (previousScope == null) diagnosticScope.remove() else diagnosticScope.set(previousScope)
                if (scope.interrupted) {
                    if (previousScope == null) Thread.currentThread().interrupt() else previousScope.interrupted = true
                }
            }
        }

        private fun runStuckNativeRead(
            retainedFile: File,
            independentFile: File,
        ) {
            val listener = java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())
            val writer = java.net.Socket(java.net.InetAddress.getLoopbackAddress(), listener.localPort)
            val reader = listener.accept()
            listener.close()
            val input = reader.getInputStream()
            writer.getOutputStream().write(0)
            check(input.read() == 0) // Warm the actual JDK native read before containment.
            val owned = OwnedReadExecutor()
            val policy = ProcessPolicyBuilder.denyList(RuntimeProfile.NATIVE_IMAGE).build()
            val entered = CountDownLatch(1)
            val future = owned.executor.submit<Result<Boolean>> {
                ContainedExecutors.installOnCurrentThread(policy).use { receipt ->
                receipt.requireInstalled()
                runCatching {
                    entered.countDown()
                    input.read() < 0 // The acquired peer stays open and sends nothing; no cooperative release.
                }
                }
            }
            val readyDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(CONTROL_READY_SECONDS)
            check(entered.await(CONTROL_READY_SECONDS, TimeUnit.SECONDS))
            val worker = checkNotNull(owned.worker.get())
            while (!isNativeRead(worker) && System.nanoTime() < readyDeadline) Thread.yield()
            check(isNativeRead(worker)) { "Control must reach an actual blocking native socket read" }
            println("PROXY_NATIVE_WORKER_BLOCKED_INFO javaThreadId=${worker.threadId()} nativeRead=true")
            println("PROXY_NATIVE_WORKER_BLOCKED")
            val wait = AtomicReference<TimeoutException>()
            val result = runCatching {
                withDiagnosticCleanup(action = {
                    try {
                        awaitRead(future)
                    } catch (caught: TimeoutException) {
                        wait.set(caught)
                        throw caught
                    }
                }, cleanup = {
                    shutdownForDiagnostics(owned, retainedFile)
                    check(worker.isAlive)
                    check(independentFile.delete())
                    println("PROXY_INDEPENDENT_CLEANUP workerAlive=${worker.isAlive}")
                    readDaemonLog { "actual deadline diagnostics" }
                }, deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CONTROL_DEADLINE_MILLIS))
            }
            check(result.exceptionOrNull() === wait.get() && wait.get() != null)
            println("PROXY_DEADLINE_OUTCOME identity=true workerAlive=${worker.isAlive} retained=${retainedFile.exists()}")
            // These real sockets and the permanently contained worker stay owned by
            // this disposable JVM until the acquired external Process is retired/reaped.
            CountDownLatch(1).await()
            java.lang.ref.Reference
                .reachabilityFence(writer)
            java.lang.ref.Reference
                .reachabilityFence(reader)
        }

        private fun isNativeRead(worker: Thread): Boolean =
            worker.stackTrace.any {
            it.isNativeMethod && it.className.startsWith("sun.nio.ch.") && it.methodName in listOf("poll", "read0")
        }

        @org.junit.jupiter.api.AfterAll
        @JvmStatic
        fun tearDownAll() {
            io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
                .getInstance()
                .stop()
        }

        @JvmStatic
        fun main(args: Array<String>) {
            require(args.size >= 2)
            disposableChild = true
            childDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(args[1].toLong())
            val fixture = SupervisorProxyIntegrationTest()
            val execution = runCatching {
                when (args[0]) {
                    "scoping" -> fixture.`test supervised openat allows or denies based on JVM stack trace scoping policy`()
                    "managed-legacy-session" -> fixture.`managed legacy worker reuses the exact captured supervised session policy`()
                    "fast-path" -> fixture.`test daemon fast-path allows reads inside java home even from evil context`()
                    "stuck" -> {
                        val files = args.drop(2)
                        if (files.singleOrNull() == "--withhold-readiness") {
                            println("PROXY_READINESS_WITHHELD")
                            CountDownLatch(1).await()
                        } else {
                            runStuckNativeRead(File(files[0]), File(files[1]))
                        }
                    }
                    else -> error("Unknown proxy child fixture")
                }
            }
            val cleanup = runCatching { tearDownAll() }
            var failure = execution.exceptionOrNull()
            cleanup.exceptionOrNull()?.let { failure = mergeFailures(failure, it) }
            failure?.let {
                it.printStackTrace(System.err)
                System.exit(2)
            }
            System.exit(0)
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `managed legacy worker reuses the exact captured supervised session policy`() {
        if (!disposableChild) {
            val outcome = ProxyDiagnosticJvm.run("managed-legacy-session")
            outcome.failure?.let { throw it }
            assertTrue(outcome.lines.any { it == "MANAGED_LEGACY_WORKER_DAEMON_CLEANUP_CONFIRMED" })
            return
        }
        val manager = io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
            .getInstance()
        val supervisor = manager.getOrSpawnSharedDaemon()
        val timeout = java.time.Duration.ofSeconds(15)
        val runtime = io.mazewall.enforcer.api.execution.ManagedRuntime
            .open(RuntimeProfile.HOTSPOT_JIT, Policy.NO_EXEC_HOTSPOT, timeout, timeout)
        try {
            val handlers = mutableMapOf<Syscall, ScopingHandler>(Syscall.CONNECT to { _, _, _ -> true })
            val supplied = object : StacktraceScopingPolicy {
                override val handlers: Map<Syscall, ScopingHandler> = handlers
            }
            val policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build()
            val domain = runtime.prepare(
                policy,
                io.mazewall.enforcer.api.execution
                .DomainLimits(1, 2),
                    supplied,
            )
            handlers.clear()
            val resource = domain.javaClass.getDeclaredField("resource").let {
                it.isAccessible = true
                it.get(domain)
            }
            val frozen = resource.javaClass.getDeclaredField("scoping").let {
                it.isAccessible = true
                it.get(resource) as io.mazewall.enforcer.internal.execution.FrozenStackScoping.Legacy
            }
            assertTrue(frozen.policy.handlers.containsKey(Syscall.CONNECT))
            val environment = runtime.javaClass.getDeclaredField("environment").let {
                it.isAccessible = true
                it.get(runtime) as InstallationEnvironment
            }
            val installations = io.mazewall.enforcer.internal.supervisor.SupervisorInstaller::class.java.getDeclaredField("installations").let {
                it.isAccessible = true
                it.get(null) as ThreadLocal<*>
            }
            val captured = AtomicReference<Any>()
            val firstWorker = AtomicReference<Thread>()
            repeat(2) {
                val handle = runtime.submit(
                    domain,
                    java.util.concurrent.Callable {
                    val observed = io.mazewall.enforcer.internal.execution.RuntimeWorkerContext.scoping
                    assertSame(frozen, observed)
                    val owners = installations.get() as List<*>
                    assertEquals(1, owners.size)
                    val owner = checkNotNull(owners.single())
                    val policyField = owner.javaClass.getDeclaredField("capturedScoping").apply { isAccessible = true }
                    val capturedPolicy = policyField.get(owner) as io.mazewall.enforcer.internal.supervisor.CapturedScopingPolicy
                    assertSame(frozen.policy, capturedPolicy.original)
                    assertSame(frozen.policy.handlers[Syscall.CONNECT], capturedPolicy.dispatch.handlers[Syscall.CONNECT])
                    if (captured.get() == null) captured.set(owner) else assertSame(captured.get(), owner)
                    val current = Thread.currentThread()
                    if (firstWorker.get() == null) firstWorker.set(current) else assertSame(firstWorker.get(), current)
                    io.mazewall.enforcer.internal.supervisor.SupervisorInstaller
                        .acquireTaskSession(frozen.policy, environment.native)
                        .close()
                },
                )
                handle.result().toCompletableFuture().get(15, TimeUnit.SECONDS)
            }
            assertIs<io.mazewall.enforcer.api.execution.DrainReport.Complete>(runtime.drain(timeout))
            val worker = checkNotNull(firstWorker.get())
            assertFalse(worker.isAlive)
            val owner = checkNotNull(captured.get())
            val retired = owner.javaClass.getDeclaredField("retired").apply { isAccessible = true }
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!synchronized(owner) { retired.getBoolean(owner) } && System.nanoTime() < deadline) Thread.yield()
            assertTrue(synchronized(owner) { retired.getBoolean(owner) }, "actual supervisor lifetime did not reach closed state")
            manager.stop()
            assertTrue(supervisor.daemonProcess.waitFor(10, TimeUnit.SECONDS), "actual supervisor process did not exit")
            assertFalse(supervisor.daemonProcess.isAlive)
            assertEquals(0, supervisor.daemonProcess.exitValue(), "supervisor daemon must complete authoritative cleanup with exit code 0")
            val daemonLogs = supervisor.logTail.reportLines()
            assertFalse(
                daemonLogs.any {
                    it.contains("[SECCOMP-DAEMON] Incomplete cleanup:") ||
                        it.contains("NativeCloseFailure") ||
                        it.contains("[SUPERVISOR-CLEANUP-INCOMPLETE]")
                },
                "supervisor daemon logs recorded incomplete cleanup: $daemonLogs",
            )
            println("MANAGED_LEGACY_WORKER_DAEMON_CLEANUP_CONFIRMED")
        } finally {
            runtime.drain(timeout)
            manager.stop()
        }
    }

    /**
     * Verifies the [StacktraceScopingPolicy] allow/deny contract.
     *
     * ### What this test checks
     * - **Functional**: a task calling `file.readText()` from within a method named `legitAction`
     *   successfully reads the file (the scoping policy allows it).
     * - **Security**: a task calling `file.readText()` from outside `legitAction` is denied by
     *   the scoping policy with an `IOException` (EPERM from seccomp).
     *
     * ### Why `allowedCalls` is not asserted
     *
     * On a cold JVM thread (first execution), `file.readText()` may trigger lazy classloading
     * of Kotlin stdlib IO classes. Any read originating from the JDK home path is automatically
     * allowed via the daemon-side fast-path bypass to prevent deadlock — the scoping
     * policy is not consulted for that call. The file is still opened successfully (bypass =
     * allow), so the legit functional test passes regardless.
     *
     * Asserting `allowedCalls.isNotEmpty()` would make the test depend on whether classloading
     * happened to coincide with the file access on first execution — a timing condition that
     * varies between a warmed local runner and a cold CI runner. That is an internal
     * implementation detail, not the library's security contract.
     *
     * ### Why `deniedCalls` IS asserted (and is reliable)
     *
     * The evil action always runs **after** the legit action. By the time evil executes, all
     * Kotlin IO classes used by `file.readText()` are already loaded. The daemon fast-path does
     * not fire for the non-JDK user temp file, so the scoping policy is consulted and denies the access.
     * This assertion is therefore deterministic regardless of JVM warmup state.
     */
    @Test
    @EnabledIfLinuxAndSupported
    fun `test supervised openat allows or denies based on JVM stack trace scoping policy`() {
        if (!disposableChild) {
            ProxyDiagnosticJvm.run("scoping").failure?.let { throw it }
            return
        }
        val tempFile = Files.createTempFile("supervised_test_", ".txt").toFile()
        tempFile.writeText("legit content")

        val deniedCalls = mutableListOf<String>()

        val scopingPolicy = object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, ScopingHandler>(
                Syscall.OPENAT to { tid, args, stack -> authorize(args, stack) },
                Syscall.OPEN to { tid, args, stack -> authorize(args, stack) },
            )

            private fun authorize(
                args: List<Any>,
                stack: List<StackTraceElement>,
            ): Boolean {
                val path = args.firstOrNull() as? String ?: ""
                if (!path.contains("supervised_test_")) {
                    return true
                }
                val isLegit = stack.any { it.className.contains("LegitContext") }
                if (!isLegit) {
                    deniedCalls.add(path)
                }
                return isLegit
            }
        }

        val policy = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .base(Policy.PURE_COMPUTE_UNSAFE)
            .allow(Syscall.OPEN, Syscall.OPENAT)
            .build()

        val ownedExecutor = OwnedReadExecutor()
        val rawExecutor = ownedExecutor.executor

        withDiagnosticCleanup(action = {
            // Run legit action first. The file is read successfully (either via the allow path
            // of the policy, or via the classloader bypass on a cold JVM — both are correct).
            // The primary effect here is to ensure all Kotlin IO classes are loaded so the
            // subsequent evil-action execution is free from classloading interference.
            val legitResult = awaitOwned(
                rawExecutor
                .submit<String> {
                ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
                    receipt.requireInstalled()
                    LegitContext(tempFile).run()
                }
            },
            )
            assertEquals("legit content", legitResult)

            // Run evil action second. All IO classes are now loaded; the classloader bypass
            // cannot fire. The scoping policy is invoked and must deny the access.
            val evilResult = awaitRead(
                rawExecutor.submit<Result<Boolean>> {
                ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
                    receipt.requireInstalled()
                    runCatching { EvilContext(tempFile).run() }
                }
            },
            )
            assertTrue(evilResult, "Evil action must be denied by the scoping policy")
            assertTrue(
                deniedCalls.any { it.contains(tempFile.name) },
                "Scoping policy must have been invoked and denied the evil file access",
            )
        }, cleanup = {
            shutdownForDiagnostics(ownedExecutor, tempFile)
            System.err.println("--- DAEMON LOGS ---")
            System.err.println("DEBUG: SupervisorDaemonManager classLoader: ${io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager::class.java.classLoader}")
            readDaemonLog {
                val logFile = java.io.File("/tmp/supervisor_daemon.log")
                if (logFile.exists()) {
                    logFile.readText().also { System.err.println(it) }
                } else {
                    System.err.println("Daemon log file does not exist")
                    ""
                }
            }
            System.err.println("-------------------")
        })
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun `test daemon fast-path allows reads inside java home even from evil context`() {
        if (!disposableChild) {
            ProxyDiagnosticJvm.run("fast-path").failure?.let { throw it }
            return
        }
        val releaseFile = File(System.getProperty("java.home"), "release")
        if (!releaseFile.exists()) {
            return
        }

        val scopingPolicy = object : StacktraceScopingPolicy {
            override val handlers = mapOf<Syscall, ScopingHandler>(
                Syscall.OPENAT to { tid, args, stack -> false },
                Syscall.OPEN to { tid, args, stack -> false },
            )
        }

        val policy = ProcessPolicyBuilder
            .denyList(RuntimeProfile.NATIVE_IMAGE)
            .base(Policy.PURE_COMPUTE_UNSAFE)
            .allow(Syscall.OPEN, Syscall.OPENAT)
            .build()

        val ownedExecutor = OwnedReadExecutor()
        val rawExecutor = ownedExecutor.executor

        withDiagnosticCleanup(action = {
            // Read a core JDK file. Despite scopingPolicy returning false for everything,
            // the daemon fast-path should intercept the read and allow it immediately.
            val result = awaitRead(
                rawExecutor.submit<Result<Boolean>> {
                ContainedExecutors.installOnCurrentThread(policy, scopingPolicy).use { receipt ->
                    receipt.requireInstalled()
                    runCatching { readFastPath { releaseFile.readText() } }
                }
            },
            )

            assertTrue(result, "Reading JDK home files must succeed via daemon fast-path bypass")
        }, cleanup = {
            shutdownForDiagnostics(ownedExecutor)
            System.err.println("--- DAEMON LOGS ---")
            System.err.println("DEBUG: SupervisorDaemonManager classLoader: ${io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager::class.java.classLoader}")
            readDaemonLog {
                val logFile = java.io.File("/tmp/supervisor_daemon.log")
                if (logFile.exists()) {
                    logFile.readText().also { System.err.println(it) }
                } else {
                    System.err.println("Daemon log file does not exist")
                    ""
                }
            }
            System.err.println("-------------------")
        })
    }

    private class LegitContext(
        private val file: File,
    ) {
        fun run(): String {
            return file.readText()
        }
    }

    private class EvilContext(
        private val file: File,
    ) {
        fun run(): Boolean {
            return readDenied { file.readText() }
        }
    }

    @Test
    @EnabledIfLinuxAndSupported
    fun proxyStuckNativeReadReachesDeadlineCleanupAndExternalReap() {
        val retainedFile = Files.createTempFile("proxy_stuck_retained_", ".txt").toFile()
        val independentFile = Files.createTempFile("proxy_stuck_independent_", ".txt").toFile()
        try {
            val outcome = ProxyDiagnosticJvm.run("stuck", retainedFile.path, independentFile.path)
            assertTrue(
                outcome.failure is IllegalStateException &&
                outcome.failure.message
                .orEmpty()
                .contains("exceeded"),
            )
            assertTrue(outcome.failure.suppressed.isEmpty(), "External retirement must retain cleanup failures")
            assertTrue(outcome.lines.any { it.startsWith("PROXY_INDEPENDENT_CLEANUP") }, "Deadline must reach independent cleanup with the real worker still blocked")
            assertTrue(outcome.lines.any { it.startsWith("PROXY_DEADLINE_OUTCOME identity=true workerAlive=true retained=true") })
            assertFalse(independentFile.exists())
            assertTrue(retainedFile.exists(), "Live worker's fixture is retained until external physical end")
        } finally {
            retainedFile.delete()
            independentFile.delete()
        }
    }

    @Test
    fun proxyNearExpiredReadinessPreservesRetirementReserve() {
        val outcome = ProxyDiagnosticJvm.run(
            "stuck",
            "--withhold-readiness",
            deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(6_500),
        )
        val process = outcome.process
        val stdout = checkNotNull(outcome.stdoutThread)
        try {
            val processAlive = process.isAlive
            val exit = if (processAlive) null else process.exitValue()
            val stdoutAlive = stdout.isAlive
            val lifecycleFailure = outcome.failure?.suppressed?.singleOrNull()
            println(
                "PROXY_READINESS_RESERVE pid=${process.pid()} remainingNanos=${outcome.retirementRemainingNanos} " +
                    "processAlive=$processAlive exit=$exit stdoutAlive=$stdoutAlive",
            )
            println("PROXY_READINESS_FAILURE primary=${outcome.failure} lifecycle=${lifecycleFailure?.message?.substringBefore('\n')} cleanup=${lifecycleFailure?.suppressed?.toList()}")
            assertAll(
                {
                    assertTrue(
                        outcome.failure is IllegalStateException && outcome.failure.message == "Native worker did not reach a real blocking read",
                    )
                },
                {
                    assertTrue(lifecycleFailure is IllegalStateException && lifecycleFailure.message.orEmpty().startsWith("Isolated test process exceeded 0s"))
                    assertTrue(lifecycleFailure.suppressed.isEmpty(), "Owner must complete independent cleanup")
                },
                { assertTrue(outcome.lines.contains("PROXY_READINESS_WITHHELD"), "Control child must actually execute") },
                {
                    assertTrue(
                        outcome.retirementRemainingNanos >= TimeUnit.SECONDS.toNanos(EXTERNAL_RETIREMENT_RESERVE_SECONDS),
                        "Readiness spent the physical-retirement reserve",
                    )
                },
                { assertFalse(processAlive, "Acquired root must be physically reaped before owner return") },
                { assertTrue(exit != null, "Real Process.exitValue must be available") },
                { assertFalse(stdoutAlive, "Acquired stdout thread must physically end before owner return") },
            )
        } finally {
            // Retain the real child/pump even on RED so a failing control cannot orphan them.
            if (process.isAlive) process.destroyForcibly()
            assertTrue(process.waitFor(EXTERNAL_RETIREMENT_RESERVE_SECONDS, TimeUnit.SECONDS), "Control fallback must confirm root reap")
            TimeUnit.SECONDS.timedJoin(stdout, EXTERNAL_RETIREMENT_RESERVE_SECONDS)
            assertFalse(stdout.isAlive, "Control fallback must confirm stdout end")
            println("PROXY_READINESS_CONTROL_SETTLED pid=${process.pid()} exit=${process.exitValue()} processAlive=${process.isAlive} stdoutAlive=${stdout.isAlive}")
        }
    }
}
