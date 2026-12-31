package dev.mazewall.portal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.internal.IncompleteBrokerCleanupException
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalRequestByteBudget
import dev.mazewall.portal.spi.ProcessBrokerLifecycle
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalReplyBudget
import dev.mazewall.testing.awaitCondition
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.Adler32

@Execution(ExecutionMode.SAME_THREAD)
class ProcessBrokerIntegrationTest {
    private companion object {
        val FIXTURE_ROOT = PortalGrantRootId("fixture")
    }

    @Test
    fun `request budget rejects once incremental encoding exceeds limit and returns after the first exits`() {
        val budget = PortalRequestByteBudget(PortalSubmissionLimits(maxRetainedRequestBytes = 48, maxRuntimeRequestBytes = 48))
        val decode: (ByteArray) -> Int = { PortalCodec.Reader(it).int() }
        ProcessBroker(limits = PortalRuntimeLimits(maxRequestBytes = 16), policy = PortalBrokerPolicy(requestBytes = budget.group())).use { broker ->
            broker.start()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val first = CompletableFuture.supplyAsync {
                broker.invokeEncoded(PortalMethod.Echo, encode = { writer ->
                    writer.int(42)
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                }, decodeReply = decode)
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val denied = assertThrows(PortalCallException::class.java) {
                    broker.invokeEncoded(PortalMethod.Echo, encode = { it.int(99) }, decodeReply = decode)
                }
                assertEquals(PortalInvocationEvidence.NOT_STARTED, denied.evidence)
                assertTrue(denied.message.orEmpty().contains("request byte budget exhausted"))
            } finally {
                release.countDown()
            }
            assertEquals(42, first.get(5, TimeUnit.SECONDS))
            assertEquals(7, broker.invokeEncoded(PortalMethod.Echo, encode = { it.int(7) }, decodeReply = decode))
        }
    }

    @Test
    fun `granted-fd checksum works through a startup-authorized root`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        assumeTrue(
            java.nio.file.Files
            .exists(
                java.nio.file.Path
                .of("/etc/passwd"),
            ),
        )
        val payload = Files.createTempFile("mazewall-portal-", ".bin")
        Files.write(payload, byteArrayOf(1, 2, 3, 4, 5))
        ProcessBroker(grantRoots = PortalGrantRoots.of(PortalGrantRoot(FIXTURE_ROOT, payload.parent))).use { broker ->
            broker.start()
            assertEquals(1, broker.spawnedWorkers())
            val expected = Adler32().also { it.update(byteArrayOf(1, 2, 3, 4, 5)) }.value.toInt()
            broker.openReadOnly(FIXTURE_ROOT, payload.fileName.toString()).use { granted ->
                assertEquals(expected, broker.checksum(granted))
            }
            assertEquals("after-landlock-deny", broker.echo("after-landlock-deny"))
        }
        Files.deleteIfExists(payload)
    }

    @Test
    fun `echo and granted-fd checksum round trip`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val payload = Files.createTempFile("mazewall-portal-", ".bin")
        Files.write(payload, byteArrayOf(1, 2, 3, 4, 5))
        ProcessBroker(grantRoots = PortalGrantRoots.of(PortalGrantRoot(FIXTURE_ROOT, payload.parent))).use { broker ->
            broker.start()
            assertEquals("hello-portal", broker.echo("hello-portal"))
            val expected = Adler32().also { it.update(byteArrayOf(1, 2, 3, 4, 5)) }.value.toInt()
            broker.openReadOnly(FIXTURE_ROOT, payload.fileName.toString()).use { granted ->
                assertEquals(expected, broker.checksum(granted))
            }
        }
        Files.deleteIfExists(payload)
    }

    @Test
    fun `pool of two serves concurrent echoes`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        ProcessBroker(limits = PortalRuntimeLimits(workers = 2)).use { broker ->
            broker.start()
            val a = CompletableFuture.supplyAsync { broker.echo("alpha") }
            val b = CompletableFuture.supplyAsync { broker.echo("beta") }
            assertEquals("alpha", a.get(20, TimeUnit.SECONDS))
            assertEquals("beta", b.get(20, TimeUnit.SECONDS))
        }
    }

    @Test
    fun `configured admission rejects overlap without consuming worker transport`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 1, callTimeout = java.time.Duration.ofMillis(5_000L))
        ProcessBroker(limits = limits).use { broker ->
            broker.start()
            val active = CompletableFuture.runAsync { broker.sleep(500) }
            awaitCondition(description = "bounded caller checked out worker") { broker.idleSize() == 0 }
            val rejected = assertThrows(PortalCallException::class.java) { broker.echo("must-not-send") }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, rejected.evidence)
            active.get(5, TimeUnit.SECONDS)
            assertEquals("after-admission", broker.echo("after-admission"))
        }
    }

    @Test
    @OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
    fun `reply reservation stays active through materialization and retires when materialization unwinds`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        // Fits one frame-sized empty decoded reply (256 KiB structure charge) but not two concurrently.
        val budget = PortalReplyBudget(groupLimit = 300L * 1024L).group()
        ProcessBroker(limits = PortalRuntimeLimits(workers = 2, callTimeout = java.time.Duration.ofMillis(200L)), policy = PortalBrokerPolicy(replyBytes = budget)).use { broker ->
            broker.start()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val failure = IllegalStateException("constructor failed")
            val call = CompletableFuture.supplyAsync {
                broker.invokeReconstructed<String>(PortalMethod.Echo) {
                    {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        throw failure
                    }
                }
            }
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertEquals(1, broker.idleSize())
                val rejection = assertThrows(PortalCallException::class.java) {
                    broker.invokeReconstructed<String>(PortalMethod.Echo) { { "over budget" } }
                }
                assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, rejection.evidence)
                assertTrue(rejection.message.orEmpty().contains("reply decode budget"))
            } finally {
                release.countDown()
            }
            assertSame(failure, assertThrows(java.util.concurrent.ExecutionException::class.java) { call.get(5, TimeUnit.SECONDS) }.cause)
            awaitCondition(java.time.Duration.ofSeconds(10), "replacement worker after reply-budget timeout") { broker.idleSize() == 2 }
            assertEquals("released", broker.echo("released"))
        }
    }

    @Test
    fun `stateful timeout never recreates guest state even with a restart budget`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val policy = PortalBrokerPolicy(
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            restartBudget = PortalRestartBudget(3, java.time.Duration.ofMinutes(1)),
        )
        ProcessBroker(limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(200L)), policy = policy).use { broker ->
            broker.start()
            val child = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
            val failed = assertThrows(PortalCallException::class.java) { broker.sleep(10_000) }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failed.evidence)
            awaitCondition(java.time.Duration.ofSeconds(5), "stateful worker retirement") {
                broker.trackedWorkers() == 0 && !child.isAlive && broker.lifecycleState() is ProcessBrokerLifecycle.Failed
            }
            assertFalse(child.isAlive)
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertThrows(IllegalStateException::class.java) { broker.echo("must-not-recreate") }
            assertEquals(1, broker.spawnedWorkers())
            assertEquals(0, broker.idleSize())
            broker.close()
            assertEquals(1, broker.spawnedWorkers(), "joined maintenance must never construct replacement state")
        }
    }

    @Test
    fun `stateful crash preserves lifetime spawn count captured before loss through joined close`() {
        ProcessBroker(policy = PortalBrokerPolicy(PortalInstanceMode.STATEFUL_SINGLETON)).use { broker ->
            broker.start()
            assertEquals("before-crash", broker.echo("before-crash"))
            val original = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
            val beforeCrash = broker.spawnedWorkers()
            assertEquals(1, beforeCrash)
            broker.crashIdleWorkerProcess()
            val failure = assertThrows(PortalCallException::class.java) { broker.echo("must-not-replay") }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, failure.evidence)
            broker.close() // Joins the physical maintenance owner, not a timed process snapshot.
            assertFalse(original.isAlive)
            assertEquals(beforeCrash, broker.spawnedWorkers(), "no replacement, including short-lived or pre-delivery spawns")
        }
    }

    @Test
    fun `timeout kills worker and later call succeeds`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        ProcessBroker(limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(800L))).use { broker ->
            broker.start()
            assertThrows(PortalCallException::class.java) { broker.sleep(10_000) }
            awaitCondition(java.time.Duration.ofSeconds(10), "timed-out worker replacement") { broker.idleSize() == 1 }
            assertEquals("after-timeout", broker.echo("after-timeout"))
        }
    }

    @Test
    fun `crashed worker is replaced and later call succeeds`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        ProcessBroker().use { broker ->
            broker.start()
            broker.crashIdleWorkerProcess()
            assertThrows(PortalCallException::class.java) { broker.echo("fail-inflight") }
            awaitCondition(java.time.Duration.ofSeconds(10), "crashed worker replacement") { broker.idleSize() == 1 }
            assertEquals("after-crash", broker.echo("after-crash"))
        }
    }

    @Test
    fun `exhausted restart budget physically retires the last worker and stops admission`() {
        val receipts = ChildReceipts()
        val policy = PortalBrokerPolicy(restartBudget = PortalRestartBudget(1, java.time.Duration.ofMinutes(1)))
        ProcessBroker(launcher = receipts, policy = policy).use { broker ->
            broker.start()
            val first = receipts.children.single()
            broker.crashIdleWorkerProcess()
            assertThrows(PortalCallException::class.java) { broker.echo("first crash") }
            awaitCondition(description = "replacement publishes") { broker.idleSize() == 1 }
            assertFalse(first.isAlive, "the failed worker must be reaped before its replacement becomes available")
            assertEquals("replacement", broker.echo("replacement"))

            broker.crashIdleWorkerProcess()
            val triggeringCall = assertThrows(PortalCallException::class.java) { broker.echo("second crash") }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, triggeringCall.evidence)
            awaitCondition(description = "restart budget cooldown activates after reaping last worker") {
                broker.isRestartCooldownActive() && receipts.children.none(Process::isAlive)
            }
            assertEquals(ProcessBrokerLifecycle.Running, broker.lifecycleState())
            assertEquals(0, broker.idleSize())
            val refused = assertThrows(PortalCallException::class.java) { broker.echo("no worker") }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, refused.evidence)
            assertTrue(refused.message.orEmpty().contains("restart budget"))
            assertEquals(2, receipts.children.size)
            assertTrue(receipts.children.none(Process::isAlive))
        }
    }

    @Test
    fun `failed replacement readiness spends the permit while two losses contend`() {
        val receipts = ChildReceipts()
        val replacementEntered = CountDownLatch(1)
        val releaseReplacement = CountDownLatch(1)
        val launcher = object : ProcessLauncher by receipts {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: dev.mazewall.platform.process.JvmLaunchPreparation,
            ): Process {
                if (receipts.children.size != 2) return receipts.startProcess(args, redirectErrorStream, preparation)
                replacementEntered.countDown()
                check(releaseReplacement.await(5, TimeUnit.SECONDS))
                val child = receipts.startProcess(args, redirectErrorStream, preparation)
                // End the actual process before the broker can authorize or publish it.
                child.destroyForcibly()
                return child
            }
        }
        val policy = PortalBrokerPolicy(restartBudget = PortalRestartBudget(1, java.time.Duration.ofMinutes(1)))
        ProcessBroker(launcher = launcher, policy = policy, limits = PortalRuntimeLimits(workers = 2)).use { broker ->
            broker.start()
            val originals = receipts.children.toList()
            assertEquals(2, originals.size)
            broker.crashIdleWorkerProcess()
            broker.crashIdleWorkerProcess()
            originals.forEach { it.onExit().get(5, TimeUnit.SECONDS) }
            val start = CountDownLatch(1)
            val calls = (1..2).map { callId ->
                CompletableFuture.supplyAsync {
                    check(start.await(5, TimeUnit.SECONDS))
                    assertThrows(PortalCallException::class.java) { broker.echo("failed call $callId") }
                }
            }
            try {
                start.countDown()
                assertTrue(replacementEntered.await(5, TimeUnit.SECONDS))
                assertEquals(2, receipts.children.size)
                calls.forEach { assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, it.get(5, TimeUnit.SECONDS).evidence) }
            } finally {
                releaseReplacement.countDown()
            }

            awaitCondition(description = "second retired worker enters cooldown without exceeding the consumed restart budget") {
                broker.isRestartCooldownActive() && broker.provisionalWorkers() == 0 && receipts.children.none(Process::isAlive)
            }
            assertEquals(ProcessBrokerLifecycle.Running, broker.lifecycleState())
            val refused = assertThrows(PortalCallException::class.java) { broker.echo("no worker") }
            assertEquals(PortalInvocationEvidence.NOT_STARTED, refused.evidence)
            assertTrue(refused.message.orEmpty().contains("restart budget"))
            assertEquals(3, receipts.children.size)
            assertTrue(receipts.children.none(Process::isAlive))
            assertEquals(0, broker.idleSize())
        }
    }

    @Test
    fun `close destroys checked-out workers instead of orphaning them`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        ProcessBroker(launcher = receipts, sockets = socketReceipts).use { broker ->
            broker.start()
            val checkedOutChild = receipts.children.single()
            // Check out the only worker via a long sleep on a separate thread.
            val inFlight = CompletableFuture.runAsync { broker.sleep(60_000) }
            // Wait until the slot is actually checked out (idle queue empty).
            awaitCondition(description = "portal caller checked out the sole worker") {
                broker.idleSize() == 0
            }
            assertEquals(0, broker.idleSize(), "worker should be checked out by now")

            broker.close()
            assertFalse(checkedOutChild.isAlive, "close must physically reap the actual checked-out child before return")
            socketReceipts.assertAllRetired()

            // In-flight caller must fail fast instead of hanging on a destroyed channel.
            val result = runCatching { inFlight.get(10, TimeUnit.SECONDS) }
            val failure = result.exceptionOrNull()
            if (failure != null && failure !is java.util.concurrent.ExecutionException) throw failure
            if (failure?.cause is Error) throw requireNotNull(failure.cause)
            assertTrue(failure is java.util.concurrent.ExecutionException, "in-flight call must abort on close: $result")
            assertTrue(failure?.cause is PortalCallException, "close must abort the actual portal call: $failure")
        }

        // The decisive assertion: no portal worker JVM survives its broker.
        val deadline = System.currentTimeMillis() + 5_000
        var survivors: List<ProcessHandle>
        do {
            survivors = ProcessHandle
                .current()
                .descendants()
                .filter { h ->
                    h
                        .info()
                        .commandLine()
                        .orElse("")
                        .contains("dev.mazewall.portal.worker.PortalWorkerMain")
                }.toList()
        } while (survivors.isNotEmpty() && System.currentTimeMillis() < deadline)

        assertEquals(0, survivors.size, "checked-out workers must be destroyed on close: $survivors")
    }

    @Test
    fun `recycled worker is retired before asynchronous replacement`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        ProcessBroker(limits = PortalRuntimeLimits(workers = 2)).use { broker ->
            broker.start()
            assertEquals(2, broker.trackedWorkers())
            broker.crashIdleWorkerProcess()

            assertEquals("still-alive", broker.echo("still-alive"))
            assertThrows(PortalCallException::class.java) { broker.echo("dead-worker") }
            awaitCondition(java.time.Duration.ofSeconds(10), "replacement after corpse retirement") {
                broker.trackedWorkers() == 2 && broker.idleSize() == 2
            }
            assertEquals(3, broker.spawnedWorkers(), "one worker should replace the reaped corpse")
        }
    }

    @Test
    fun `close deadline bounds held replacement maintenance and allows retry`() {
        val entered = CountDownLatch(1)
        val release = CompletableFuture<Unit>()
        val receipts = ChildReceipts()
        val launcher = object : ProcessLauncher by receipts {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: dev.mazewall.platform.process.JvmLaunchPreparation,
            ): Process {
                if (receipts.children.isNotEmpty()) {
                    entered.countDown()
                    release.orTimeout(10, TimeUnit.SECONDS).join()
                    Thread.interrupted()
                }
                return receipts.startProcess(args, redirectErrorStream, preparation)
            }
        }
        val broker = ProcessBroker(launcher = launcher, limits = PortalRuntimeLimits(closeTimeout = java.time.Duration.ofMillis(100L)))
        var close: CompletableFuture<Throwable?>? = null
        try {
            broker.start()
            broker.crashIdleWorkerProcess()
            assertThrows(PortalCallException::class.java) { broker.echo("trigger replacement") }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            close = CompletableFuture.supplyAsync { runCatching { broker.close() }.exceptionOrNull() }
            assertTrue(close.get(2, TimeUnit.SECONDS) is IncompleteBrokerCleanupException)
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
        } finally {
            release.complete(Unit)
            close?.get(10, TimeUnit.SECONDS)
            awaitCondition(java.time.Duration.ofSeconds(5), "replacement acquisition settles") {
                broker.provisionalWorkers() == 0
            }
            broker.close()
        }
        assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
        assertTrue(receipts.children.none(Process::isAlive))
    }

    @Test
    fun `close deadline is shared across delayed worker reaps and retries the same owners`() {
        val release = CountDownLatch(1)
        val receipts = ChildReceipts()
        val waits = java.util.concurrent.ConcurrentHashMap<Long, AtomicInteger>()
        val reapBudgets = java.util.concurrent.CopyOnWriteArrayList<Long>()
        val childWaitBudgets = java.util.concurrent.CopyOnWriteArrayList<Long>()
        val closeBudgetMs = 100L
        val launcher = object : ProcessLauncher by receipts {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: dev.mazewall.platform.process.JvmLaunchPreparation,
            ): Process {
                val child = receipts.startProcess(args, redirectErrorStream, preparation)
                return object : Process() {
                    override fun getOutputStream() = child.outputStream

                    override fun getInputStream() = child.inputStream

                    override fun getErrorStream() = child.errorStream

                    override fun waitFor() = child.waitFor()

                    override fun waitFor(
                        timeout: Long,
                        unit: TimeUnit,
                    ): Boolean {
                        waits.computeIfAbsent(child.pid()) { AtomicInteger() }.incrementAndGet()
                        reapBudgets.add(unit.toMillis(timeout))
                        val deadline = System.nanoTime() + unit.toNanos(timeout)
                        if (!release.await(timeout, unit)) return false
                        val remaining = (deadline - System.nanoTime()).coerceAtLeast(0)
                        childWaitBudgets.add(remaining)
                        return child.waitFor(remaining, TimeUnit.NANOSECONDS)
                    }

                    override fun exitValue() = child.exitValue()

                    override fun destroy() = child.destroy()

                    override fun destroyForcibly() = apply { child.destroyForcibly() }

                    override fun isAlive() = child.isAlive

                    override fun toHandle() = child.toHandle()

                    override fun pid() = child.pid()
                }
            }
        }
        val broker = ProcessBroker(launcher = launcher, limits = PortalRuntimeLimits(workers = 2, closeTimeout = java.time.Duration.ofMillis(closeBudgetMs)))
        var close: CompletableFuture<Throwable?>? = null
        try {
            broker.start()
            close = CompletableFuture.supplyAsync { runCatching { broker.close() }.exceptionOrNull() }
            assertNotNull(close.get(2, TimeUnit.SECONDS))
            assertEquals(2, broker.trackedWorkers())
            assertEquals(receipts.children.map(Process::pid).toSet(), waits.keys)
            assertEquals(2, reapBudgets.size)
            assertTrue(reapBudgets.sum() <= closeBudgetMs, "worker reaps refreshed the close budget: $reapBudgets")
        } finally {
            release.countDown()
            close?.get(10, TimeUnit.SECONDS)
            broker.close()
        }
        assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
        assertTrue(receipts.children.none(Process::isAlive))
        assertTrue(waits.values.all { it.get() == 2 })
        assertEquals(2, childWaitBudgets.size)
        assertTrue(childWaitBudgets.all { it in 1..TimeUnit.MILLISECONDS.toNanos(closeBudgetMs) }, "native waits must use the retry's remaining budget")
    }

    @Test
    fun `replacement rejected during close remains owned after a retryable cleanup failure`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val replacementReady = CountDownLatch(1)
        val releaseReplacement = CompletableFuture<Unit>()
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        val closeAttempts = AtomicInteger()
        val failure = java.io.IOException("replacement listener close failed before dispatch")
        val sockets = object : SocketManager by socketReceipts {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (fd === socketReceipts.acquired.getOrNull(2) && closeAttempts.incrementAndGet() == 1) throw failure
                socketReceipts.close(fd)
            }
        }
        lateinit var broker: ProcessBroker
        val launcher = object : ProcessLauncher by receipts {
            override fun startProcess(
                args: List<String>,
                redirectErrorStream: Boolean,
                preparation: dev.mazewall.platform.process.JvmLaunchPreparation,
            ): Process {
                val child = receipts.startProcess(args, redirectErrorStream, preparation)
                if (receipts.children.size == 1) return child
                return object : Process() {
                    override fun getOutputStream() = child.outputStream

                    override fun getInputStream() = child.inputStream

                    override fun getErrorStream() = child.errorStream

                    override fun waitFor() = child.waitFor()

                    override fun waitFor(
                        timeout: Long,
                        unit: TimeUnit,
                    ) = child.waitFor(timeout, unit)

                    override fun exitValue() = child.exitValue()

                    override fun destroy() = child.destroy()

                    override fun destroyForcibly() = apply { child.destroyForcibly() }

                    override fun isAlive() = child.isAlive

                    override fun toHandle() = child.toHandle()

                    override fun pid(): Long {
                        // This diagnostic read follows the acquisition handoff and precedes pool publication.
                        if (broker.spawnedWorkers() == 2 && replacementReady.count != 0L) {
                            replacementReady.countDown()
                            releaseReplacement.orTimeout(10, TimeUnit.SECONDS).join()
                            Thread.interrupted()
                        }
                        return child.pid()
                    }
                }
            }
        }
        broker = ProcessBroker(launcher = launcher, sockets = sockets)
        var closing: CompletableFuture<Throwable?>? = null
        try {
            broker.start()
            broker.crashIdleWorkerProcess()
            assertThrows(PortalCallException::class.java) { broker.echo("trigger replacement") }
            assertTrue(replacementReady.await(10, TimeUnit.SECONDS), "replacement must finish acquisition")
            assertEquals(0, broker.idleSize(), "replacement must not be published during the test pause")
            closing = CompletableFuture.supplyAsync { runCatching { broker.close() }.exceptionOrNull() }
            awaitCondition(java.time.Duration.ofSeconds(5), "broker starts closing before replacement publication") {
                broker.lifecycleState() == ProcessBrokerLifecycle.Closing
            }
            releaseReplacement.complete(Unit)

            assertSame(failure, closing.get(10, TimeUnit.SECONDS))
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            assertEquals(1, broker.provisionalWorkers(), "retryable listener must retain its replacement owner")
            assertEquals(1, closeAttempts.get())
            assertTrue(receipts.children.none(Process::isAlive), "independent child cleanup must finish")
            broker.close()
            assertEquals(ProcessBrokerLifecycle.Closed, broker.lifecycleState())
            assertEquals(0, broker.provisionalWorkers())
            assertEquals(2, closeAttempts.get(), "retry must close only the unfinished listener")
            socketReceipts.assertAllRetired()
        } finally {
            releaseReplacement.complete(Unit)
            closing?.get(10, TimeUnit.SECONDS)
            try {
                broker.close()
            } finally {
                socketReceipts.acquired.getOrNull(2)?.let { listener ->
                    if (socketReceipts.retired.none { it === listener }) RealSocketManager.close(listener)
                }
            }
        }
    }

    @Test
    fun `worker survives multiple idle ticks and still serves calls`() {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        // Regression for the pooled-worker self-exit bug (011654): a 500ms receive deadline
        // fires twice during this sleep. Keep the request away from the exact deadline edge:
        // once a header byte arrives, expiry is correctly a terminal partial-frame timeout.
        val broker = ProcessBroker(
            launchProfile = PortalLaunchProfile(jvmArgs = listOf("-Ddev.mazewall.portal.worker.idleTimeoutMs=500")),
        )
        broker.use { b ->
            b.start()
            Thread.sleep(1_250) // Workload delay: keep the worker idle across multiple real receive-timeout intervals.
            assertEquals("after-idle", b.echo("after-idle"))
            assertEquals(1, b.spawnedWorkers(), "idle ticks must not respawn workers")
        }
    }

    @Test
    fun `malformed generated reply holds checkout during validation retires exact child and never replays`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val fixture = validatedReplyBrokerFixture(directory, mode = PortalInstanceMode.STATELESS)
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        val method = PortalMethod.Generated(4242)
        ProcessBroker(
            launcher = receipts,
            sockets = socketReceipts,
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 2, callTimeout = java.time.Duration.ofMillis(10_000L)),
        ).use { broker ->
            broker.start()
            val originalChild = receipts.children.single()
            val originalPid = originalChild.pid()
            val enteredValidation = CountDownLatch(1)
            val releaseValidation = CountDownLatch(1)

            val firstCall = CompletableFuture.supplyAsync {
                broker.invokeValidated(method, PortalCodec.encodeString("malformed-trailing")) { bytes ->
                    enteredValidation.countDown()
                    check(releaseValidation.await(5, TimeUnit.SECONDS))
                    val reader = PortalCodec.Reader(bytes, "validated.return")
                    val text = reader.string()
                    reader.requireExhausted()
                    text
                }
            }
            assertTrue(enteredValidation.await(5, TimeUnit.SECONDS))
            assertEquals(0, broker.idleSize(), "checked-out worker must stay out of idle pool during reply validation")

            val competingResult = AtomicReference<Result<String>?>()
            val competingThread = Thread.ofPlatform().start {
                competingResult.set(
                    runCatching {
                        broker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes ->
                            val reader = PortalCodec.Reader(bytes, "validated.return")
                            val text = reader.string()
                            reader.requireExhausted()
                            text
                        }
                    },
                )
            }
            awaitCondition(java.time.Duration.ofSeconds(5), "competing caller blocked waiting for worker checkout") {
                (competingThread.state == Thread.State.TIMED_WAITING || competingThread.state == Thread.State.WAITING) &&
                    competingThread.stackTrace.any {
                        (it.className == "dev.mazewall.portal.ProcessBroker" || it.className == "dev.mazewall.portal.internal.PortalRecycleCoordinator") &&
                            it.methodName.startsWith("checkoutWorker")
                    } &&
                    competingResult.get() == null &&
                    broker.idleSize() == 0
            }

            releaseValidation.countDown()
            val firstFailure = assertThrows(java.util.concurrent.ExecutionException::class.java) {
                firstCall.get(10, TimeUnit.SECONDS)
            }.cause as PortalMalformedPayloadException
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, firstFailure.evidence)

            awaitCondition(java.time.Duration.ofSeconds(10), "malformed-reply worker retired and replacement ready") {
                !originalChild.isAlive && broker.spawnedWorkers() == 2
            }
            competingThread.join(10_000)
            assertFalse(competingThread.isAlive)
            val competingText = requireNotNull(competingResult.get()).getOrThrow()
            val replacementChild = receipts.children.last()
            assertTrue(replacementChild.pid() != originalPid)
            assertEquals("pid=${replacementChild.pid()},calls=1,mode=valid", competingText)

            val validSecond = broker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes ->
                val reader = PortalCodec.Reader(bytes, "validated.return")
                val text = reader.string()
                reader.requireExhausted()
                text
            }
            assertEquals("pid=${replacementChild.pid()},calls=2,mode=valid", validSecond)

            val businessFailure = assertThrows(PortalRemoteCallException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("remote-business-error")) { bytes -> bytes.decodeToString() }
            }
            assertEquals(PortalInvocationEvidence.COMPLETED, businessFailure.evidence)
            assertTrue(replacementChild.isAlive)

            val dtoError = IllegalArgumentException("rejected by dto")
            val actualDtoError = assertThrows(IllegalArgumentException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("host-dto-reject")) { bytes ->
                    val reader = PortalCodec.Reader(bytes, "validated.return")
                    val text = reader.string()
                    reader.requireExhausted()
                    assertEquals("invalid-dto", text)
                    throw dtoError
                }
            }
            assertSame(dtoError, actualDtoError)
            assertTrue(replacementChild.isAlive)

            val validAfterHostError = broker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes ->
                val reader = PortalCodec.Reader(bytes, "validated.return")
                val text = reader.string()
                reader.requireExhausted()
                text
            }
            assertEquals("pid=${replacementChild.pid()},calls=5,mode=valid", validAfterHostError)
            assertEquals(2, broker.spawnedWorkers())
        }
        assertTrue(receipts.children.all { !it.isAlive })
        socketReceipts.assertAllRetired()
    }

    @Test
    fun `malformed generated reply terminally loses stateful singleton worker without replacement`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val fixture = validatedReplyBrokerFixture(directory, mode = PortalInstanceMode.STATEFUL_SINGLETON)
        val receipts = ChildReceipts()
        val socketReceipts = SocketReceipts()
        val method = PortalMethod.Generated(4242)
        ProcessBroker(
            launcher = receipts,
            sockets = socketReceipts,
            workerClasspath = fixture.brokerClasspath,
            policy = PortalBrokerPolicy(PortalInstanceMode.STATEFUL_SINGLETON),
            workerLaunch = fixture.workerLaunch,
            limits = PortalRuntimeLimits(workers = 1, callTimeout = java.time.Duration.ofMillis(10_000L)),
        ).use { broker ->
            broker.start()
            val singletonChild = receipts.children.single()
            val singletonPid = singletonChild.pid()

            val firstValid = broker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes ->
                PortalCodec.Reader(bytes, "validated.return").let { r -> r.string().also { r.requireExhausted() } }
            }
            assertEquals("pid=$singletonPid,calls=1,mode=valid", firstValid)

            assertThrows(PortalRemoteCallException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("remote-business-error")) { bytes -> bytes.decodeToString() }
            }
            val dtoError = IllegalArgumentException("rejected by dto")
            val actualDtoError = assertThrows(IllegalArgumentException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("host-dto-reject")) { bytes ->
                    val reader = PortalCodec.Reader(bytes, "validated.return")
                    val text = reader.string()
                    reader.requireExhausted()
                    assertEquals("invalid-dto", text)
                    throw dtoError
                }
            }
            assertSame(dtoError, actualDtoError)
            assertTrue(singletonChild.isAlive)
            assertEquals(1, broker.spawnedWorkers())

            val malformed = assertThrows(PortalMalformedPayloadException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("malformed-bool")) { bytes ->
                    val reader = PortalCodec.Reader(bytes, "validated.return")
                    val flag = reader.boolean()
                    reader.requireExhausted()
                    flag.toString()
                }
            }
            assertEquals(PortalInvocationEvidence.UNKNOWN_COMPLETION, malformed.evidence)
            assertTrue(broker.lifecycleState() is ProcessBrokerLifecycle.Failed)
            awaitCondition(java.time.Duration.ofSeconds(5), "stateful child retired on malformed reply") {
                broker.trackedWorkers() == 0 && !singletonChild.isAlive
            }
            assertThrows(IllegalStateException::class.java) {
                broker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes -> bytes.decodeToString() }
            }
            broker.close()
            assertEquals(1, broker.spawnedWorkers())
            assertEquals(0, broker.idleSize())
        }
        assertTrue(receipts.children.all { !it.isAlive })
        socketReceipts.assertAllRetired()
    }

    @Test
    fun `fatal error and concurrent close during held reply validation retire exact child without checkout leak`(
        @TempDir directory: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux"))
        val fixture = validatedReplyBrokerFixture(directory, mode = PortalInstanceMode.STATELESS)
        val method = PortalMethod.Generated(4242)

        // Fatal Error during held reply validation destroys the child and preserves cleanup suppression.
        val cleanupFailure = java.io.IOException("injected validation cleanup failure")
        val failNextClose = AtomicBoolean(false)
        val fatalSockets = SocketReceipts(failNextClose, cleanupFailure)
        val fatalReceipts = ChildReceipts()
        val fatalBroker = ProcessBroker(
            launcher = fatalReceipts,
            sockets = fatalSockets,
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
        )
        fatalBroker.start()
        val fatalChild = fatalReceipts.children.single()
        val fatal = AssertionError("fatal validation failure")
        try {
            failNextClose.set(true)
            val actual = assertThrows(AssertionError::class.java) {
                fatalBroker.invokeValidated(method, PortalCodec.encodeString("valid")) { throw fatal }
            }
            assertSame(fatal, actual)
            assertFalse(fatalChild.isAlive)
            assertTrue(fatal.suppressed.contains(cleanupFailure))
            assertEquals(0, fatalBroker.idleSize())
        } finally {
            failNextClose.set(false)
            fatalBroker.close()
        }
        fatalSockets.assertAllRetired()

        // Concurrent broker close while reply validation is held leaves no checked-out or pooled child alive.
        val closeReceipts = ChildReceipts()
        val closeSockets = SocketReceipts()
        val closeBroker = ProcessBroker(
            launcher = closeReceipts,
            sockets = closeSockets,
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
        )
        closeBroker.start()
        val closeChild = closeReceipts.children.single()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val inValidation = CompletableFuture.supplyAsync {
            closeBroker.invokeValidated(method, PortalCodec.encodeString("valid")) { bytes ->
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                PortalCodec.Reader(bytes, "validated.return").let { r -> r.string().also { r.requireExhausted() } }
            }
        }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            closeBroker.close()
            assertFalse(closeChild.isAlive)
        } finally {
            release.countDown()
            inValidation.handle { _, _ -> Unit }.get(10, TimeUnit.SECONDS)
            closeBroker.close()
        }
        assertEquals(0, closeBroker.idleSize())
        assertEquals(0, closeBroker.trackedWorkers())
        closeSockets.assertAllRetired()
    }
}
