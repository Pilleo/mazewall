package dev.mazewall.portal

import dev.mazewall.enforcer.api.execution.CancellationDisposition
import dev.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.ExecutionGeneration
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.wire.PortalCodec
import dev.mazewall.portal.wire.PortalGeneratedContract
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Test-only typed stub for the real worker's builtin endpoint, not generated service proof. */
interface OwnedEchoService {
    fun echo(value: String): String
}

@OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)
@PortalGeneratedContract("builtin-echo-fixture")
class OwnedEchoServicePortalStub(
    private val broker: PortalWireBroker,
) : OwnedEchoService {
    override fun echo(value: String): String =
        broker.invokeValidated(PortalMethod.Echo, value.toByteArray(Charsets.UTF_8)) { reply ->
            dev.mazewall.platform.socket.StrictUtf8
                .decode(reply)
        }
}

class PreparedPortalOperationIntegrationTest {
    @TempDir var directory: Path? = null

    @Test
    fun `public prepared operation enforces options and queued cancellation`() {
        val config = configuration(PortalRuntimeLimits(workers = 1, maxAdmissions = 2, maxRequestBytes = 8, maxResponseBytes = 8))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        PortalRuntime.open(config).use { runtime ->
            val echo = runtime.prepare(OwnedEchoService::class.java, PortalServiceId("owned-echo"), PortalOperationCall<OwnedEchoService, String, String> { service, text -> service.echo(text) })
            val prepared = echo.diagnostics()
            assertEquals(ExecutionDiagnosticState.READY, prepared.state)
            assertIs<ExecutionGeneration.PortalInputs>(prepared.generation)
            assertEquals(
                "hello",
                echo
                .submit("hello")
                .result()
                .toCompletableFuture()
                .get(5, TimeUnit.SECONDS),
            )
            val oversized = echo.submit("123456789")
            assertIs<ExecutionEnd.NotStarted>(oversized.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            val paused = runtime.prepare(
                OwnedEchoService::class.java,
                PortalServiceId("owned-echo"),
                PortalOperationCall<OwnedEchoService, String, String> { service, text ->
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                service.echo(text)
            },
            )
            try {
                val active = paused.submit("active")
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val queued = echo.submit("queued")
                val overloaded = echo.submit("full")
                assertIs<ExecutionEnd.NotStarted>(overloaded.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals(CancellationDisposition.REQUESTED, queued.requestCancellation())
                assertIs<ExecutionEnd.NotStarted>(queued.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
                val next = echo.submit("next")
                release.countDown()
                assertEquals("active", active.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
                assertEquals("next", next.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            } finally {
                release.countDown()
            }
            runtime.close()
            val retired = echo.diagnostics()
            assertEquals(ExecutionDiagnosticState.CLOSED, retired.state)
            assertTrue(retired.retirementComplete)
            assertEquals(0, retired.unfinishedInvocations)
            assertEquals(0L, prepared.invocations.admitted, "the captured ready snapshot cannot become a later invocation record")
            assertIs<ExecutionEnd.NotStarted>(
                echo
                .submit("closed")
                .executionEnd()
                .toCompletableFuture()
                .get(5, TimeUnit.SECONDS),
            )
        }
    }

    @Test
    fun `cancellation after actual request progress retains end and admission until cleanup retry`() {
        val blockClose = AtomicBoolean()
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (blockClose.get()) throw IllegalStateException("injected pre-native close failure")
                RealSocketManager.close(fd)
            }
        }
        val broker = ProcessBroker(sockets = sockets, limits = PortalRuntimeLimits(maxAdmissions = 1))
        broker.start()
        val child = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
        val snapshot = LinuxNative.snapshot()
        val requestProgress = CountDownLatch(1)
        val replyWait = CountDownLatch(1)
        val invokingThread = AtomicReference<Thread>()
        LinuxNative.setEngine(object : dev.mazewall.platform.engine.NativeEngine by snapshot {
            override val memory = object : dev.mazewall.platform.engine.NativeMemory by snapshot.memory {
                override fun read(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: dev.mazewall.ffi.memory.ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    snapshot.memory.read(fd, buf, count).also { result ->
                        if (Thread.currentThread() === invokingThread.get() &&
                            requestProgress.count == 0L &&
                            result is LinuxNative.SyscallResult.Error &&
                            result.errno == dev.mazewall.ffi.NativeConstants.EAGAIN
                        ) {
                            replyWait.countDown()
                        }
                    }

                override fun write(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    buf: dev.mazewall.ffi.memory.ManagedSegment,
                    count: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    snapshot.memory.write(fd, buf, count).also { result ->
                        if (Thread.currentThread() === invokingThread.get() && result is LinuxNative.SyscallResult.Success && result.value > 0L) {
                            requestProgress.countDown()
                        }
                    }

                override fun writev(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    iov: dev.mazewall.ffi.memory.ManagedSegment,
                    iovcnt: Int,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    snapshot.memory.writev(fd, iov, iovcnt).also { result ->
                        if (Thread.currentThread() === invokingThread.get() && result is LinuxNative.SyscallResult.Success && result.value > 0L) {
                            requestProgress.countDown()
                        }
                    }
            }
        })
        try {
            blockClose.set(true)
            val invocation = broker.operations.submit(
                Callable {
                    invokingThread.set(Thread.currentThread())
                    broker.sleep(60_000)
                },
            )
            assertTrue(requestProgress.await(5, TimeUnit.SECONDS))
            assertTrue(replyWait.await(5, TimeUnit.SECONDS), "cancellation must happen after the actual response poll was admitted")
            assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
            assertTrue(runCatching { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.isFailure)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (child.isAlive && System.nanoTime() < deadline) Thread.yield()
            assertFalse(child.isAlive, "cancelled process must be reaped despite failed socket cleanup")
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
            val refused = broker.operations.submit(Callable { broker.echo("must-not-run") })
            assertIs<ExecutionEnd.NotStarted>(refused.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            blockClose.set(false)
            broker.close()
            assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
        } finally {
            LinuxNative.resetToDefault()
            blockClose.set(false)
            broker.close()
        }
    }

    @Test
    fun `prepared stateful operation loses group on malformed generated reply and preserves reuse on business and host dto failures`() {
        val dir = requireNotNull(directory) { "JUnit must initialize the temporary directory" }
        val fixture = validatedReplyBrokerFixture(
            dir,
            mode = PortalInstanceMode.STATEFUL_SINGLETON,
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 2, callTimeout = java.time.Duration.ofMillis(10_000L)),
        )
        PortalRuntime.open(fixture.config).use { runtime ->
            val prepared = runtime.prepare(
                ValidatedReplyService::class.java,
                PortalServiceId("validated-reply"),
                PortalOperationCall<ValidatedReplyService, String, String> { service, mode -> service.call(mode) },
            )
            val first = prepared
                .submit("valid")
                .result()
                .toCompletableFuture()
                .get(10, TimeUnit.SECONDS)
            val healthAfterFirst = runtime.health().single()
            assertEquals(PortalServiceHealthState.AVAILABLE, healthAfterFirst.state)
            val originalPid = healthAfterFirst.workerPids.single()
            assertEquals("pid=$originalPid,calls=1,mode=valid", first)
            val child = ProcessHandle.of(originalPid).orElseThrow()

            val businessInvocation = prepared.submit("remote-business-error")
            val businessFailure = kotlin
                .runCatching {
                    businessInvocation.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                }.exceptionOrNull() as ExecutionException
            assertIs<PortalRemoteCallException>(businessFailure.cause)
            assertIs<ExecutionEnd.Finished>(businessInvocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))

            val dtoInvocation = prepared.submit("host-dto-reject")
            val dtoFailure = kotlin
                .runCatching {
                    dtoInvocation.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                }.exceptionOrNull() as ExecutionException
            assertIs<IllegalArgumentException>(dtoFailure.cause)
            assertEquals("rejected by dto", dtoFailure.cause?.message)
            assertIs<ExecutionEnd.Finished>(dtoInvocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))

            val validAfterErrors = prepared
                .submit("valid")
                .result()
                .toCompletableFuture()
                .get(10, TimeUnit.SECONDS)
            assertEquals("pid=$originalPid,calls=4,mode=valid", validAfterErrors)
            assertEquals(PortalServiceHealthState.AVAILABLE, runtime.health().single().state)
            assertEquals(listOf(originalPid), runtime.health().single().workerPids)

            val malformedInvocation = prepared.submit("malformed-trailing")
            val malformedFailure = kotlin
                .runCatching {
                    malformedInvocation.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                }.exceptionOrNull() as ExecutionException
            assertIs<PortalMalformedPayloadException>(malformedFailure.cause)
            val malformedEnd = malformedInvocation.executionEnd().toCompletableFuture().get(10, TimeUnit.SECONDS)
            assertIs<ExecutionEnd.Finished>(malformedEnd)
            assertFalse(child.isAlive, "stateful child must be retired before executionEnd finishes")

            val lostHealth = runtime.health().single()
            assertEquals(PortalServiceHealthState.STATE_LOST, lostHealth.state)
            assertEquals(emptyList(), lostHealth.workerPids)

            val rejectedAfterLoss = prepared.submit("valid")
            val notStarted = rejectedAfterLoss.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            assertIs<ExecutionEnd.NotStarted>(notStarted)
            assertIs<PortalStateLostException>(notStarted.failure)
        }
    }

    @Test
    fun `caught real stateless broker fatal survives a later mapping failure`() {
        ProcessBroker(limits = PortalRuntimeLimits(maxAdmissions = 1)).use { broker ->
            broker.start()
            val child = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
            val fatal = AssertionError("injected reply validation failure")
            val mappingFailure = IllegalStateException("mapping failed after broker cleanup")
            val invocation = broker.operations.submit(
                Callable<String> {
                    val caught = assertFailsWith<AssertionError> {
                        broker.invokeValidated<String>(PortalMethod.Echo, "request".toByteArray()) { throw fatal }
                    }
                    assertSame(fatal, caught)
                    throw mappingFailure
                },
            )
            val delivery = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }
            assertSame(fatal, delivery.cause)
            val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertSame(fatal, end.failure)
            assertTrue(fatal.suppressed.any { it === mappingFailure })
            assertFalse(child.isAlive)
        }
    }

    @Test
    fun `cancellation during held reply validation retains physical retirement and admission until cleanup retry`() {
        val dir = requireNotNull(directory) { "JUnit must initialize the temporary directory" }
        val fixture = validatedReplyBrokerFixture(
            dir,
            mode = PortalInstanceMode.STATELESS,
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 1, callTimeout = java.time.Duration.ofMillis(10_000L)),
        )
        val blockClose = AtomicBoolean()
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (blockClose.get()) throw IllegalStateException("injected pre-native close failure")
                RealSocketManager.close(fd)
            }
        }
        val broker = ProcessBroker(
            sockets = sockets,
            workerClasspath = fixture.brokerClasspath,
            workerLaunch = fixture.workerLaunch,
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 1, callTimeout = java.time.Duration.ofMillis(10_000L)),
        )
        broker.start()
        val child = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            val invocation = broker.operations.submit(
                Callable {
                    broker.invokeValidated(PortalMethod.Generated(4242), PortalCodec.encodeString("valid")) { bytes ->
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        PortalCodec.Reader(bytes, "validated.return").let { r -> r.string().also { r.requireExhausted() } }
                    }
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            blockClose.set(true)
            assertEquals(CancellationDisposition.REQUESTED, invocation.requestCancellation())
            assertTrue(runCatching { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }.isFailure)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (child.isAlive && System.nanoTime() < deadline) Thread.yield()
            assertFalse(child.isAlive, "cancelled child must be reaped despite failed socket cleanup")
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)
            val refused = broker.operations.submit(Callable { broker.echo("must-not-run") })
            assertIs<ExecutionEnd.NotStarted>(refused.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            blockClose.set(false)
            broker.close()
            assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
        } finally {
            release.countDown()
            blockClose.set(false)
            broker.close()
        }
    }

    @Test
    fun `fatal slot cleanup survives successful retry`() {
        val limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 1)
        val fixture = validatedReplyBrokerFixture(requireNotNull(directory), mode = PortalInstanceMode.STATELESS, limits = limits)
        val failClose = AtomicBoolean()
        val firstFailedClose = CountDownLatch(1)
        val fatal = LinkageError("controlled failure before native slot close")
        val sockets = object : SocketManager by RealSocketManager {
            override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>) {
                if (failClose.compareAndSet(true, false)) {
                    firstFailedClose.countDown()
                    throw fatal
                }
                RealSocketManager.close(fd)
            }
        }
        val broker = ProcessBroker(sockets = sockets, workerClasspath = fixture.brokerClasspath, workerLaunch = fixture.workerLaunch, limits = limits)
        try {
            broker.start()
            val child = ProcessHandle.of(broker.workerPids.single()).orElseThrow()
            val invocation = broker.operations.submit(
                Callable<String> {
                    broker.invokeValidated(PortalMethod.Generated(4242), PortalCodec.encodeString("valid")) {
                        failClose.set(true)
                        throw PortalCallException("controlled invalid reply")
                    }
                },
            )
            val delivery = assertFailsWith<ExecutionException> { invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS) }
            assertIs<PortalCallException>(delivery.cause)
            assertTrue(firstFailedClose.await(5, TimeUnit.SECONDS))
            child.onExit().get(5, TimeUnit.SECONDS)
            assertFalse(invocation.executionEnd().toCompletableFuture().isDone)

            broker.close()
            val end = assertIs<ExecutionEnd.Finished>(invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertSame(fatal, end.failure)
            assertTrue(fatal.suppressed.any { it === delivery.cause })
        } finally {
            failClose.set(false)
            broker.close()
        }
    }

    private fun configuration(limits: PortalRuntimeLimits): PortalRuntimeConfig {
        val directory = requireNotNull(directory) { "JUnit must initialize the temporary directory" }
        val manifest = PortalServiceManifest(
            PortalServiceId("owned-echo"),
            OwnedEchoService::class.java.name,
            "fixture.OwnedEchoImpl",
            "fixture.OwnedEchoPortalDispatcher",
            "builtin-echo-fixture",
            "owned-echo",
            PortalInstanceMode.STATELESS,
            "restricted",
            "worker",
        )
        val fixture = ownedEchoWorkerFixture(directory, manifest)
        val bundle = directory.resolve("worker.zip")
        ZipOutputStream(Files.newOutputStream(bundle)).use { zip ->
            System.getProperty("dev.mazewall.portal.worker.classpath").split(java.io.File.pathSeparator).forEachIndexed { index, file ->
                val path = Path.of(file)
                check(Files.isRegularFile(path) && file.endsWith(".jar")) { "integration worker classpath must contain packaged JARs" }
                zip.putNextEntry(ZipEntry("lib/$index-${path.fileName}"))
                Files.copy(path, zip)
                zip.closeEntry()
            }
            zip.putNextEntry(ZipEntry("lib/owned-echo-fixture.jar"))
            Files.copy(fixture, zip)
            zip.closeEntry()
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(bundle)).joinToString("") { "%02x".format(Locale.ROOT, it) }
        return PortalRuntimeConfig(listOf(manifest), mapOf("worker" to PortalWorkerArtifact(bundle, digest)), directory.resolve("cache"), mapOf("restricted" to PortalWorkerProfile()), limits = limits)
    }
}
