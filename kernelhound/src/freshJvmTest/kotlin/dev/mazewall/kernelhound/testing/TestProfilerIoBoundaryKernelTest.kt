@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.LockSupport

@NeedsFreshJvm
class TestProfilerIoBoundaryKernelTest : BaseIntegrationTest() {
    @Test
    fun `showcase A - catches mid-tx external connect, post-return orphaned disk write, and shared DB socket while allowing clean single VT`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseABody")
    }

    @Test
    fun `forbidDiskIo combined with forbidFdLeaks passes on clean blocks and catches real disk IO, user proc opens, and FD leaks`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "diskIoAndFdLeakBody")
    }

    @Test
    fun `beginIoBoundary supports non-lexical end and abort with allowReadOnlyPathPrefixes enforcement`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "nonLexicalBeginIoBoundaryAndReadPrefixesBody")
    }

    fun nonLexicalBeginIoBoundaryAndReadPrefixesBody() {
        val roDir = Files.createTempDirectory("mazewall-ro-prefix-")
        val roFile = roDir.resolve("config.txt")
        val outsideFile = Files.createTempFile("mazewall-outside-", ".tmp")
        Files.writeString(roFile, "readonly-seed")
        Files.writeString(outsideFile, "outside-seed")
        try {
            // 1. Read-only access under allowReadOnlyPathPrefixes passes via Consumer overload.
            val readHandle =
                KernelHound.beginIoBoundary { builder ->
                    builder
                        .scopeName("non-lexical-ro-read")
                        .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(roDir.toString()), ignoreClasspathJars = true))
                        .orphanWindow(Duration.ZERO)
                }
            assertTrue(!readHandle.isSkipped)
            assertTrue(readHandle.scopeId > 0L)
            assertEquals(readHandle.scopeId, KernelHound.currentScopeId())
            assertEquals("readonly-seed", Files.readString(roFile))
            readHandle.end()
            assertEquals(0L, KernelHound.currentScopeId())

            // 2. Write under allowReadOnlyPathPrefixes still fails closed on end().
            val roSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("non-lexical-ro-write")
                    .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(roDir.toString()), ignoreClasspathJars = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val writeHandle = KernelHound.beginIoBoundary(roSpec)
            Files.writeString(roFile, "mutated")
            val writeErr = assertThrows<MazewallAssertionError> { writeHandle.end() }
            assertTrue(
                writeErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                "Expected FORBID_DISK_IO for write under allowReadOnlyPathPrefixes: ${writeErr.message}",
            )
            assertEquals(0L, KernelHound.currentScopeId())

            // 3. Read outside prefix still fails closed on end().
            val outsideHandle = KernelHound.beginIoBoundary(roSpec)
            assertEquals("outside-seed", Files.readString(outsideFile))
            val outsideErr = assertThrows<MazewallAssertionError> { outsideHandle.end() }
            assertTrue(
                outsideErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                "Expected FORBID_DISK_IO for read outside allowReadOnlyPathPrefixes: ${outsideErr.message}",
            )
            assertEquals(0L, KernelHound.currentScopeId())

            // 4. abort() suppresses MazewallAssertionError and close() after abort() is a no-op.
            KernelHound.beginIoBoundary(roSpec).use { abortedHandle ->
                Files.writeString(outsideFile, "aborted-write")
                abortedHandle.abort()
            }
            assertEquals(0L, KernelHound.currentScopeId())
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(outsideFile)
            Files.deleteIfExists(roFile)
            Files.deleteIfExists(roDir)
        }
    }

    fun diskIoAndFdLeakBody() {
        val tempFile = Files.createTempFile("mazewall-disk-fd-test-", ".tmp")
        var leakedSocket: ServerSocket? = null
        try {
            val combinedSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("disk-and-fd-combined")
                    .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                    .forbidFdLeaks(true)
                    .orphanWindow(Duration.ZERO)
                    .build()

            // 1. Clean block on first KernelHound invocation in this JVM must pass with zero self-trap violations.
            KernelHound.assertIoBoundary(combinedSpec) {
                val sum = (1..16).sum()
                assertEquals(136, sum)
            }

            // 2. Nested assertIoBoundary(forbidFdLeaks) inside outer forbidDiskIo must also pass without self-trapping.
            KernelHound.assertIoBoundary(combinedSpec) {
                KernelHound.assertIoBoundary(
                    IoBoundarySpec
                        .builder()
                        .scopeName("nested-fd-check")
                        .forbidFdLeaks(true)
                        .orphanWindow(Duration.ZERO)
                        .build(),
                ) {
                    val product = 6 * 7
                    assertEquals(42, product)
                }
            }

            // 3. Real disk write (closed cleanly) triggers FORBID_DISK_IO without false FD_LEAK_DETECTED.
            val diskErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(combinedSpec) {
                        Files.writeString(tempFile, "forbidden-disk-write")
                    }
                }
            val diskRules = diskErr.violations.map { it.rule }.toSet()
            assertTrue(ViolationRule.FORBID_DISK_IO in diskRules, "Expected FORBID_DISK_IO in $diskRules (${diskErr.message})")
            assertTrue(ViolationRule.FD_LEAK_DETECTED !in diskRules, "Did not expect FD_LEAK_DETECTED in $diskRules (${diskErr.message})")

            // 4. User-initiated /proc/self/fd listing must still fail FORBID_DISK_IO (not whitelisted).
            val procFdDir = Path.of("/proc/self/fd")
            val procErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(combinedSpec) {
                        Files.list(procFdDir).use { stream ->
                            assertTrue(stream.count() >= 0L)
                        }
                    }
                }
            assertTrue(
                procErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO },
                "Expected user /proc/self/fd open to fail FORBID_DISK_IO: ${procErr.message}",
            )

            // 5. Real FD leak (unclosed socket) triggers FD_LEAK_DETECTED.
            val leakErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(combinedSpec) {
                        leakedSocket = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
                    }
                }
            assertTrue(
                leakErr.violations.any { it.rule == ViolationRule.FD_LEAK_DETECTED },
                "Expected FD_LEAK_DETECTED for leaked ServerSocket: ${leakErr.message}",
            )
        } finally {
            leakedSocket?.close()
            KernelHound.shutdown()
            Files.deleteIfExists(tempFile)
        }
    }

    fun showcaseABody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val mockDb = startEchoServer(loopback)
        val externalSvc = startEchoServer(loopback)
        val tempFile = Files.createTempFile("mazewall-orphan-", ".tmp")
        try {
            // 1. Clean single virtual-thread DB call passes maxDbRoundtrips(2) & forbidConcurrentFdSharing()
            val cleanSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("clean-tx")
                    .networkPolicy(NetworkPolicy.Restricted(trackedPorts = setOf(mockDb.port), forbidExternalTcp = true))
                    .forbidConcurrentFdSharing(true)
                    .maxDbRoundtrips(2)
                    .maxDbBytesTransferred(4096L)
                    .orphanWindow(Duration.ofMillis(40L))
                    .build()
            KernelHound.assertIoBoundary(cleanSpec) {
                val vt =
                    Thread.ofVirtual().name("clean-db-vt").start {
                        KernelHound.enterTask().use {
                            Socket(java.net.Proxy.NO_PROXY).use { s ->
                                s.connect(InetSocketAddress(loopback, mockDb.port), 5_000)
                                roundtrip(s.getOutputStream(), s.getInputStream(), "SELECT 1\n")
                                roundtrip(s.getOutputStream(), s.getInputStream(), "COMMIT\n")
                            }
                        }
                    }
                vt.join(5_000L)
                assertTrue(!vt.isAlive)
            }

            // 2. Leaky tx makes external connect AND spawns fire-and-forget async disk write 20ms after return
            val leakySpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("leaky-tx")
                    .networkPolicy(NetworkPolicy.Restricted(trackedPorts = setOf(mockDb.port), forbidExternalTcp = true))
                    .forbidOrphanedAsyncIo(true)
                    .orphanWindow(Duration.ofMillis(120L))
                    .build()
            lateinit var asyncWrite: CompletableFuture<Void>
            val err =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(leakySpec) {
                        Socket(java.net.Proxy.NO_PROXY).use { s ->
                            s.connect(InetSocketAddress(loopback, externalSvc.port), 5_000)
                            s.getOutputStream().write("POST /leak\n".toByteArray(StandardCharsets.UTF_8))
                            s.getOutputStream().flush()
                        }
                        val scopeId = KernelHound.currentScopeId()
                        val future = CompletableFuture<Void>()
                        asyncWrite = future
                        Thread.ofVirtual().name("orphan-writer-vt").start {
                            try {
                                LockSupport.parkNanos(20_000_000L) // Workload delay: trigger write after scope returns
                                KernelHound.enterTask(scopeId).use {
                                    Files.writeString(tempFile, "late-write")
                                }
                                future.complete(null)
                            } catch (ex: Throwable) {
                                future.completeExceptionally(ex)
                            }
                        }
                    }
                }
            asyncWrite.get(5L, TimeUnit.SECONDS)
            val leakyRules = err.violations.map { it.rule }.toSet()
            assertTrue(ViolationRule.FORBID_EXTERNAL_NETWORK in leakyRules, "Expected FORBID_EXTERNAL_NETWORK in $leakyRules (${err.message})")
            assertTrue(ViolationRule.ORPHANED_ASYNC_IO in leakyRules, "Expected ORPHANED_ASYNC_IO in $leakyRules (${err.message})")
            assertTrue(
                err.violations.any { v -> v.stackTrace.any { it.className.contains("TestProfilerIoBoundaryKernelTest") } },
                "Expected live Java stack frame from TestProfilerIoBoundaryKernelTest in ${err.message}",
            )

            // 3. Two distinct virtual threads sharing one DB socket fail with CONCURRENT_FD_SHARING
            val shareSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("shared-fd-tx")
                    .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(mockDb.port)))
                    .forbidConcurrentFdSharing(true)
                    .orphanWindow(Duration.ofMillis(20L))
                    .build()
            val shareErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(shareSpec) {
                        Socket(java.net.Proxy.NO_PROXY).use { shared ->
                            shared.connect(InetSocketAddress(loopback, mockDb.port), 5_000)
                            val vt1 =
                                Thread.ofVirtual().name("share-vt-1").start {
                                    KernelHound.enterTask().use {
                                        roundtrip(shared.getOutputStream(), shared.getInputStream(), "Q1\n")
                                    }
                                }
                            vt1.join(5_000L)
                            val vt2 =
                                Thread.ofVirtual().name("share-vt-2").start {
                                    KernelHound.enterTask().use {
                                        roundtrip(shared.getOutputStream(), shared.getInputStream(), "Q2\n")
                                    }
                                }
                            vt2.join(5_000L)
                        }
                    }
                }
            assertTrue(
                shareErr.violations.any { it.rule == ViolationRule.CONCURRENT_FD_SHARING },
                "Expected CONCURRENT_FD_SHARING in ${shareErr.message}",
            )
            assertEquals("shared-fd-tx", shareErr.scopeName)
            verifyNestedScopeComposition(loopback, mockDb.port, externalSvc.port)
            verifyFileWriteBarrierIgnoresReadOpen(tempFile)
        } finally {
            KernelHound.shutdown()
            mockDb.close()
            externalSvc.close()
            Files.deleteIfExists(tempFile)
        }
    }

    private fun verifyNestedScopeComposition(
        loopback: InetAddress,
        dbPort: Int,
        externalPort: Int,
    ) {
        val outerSpec =
            IoBoundarySpec
                .builder()
                .scopeName("nested-outer-tx")
                .networkPolicy(NetworkPolicy.Restricted(trackedPorts = setOf(dbPort), forbidExternalTcp = true))
                .orphanWindow(Duration.ZERO)
                .build()
        val innerBarrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(3L))
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(port = dbPort, payloadSubstring = "NESTED")))
                .build()
        val err =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(outerSpec) {
                    KernelHound.withBarrier(innerBarrier) {
                        Socket(java.net.Proxy.NO_PROXY).use { db ->
                            db.connect(InetSocketAddress(loopback, dbPort), 5_000)
                            roundtrip(db.getOutputStream(), db.getInputStream(), "NESTED\n")
                        }
                        Socket(java.net.Proxy.NO_PROXY).use { ext ->
                            ext.connect(InetSocketAddress(loopback, externalPort), 5_000)
                            ext.getOutputStream().write("LEAK\n".toByteArray(StandardCharsets.UTF_8))
                            ext.getOutputStream().flush()
                        }
                    }
                }
            }
        assertTrue(
            err.violations.any { it.rule == ViolationRule.FORBID_EXTERNAL_NETWORK },
            "Outer assertIoBoundary must still catch FORBID_EXTERNAL_NETWORK inside nested withBarrier: ${err.message}",
        )

        // Nested Layer 1 maxDbBytesTransferred inside outer forbidDiskIo(true) must not self-trap on /proc/self/fd.
        val outerNoDisk =
            IoBoundarySpec
                .builder()
                .scopeName("outer-forbid-disk")
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(dbPort)))
                .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                .orphanWindow(Duration.ZERO)
                .build()
        val innerByteBudget =
            IoBoundarySpec
                .builder()
                .scopeName("inner-layer1-bytes")
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(dbPort)))
                .maxDbBytesTransferred(1_000_000L)
                .orphanWindow(Duration.ZERO)
                .build()
        KernelHound.assertIoBoundary(outerNoDisk) {
            KernelHound.assertIoBoundary(innerByteBudget) {
                Socket(java.net.Proxy.NO_PROXY).use { db ->
                    db.connect(InetSocketAddress(loopback, dbPort), 5_000)
                    roundtrip(db.getOutputStream(), db.getInputStream(), "LAYER1\n")
                }
            }
        }
    }

    private fun verifyFileWriteBarrierIgnoresReadOpen(tempFile: java.nio.file.Path) {
        Files.writeString(tempFile, "seed")
        val barrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(3L))
                .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = tempFile.fileName.toString())))
                .build()
        val readFinished = AtomicInteger(0)
        KernelHound.withBarrier(barrier) {
            val t1 =
                Thread.ofPlatform().name("file-race-1").start {
                    assertEquals("seed", Files.readString(tempFile))
                    readFinished.incrementAndGet()
                    Files.writeString(tempFile, "w1")
                }
            val t2 =
                Thread.ofPlatform().name("file-race-2").start {
                    assertEquals("seed", Files.readString(tempFile))
                    readFinished.incrementAndGet()
                    Files.writeString(tempFile, "w2")
                }
            t1.join(5_000L)
            t2.join(5_000L)
            assertTrue(!t1.isAlive && !t2.isAlive)
        }
        assertEquals(2, readFinished.get())
    }

    private fun roundtrip(
        out: OutputStream,
        inp: InputStream,
        line: String,
    ) {
        val bytes = line.toByteArray(StandardCharsets.UTF_8)
        out.write(bytes)
        out.flush()
        val buf = ByteArray(bytes.size)
        var read = 0
        while (read < buf.size) {
            val n = inp.read(buf, read, buf.size - read)
            if (n <= 0) break
            read += n
        }
    }

    private fun startEchoServer(addr: InetAddress): EchoServer {
        val server = ServerSocket(0, 16, addr)
        val worker =
            Thread
                .ofPlatform()
                .daemon(true)
                .start {
                    while (!server.isClosed) {
                        val client =
                            try {
                                server.accept()
                            } catch (_: java.io.IOException) {
                                break
                            }
                        Thread.ofPlatform().daemon(true).name("mock-echo-handler").start {
                            client.use { sock ->
                                val buf = ByteArray(1024)
                                val inp = sock.getInputStream()
                                val out = sock.getOutputStream()
                                while (true) {
                                    val n = inp.read(buf)
                                    if (n <= 0) break
                                    out.write(buf, 0, n)
                                    out.flush()
                                }
                            }
                        }
                    }
                }
        return EchoServer(server, worker)
    }

    private class EchoServer(
        private val server: ServerSocket,
        private val worker: Thread,
    ) : AutoCloseable {
        val port: Int get() = server.localPort

        override fun close() {
            server.close()
            worker.join(2_000L)
        }
    }
}
