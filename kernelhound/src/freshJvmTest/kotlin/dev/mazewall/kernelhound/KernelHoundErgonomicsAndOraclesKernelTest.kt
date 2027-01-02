package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ThreadLeakPolicy
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
class KernelHoundErgonomicsAndOraclesKernelTest : BaseIntegrationTest() {
    @Test
    fun `read-only symlink escape is caught on statx and openat while isSymbolicLink stays clean`() {
        runIsolated("readOnlySymlinkBody")
    }

    @Test
    fun `FD_LEAK_DETECTED reports socket peer and opening helper stack trace`() {
        runIsolated("fdLeakAttributionBody")
    }

    @Test
    fun `forbidThreadLeaks catches leaked platform thread while ignoring clean join and virtual threads`() {
        runIsolated("threadLeakBody")
    }

    @Test
    fun `fsyncFromStack socketReadFromStack and renameFromStack inject faults and hold barriers`() {
        runIsolated("newMatchersFaultAndBarrierBody")
    }

    @Test
    fun `observeIoBoundary captures violations without throwing and assertClean raises MazewallAssertionError`() {
        runIsolated("observeIoBoundaryBody")
    }

    private fun runIsolated(methodName: String) {
        val extraArgs =
            if (System.getProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock") == "true") {
                listOf("-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true")
            } else {
                emptyList()
            }
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            extraArgs,
            javaClass.name,
            methodName,
        )
    }

    fun readOnlySymlinkBody() {
        val root = Files.createTempDirectory("kh-ro-sym-")
        val allowedDir = Files.createDirectories(root.resolve("allowed"))
        val outsideDir = Files.createDirectories(root.resolve("outside"))
        val secret = outsideDir.resolve("secret.txt")
        Files.writeString(secret, "top-secret")
        val insideFile = allowedDir.resolve("ok.txt")
        Files.writeString(insideFile, "ok")
        val escapeLink = allowedDir.resolve("escape.txt")
        Files.createSymbolicLink(escapeLink, secret)

        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("ro-symlink-guard")
                    .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = setOf(allowedDir.toRealPath().toString())))
                    .build()

            // Normal read inside allowedDir and AT_SYMLINK_NOFOLLOW isSymbolicLink must pass
            val cleanReport =
                KernelHound.observeIoBoundaryValue(spec) {
                    val text = Files.readString(insideFile)
                    val isLink = Files.isSymbolicLink(escapeLink)
                    "$text:$isLink"
                }
            assertTrue(cleanReport.isClean, "Expected clean read + isSymbolicLink, got: ${cleanReport.violations}")
            assertEquals("ok:true", cleanReport.value)

            // 0-byte metadata check via Files.size (follows symlink via statx without AT_SYMLINK_NOFOLLOW) must fail
            val statReport =
                KernelHound.observeIoBoundary(spec) {
                    Files.size(escapeLink)
                }
            assertTrue(
                statReport.hasRule(ViolationRule.FORBID_DISK_IO),
                "Expected FORBID_DISK_IO on Files.size(escapeLink), got: ${statReport.violations}",
            )
            assertTrue(
                statReport.violations.any { it.detail.contains("symlink escapes allowed read path prefixes") },
                "Expected symlink escape detail, got: ${statReport.violations}",
            )

            // openat read through symlink must fail
            val openReport =
                KernelHound.observeIoBoundary(spec) {
                    Files.readString(escapeLink)
                }
            assertTrue(openReport.hasRule(ViolationRule.FORBID_DISK_IO))

            // 0-byte existence oracle via Files.exists (access/faccessat/faccessat2) must fail closed under allowReadOnlyPaths
            val existsRoReport =
                KernelHound.observeIoBoundary(spec) {
                    Files.exists(escapeLink)
                }
            assertTrue(
                existsRoReport.hasRule(ViolationRule.FORBID_DISK_IO),
                "Expected FORBID_DISK_IO on Files.exists(escapeLink) under allowReadOnlyPaths, got: ${existsRoReport.violations}",
            )
            assertTrue(
                existsRoReport.violations.any { it.detail.contains("symlink escapes allowed read path prefixes") },
                "Expected symlink escape detail on Files.exists(escapeLink), got: ${existsRoReport.violations}",
            )

            // 0-byte existence oracle via Files.exists must also fail closed under allowReadWritePaths
            val rwSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("rw-symlink-guard")
                    .diskPolicy(DiskPolicy.Forbidden(allowedReadWritePathPrefixes = setOf(allowedDir.toRealPath().toString())))
                    .build()
            val existsRwReport =
                KernelHound.observeIoBoundary(rwSpec) {
                    Files.exists(escapeLink)
                }
            assertTrue(
                existsRwReport.hasRule(ViolationRule.FORBID_DISK_IO),
                "Expected FORBID_DISK_IO on Files.exists(escapeLink) under allowReadWritePaths, got: ${existsRwReport.violations}",
            )
            assertTrue(
                existsRwReport.violations.any { it.detail.contains("symlink escapes allowed read path prefixes") },
                "Expected symlink escape detail on Files.exists(escapeLink) under allowReadWritePaths, got: ${existsRwReport.violations}",
            )
        } finally {
            Files.deleteIfExists(escapeLink)
            Files.deleteIfExists(insideFile)
            Files.deleteIfExists(secret)
            Files.deleteIfExists(allowedDir)
            Files.deleteIfExists(outsideDir)
            Files.deleteIfExists(root)
        }
    }

    fun fdLeakAttributionBody() {
        val serverRef = AtomicReference<Socket?>()
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val acceptThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("kh-fd-accept")
                    .start {
                        try {
                            serverRef.set(server.accept())
                        } catch (_: IOException) {
                            // Server closed cleanly.
                        }
                    }
            var leakedSocket: Socket? = null
            try {
                val spec =
                    IoBoundarySpec
                        .clientLifecycle(port)
                        .scopeName("fd-leak-attr")
                        .forbidOrphanedAsyncIo(false)
                        .threadLeakPolicy(ThreadLeakPolicy.Ignore)
                        .build()
                val report =
                    KernelHound.observeIoBoundary(spec) {
                        leakedSocket = openAndLeakTcpSocket(port)
                        leakedSocket
                    }
                assertTrue(report.hasRule(ViolationRule.FD_LEAK_DETECTED), "Expected FD_LEAK_DETECTED, got: ${report.violations}")
                val leak = report.violationsFor(ViolationRule.FD_LEAK_DETECTED).first { it.detail.contains("peer=127.0.0.1:$port") }
                assertTrue(leak.detail.contains("kind=DB_SOCKET"), "Expected kind=DB_SOCKET in ${leak.detail}")
                assertTrue(
                    leak.stackTrace.any { it.methodName == "openAndLeakTcpSocket" },
                    "Expected openAndLeakTcpSocket in creator stack, got: ${leak.stackTrace}",
                )
            } finally {
                leakedSocket?.close()
                serverRef.get()?.close()
                acceptThread.join(2_000L)
            }
        }
    }

    private fun openAndLeakTcpSocket(port: Int): Socket {
        val socket = Socket()
        socket.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2_000)
        return socket
    }

    fun threadLeakBody() {
        val stopLatch = CountDownLatch(1)
        val startedLatch = CountDownLatch(1)
        var leakedThread: Thread? = null
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("thread-leak-check")
                    .threadLeakPolicy(ThreadLeakPolicy.forbidPlatform())
                    .build()
            val leakReport =
                KernelHound.observeIoBoundary(spec) {
                    val t =
                        Thread
                            .ofPlatform()
                            .daemon(false)
                            .name("kh-intentional-leak-worker")
                            .start {
                                startedLatch.countDown()
                                stopLatch.await(5L, TimeUnit.SECONDS)
                            }
                    leakedThread = t
                    startedLatch.await(2L, TimeUnit.SECONDS)
                }
            assertTrue(leakReport.hasRule(ViolationRule.THREAD_LEAK_DETECTED), "Expected THREAD_LEAK_DETECTED, got: ${leakReport.violations}")
            val hit = leakReport.violationsFor(ViolationRule.THREAD_LEAK_DETECTED).first { it.threadName == "kh-intentional-leak-worker" }
            assertTrue(hit.detail.contains("daemon=false"), "Expected daemon=false in ${hit.detail}")

            // Virtual thread finishing cleanly + CarrierThread laziness must NOT trip forbidThreadLeaks
            val cleanVtReport =
                KernelHound.observeIoBoundary(spec) {
                    val vt = Thread.ofVirtual().name("kh-clean-vt").start { Thread.yield() }
                    vt.join(2_000L)
                }
            assertTrue(cleanVtReport.isClean, "Expected clean VT report, got: ${cleanVtReport.violations}")
        } finally {
            stopLatch.countDown()
            leakedThread?.join(2_000L)
        }
    }

    fun newMatchersFaultAndBarrierBody() {
        val dir = Files.createTempDirectory("kh-new-matchers-")
        val srcA = dir.resolve("src-a.txt")
        val dstA = dir.resolve("dst-a.txt")
        val srcB = dir.resolve("src-b.txt")
        val dstB = dir.resolve("dst-b.txt")
        val wal = dir.resolve("wal.log")
        Files.writeString(srcA, "a")
        Files.writeString(srcB, "b")
        Files.writeString(wal, "seed")
        try {
            // 1. fsyncFromStack -> EIO
            val fsyncFault =
                SyscallFault
                    .builder()
                    .errno(FaultErrno.Standard.EIO)
                    .matcher(SyscallMatcher.on(SyscallTarget.Fsync(), StackFrameFilter.Matching.of(javaClass, "forceWal")))
                    .requireMatched(true)
                    .build()
            val fsyncEx =
                assertThrows<IOException> {
                    KernelHound.withFault(fsyncFault) {
                        forceWal(wal)
                    }
                }
            assertTrue(fsyncEx.message != null)

            // 2. renameFromStack -> ENOSPC
            val renameFault =
                SyscallFault
                    .builder()
                    .errno(FaultErrno.Standard.ENOSPC)
                    .matcher(SyscallMatcher.on(SyscallTarget.Rename(), StackFrameFilter.Matching.of(javaClass, "atomicSwap")))
                    .requireMatched(true)
                    .build()
            assertThrows<IOException> {
                KernelHound.withFault(renameFault) {
                    atomicSwap(srcA, dstA)
                }
            }

            // 3. renameFromStack barrier holds 2 concurrent renames
            val renameBarrier =
                SyscallBarrier
                    .builder()
                    .parties(2)
                    .timeout(Duration.ofSeconds(3))
                    .matcher(SyscallMatcher.on(SyscallTarget.Rename(), StackFrameFilter.Matching.of(javaClass, "atomicSwap")))
                    .build()
            Executors.newFixedThreadPool(2).use { pool ->
                KernelHound.withBarrier(renameBarrier) {
                    val f1 = pool.submit { atomicSwap(srcA, dstA) }
                    val f2 = pool.submit { atomicSwap(srcB, dstB) }
                    f1.get(3L, TimeUnit.SECONDS)
                    f2.get(3L, TimeUnit.SECONDS)
                }
            }
            assertTrue(Files.exists(dstA) && Files.exists(dstB))

            // 4. socketReadFromStack -> ECONNRESET
            ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { server ->
                val port = server.localPort
                val srvThread =
                    Thread
                        .ofPlatform()
                        .daemon(true)
                        .start {
                            server.accept().use { client ->
                                client.getOutputStream().write("hello".toByteArray(StandardCharsets.UTF_8))
                                client.getOutputStream().flush()
                                Thread.sleep(100L)
                            }
                        }
                try {
                    val readFault =
                        SyscallFault
                            .builder()
                            .errno(FaultErrno.Standard.ECONNRESET)
                            .matcher(SyscallMatcher.on(SyscallTarget.SocketRead(port = port), StackFrameFilter.Matching.of(javaClass, "readGreeting")))
                            .requireMatched(true)
                            .build()
                    val readEx =
                        assertThrows<IOException> {
                            KernelHound.withFault(readFault) {
                                readGreeting(port)
                            }
                        }
                    assertTrue(readEx.message != null)
                } finally {
                    srvThread.join(2_000L)
                }
            }
        } finally {
            listOf(srcA, dstA, srcB, dstB, wal, dir).forEach { Files.deleteIfExists(it) }
        }
    }

    private fun forceWal(path: Path) {
        RandomAccessFile(path.toFile(), "rw").use { raf ->
            raf.writeByte(1)
            raf.channel.force(true)
        }
    }

    private fun atomicSwap(
        src: Path,
        dst: Path,
    ) {
        Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING)
    }

    private fun readGreeting(port: Int): Int =
        Socket().use { socket ->
            socket.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2_000)
            socket.getInputStream().read(ByteArray(16))
        }

    fun observeIoBoundaryBody() {
        val temp = Files.createTempFile("kh-obs-", ".txt")
        Files.writeString(temp, "data")
        try {
            val spec =
                IoBoundarySpec
                    .pureComputation()
                    .scopeName("observe-non-throwing")
                    .threadLeakPolicy(ThreadLeakPolicy.Ignore)
                    .forbidFdLeaks(false)
                    .build()
            val report =
                KernelHound.observeIoBoundaryValue(spec) {
                    Files.readString(temp)
                }
            assertFalse(report.isClean)
            assertTrue(report.hasRule(ViolationRule.FORBID_DISK_IO))
            assertEquals("data", report.value)
            assertThrows<MazewallAssertionError> { report.assertClean() }
        } finally {
            Files.deleteIfExists(temp)
        }
    }
}
