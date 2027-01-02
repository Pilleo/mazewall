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
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.channels.FileChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
class TestProfilerZeroCopyKernelTest : BaseIntegrationTest() {
    @Test
    fun `detects sendfile, copy_file_range, rename, getdents64, and ftruncate in assertIoBoundary and assertNonBlockingThreads`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "zeroCopyAndFsMutationBody")
    }

    fun zeroCopyAndFsMutationBody() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val sink = startSinkServer(loopback)
        val tempDir = Files.createTempDirectory("mazewall-zc-dir-")
        val srcFile = Files.createTempFile(tempDir, "src-", ".bin")
        val dstFile = Files.createTempFile(tempDir, "dst-", ".bin")
        val moveSrc = Files.createTempFile(tempDir, "move-src-", ".bin")
        val moveDst = tempDir.resolve("move-dst.bin")
        val payload = ByteArray(16_384) { 0x5A }
        Files.write(srcFile, payload)
        Files.writeString(moveSrc, "move-me")

        val ioSpec =
            IoBoundarySpec
                .builder()
                .scopeName("zero-copy-io-boundary")
                .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                .networkPolicy(NetworkPolicy.Restricted(forbidExternalTcp = true))
                .orphanWindow(Duration.ZERO)
                .build()
        val nbSpec =
            NonBlockingSpec
                .builder()
                .scopeName("zero-copy-non-blocking")
                .ignoreClasspathJars(true)
                .build()

        try {
            // Pre-initialize JDK SelectorProvider before non-blocking assertions.
            SocketChannel.open().close()
            verifyTransferToSocket(ioSpec, srcFile, loopback, sink.port, payload.size.toLong())
            verifyTransferToFile(ioSpec, srcFile, dstFile, payload.size.toLong())
            verifyFilesMoveListAndTruncate(ioSpec, tempDir, moveSrc, moveDst, dstFile)
            verifyNonBlockingTransferAndMove(nbSpec, srcFile, loopback, sink.port, moveDst, tempDir.resolve("nb-moved.bin"), payload.size.toLong())
        } finally {
            KernelHound.shutdown()
            sink.close()
            Files.walk(tempDir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    private fun verifyTransferToSocket(
        ioSpec: IoBoundarySpec,
        srcFile: java.nio.file.Path,
        loopback: InetAddress,
        port: Int,
        length: Long,
    ) {
        FileChannel.open(srcFile, StandardOpenOption.READ).use { inCh ->
            SocketChannel.open().use { sock ->
                sock.connect(InetSocketAddress(loopback, port))
                val err =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(ioSpec) {
                            inCh.transferTo(0L, length, sock)
                        }
                    }
                assertTrue(
                    err.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.syscallName == "sendfile" },
                    "Expected FORBID_DISK_IO on sendfile for FileChannel.transferTo(socket), got ${err.message}",
                )
                assertTrue(
                    err.violations.any { it.rule == ViolationRule.FORBID_EXTERNAL_NETWORK && it.syscallName == "sendfile" },
                    "Expected FORBID_EXTERNAL_NETWORK on sendfile for FileChannel.transferTo(socket), got ${err.message}",
                )
            }
        }
    }

    private fun verifyTransferToFile(
        ioSpec: IoBoundarySpec,
        srcFile: java.nio.file.Path,
        dstFile: java.nio.file.Path,
        length: Long,
    ) {
        FileChannel.open(srcFile, StandardOpenOption.READ).use { inCh ->
            FileChannel.open(dstFile, StandardOpenOption.WRITE).use { outCh ->
                val err =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(ioSpec) {
                            inCh.transferTo(0L, length, outCh)
                        }
                    }
                assertTrue(
                    err.violations.any {
                        it.rule == ViolationRule.FORBID_DISK_IO && it.syscallName in FILE_TRANSFER_SYSCALLS
                    },
                    "Expected FORBID_DISK_IO on $FILE_TRANSFER_SYSCALLS for FileChannel.transferTo(file), got ${err.message}",
                )
            }
        }
    }

    private fun verifyFilesMoveListAndTruncate(
        ioSpec: IoBoundarySpec,
        tempDir: java.nio.file.Path,
        moveSrc: java.nio.file.Path,
        moveDst: java.nio.file.Path,
        dstFile: java.nio.file.Path,
    ) {
        val moveErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(ioSpec) {
                    Files.move(moveSrc, moveDst)
                }
            }
        assertTrue(
            moveErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.syscallName in RENAME_SYSCALLS },
            "Expected FORBID_DISK_IO on $RENAME_SYSCALLS for Files.move, got ${moveErr.message}",
        )

        val listErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(ioSpec) {
                    Files.list(tempDir).use { stream ->
                        assertTrue(stream.count() >= 1L)
                    }
                }
            }
        assertTrue(
            listErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.syscallName == "getdents64" },
            "Expected FORBID_DISK_IO on getdents64 for Files.list, got ${listErr.message}",
        )

        FileChannel.open(dstFile, StandardOpenOption.WRITE).use { outCh ->
            val truncErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(ioSpec) {
                        outCh.truncate(0L)
                    }
                }
            assertTrue(
                truncErr.violations.any { it.rule == ViolationRule.FORBID_DISK_IO && it.syscallName == "ftruncate" },
                "Expected FORBID_DISK_IO on ftruncate for FileChannel.truncate, got ${truncErr.message}",
            )
        }
    }

    private fun verifyNonBlockingTransferAndMove(
        nbSpec: NonBlockingSpec,
        srcFile: java.nio.file.Path,
        loopback: InetAddress,
        port: Int,
        moveSrc: java.nio.file.Path,
        moveDst: java.nio.file.Path,
        length: Long,
    ) {
        FileChannel.open(srcFile, StandardOpenOption.READ).use { inCh ->
            SocketChannel.open().use { sock ->
                sock.connect(InetSocketAddress(loopback, port))
                val transferFailure = AtomicReference<Throwable?>()
                val transferErr =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertNonBlockingThreads(nbSpec) {
                            val vt =
                                Thread.ofVirtual().name("nb-transfer-vt").start {
                                    KernelHound.enterTask().use {
                                        try {
                                            inCh.transferTo(0L, length, sock)
                                        } catch (ex: IOException) {
                                            transferFailure.set(ex)
                                        }
                                    }
                                }
                            vt.join(5_000L)
                            assertTrue(!vt.isAlive)
                        }
                    }
                assertNull(transferFailure.get())
                assertTrue(
                    transferErr.violations.any {
                        it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD && it.syscallName == "sendfile"
                    },
                    "Expected BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD on sendfile for transferTo, got ${transferErr.message}",
                )
            }
        }

        val moveFailure = AtomicReference<Throwable?>()
        val moveErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertNonBlockingThreads(nbSpec) {
                    val vt =
                        Thread.ofVirtual().name("nb-move-vt").start {
                            KernelHound.enterTask().use {
                                try {
                                    Files.move(moveSrc, moveDst)
                                } catch (ex: IOException) {
                                    moveFailure.set(ex)
                                }
                            }
                        }
                    vt.join(5_000L)
                    assertTrue(!vt.isAlive)
                }
            }
        assertNull(moveFailure.get())
        assertTrue(
            moveErr.violations.any {
                it.rule == ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD && it.syscallName in RENAME_SYSCALLS
            },
            "Expected BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD on $RENAME_SYSCALLS for Files.move, got ${moveErr.message}",
        )
    }

    private fun startSinkServer(addr: InetAddress): SinkServer {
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
                            } catch (_: IOException) {
                                break
                            }
                        Thread.ofPlatform().daemon(true).name("zc-sink-handler").start {
                            client.use { sock ->
                                val buf = ByteArray(4096)
                                val inp = sock.getInputStream()
                                while (inp.read(buf) >= 0) {
                                    // Drain zero-copy payload bytes cleanly.
                                }
                            }
                        }
                    }
                }
        return SinkServer(server, worker)
    }

    private class SinkServer(
        private val server: ServerSocket,
        private val worker: Thread,
    ) : AutoCloseable {
        val port: Int get() = server.localPort

        override fun close() {
            server.close()
            worker.join(2_000L)
        }
    }

    private companion object {
        val FILE_TRANSFER_SYSCALLS = setOf("copy_file_range", "sendfile")
        val RENAME_SYSCALLS = setOf("rename", "renameat", "renameat2")
    }
}
