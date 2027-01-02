@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SigInfoSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@NeedsFreshJvm
class TestProfilerJvmEffectParityKernelTest : BaseIntegrationTest() {
    @Test
    fun `forbidDiskWritesOnly allows reads and catches write, chmod, symlink, and link`() {
        runParityIsolated("diskWritesOnlyBody")
    }

    @Test
    fun `forbidProcessExec and forbidLeakedExecFds catch execve and non-CLOEXEC fd`() {
        runParityIsolated("processExecAndLeakedFdBody")
    }

    @Test
    fun `ProcessBuilder POSIX_SPAWN jspawnhelper passes forbidLeakedExecFds while grandchild leak and forbidProcessExec still fail`() {
        runParityIsolated("processBuilderJspawnhelperBody", listOf("-Djdk.lang.Process.launchMechanism=POSIX_SPAWN"))
    }

    @Test
    fun `forbidUnixDomainSockets, forbidBindListen, forbidAccept, forbidDatagramSockets, and forbidNativeLibraryLoads enforce kernel boundaries`() {
        runParityIsolated("networkAndNativeLibBody")
    }

    @Test
    fun `negative 32-bit sockfd EBADF probe passes while DatagramChannel open still fails`() {
        runParityIsolated("negativeSockFdProbeBody")
    }

    @Test
    fun `blocking AF_UNIX fails assertNonBlockingThreads while JDK 25 virtual thread AF_UNIX passes`() {
        runParityIsolated("unixNonBlockingBody")
    }

    @Test
    fun `live io_uring ring-buffer mmap honors allowIoUring policy without false disk write violations`() {
        runParityIsolated("ioUringMmapBody")
    }

    private fun runParityIsolated(
        methodName: String,
        extraJvmArgs: List<String> = emptyList(),
    ) {
        val mergedArgs =
            buildList {
                addAll(extraJvmArgs)
                if (System.getProperty("mazewall.testing.allowBpfOnlyDaemonWithoutLandlock") == "true") {
                    add("-Dmazewall.testing.allowBpfOnlyDaemonWithoutLandlock=true")
                }
            }
        IsolatedProcessTester.runIsolatedTestWithJvmArgs(
            IsolatedTestRunner::class.java.name,
            mergedArgs,
            javaClass.name,
            methodName,
        )
    }

    fun diskWritesOnlyBody() {
        val dir = Files.createTempDirectory("mazewall-ro-effect-")
        val src = dir.resolve("seed.txt")
        val hardLink = dir.resolve("hard.txt")
        val symLink = dir.resolve("sym.txt")
        Files.writeString(src, "seed")
        try {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-disk-writes-only")
                    .diskPolicy(DiskPolicy.ReadOnly(allowFileBackedMmap = true))
                    .orphanWindow(Duration.ZERO)
                    .build()

            KernelHound.assertIoBoundary(spec) {
                assertEquals("seed", Files.readString(src))
                Files.list(dir).use { stream -> assertEquals(1L, stream.count()) }
            }

            val writeErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) { Files.writeString(src, "mut") }
                }
            assertTrue(writeErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, writeErr.message)

            val chmodErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) {
                        Files.setPosixFilePermissions(src, PosixFilePermissions.fromString("rw-r-----"))
                    }
                }
            assertTrue(chmodErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, chmodErr.message)

            val linkErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) { Files.createLink(hardLink, src) }
                }
            assertTrue(linkErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, linkErr.message)

            val symErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) { Files.createSymbolicLink(symLink, src) }
                }
            assertTrue(symErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, symErr.message)
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(symLink)
            Files.deleteIfExists(hardLink)
            Files.deleteIfExists(src)
            Files.deleteIfExists(dir)
        }
    }

    fun processExecAndLeakedFdBody() {
        try {
            val execSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-forbid-exec")
                    .descendantPolicy(DescendantPolicy.ForbidExec)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val execErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(execSpec) {
                        invokeMissingExecve()
                    }
                }
            assertTrue(execErr.violations.any { it.rule == ViolationRule.FORBID_PROCESS_EXEC }, execErr.message)

            val leakedSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-leaked-exec-fd")
                    .descendantPolicy(DescendantPolicy.InspectDescendants(forbidLeakedExecFds = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val native = LinuxNative.snapshot()
            val arch = Arch.current()
            val tempFile = Files.createTempFile("mazewall-non-cloexec-", ".tmp")
            val openedFd = openWithoutCloexec(native, arch, tempFile.toString())
            val rawFdNum = openedFd.value
            val tempFileName = tempFile.fileName.toString()
            try {
                val leakedErr =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(leakedSpec) {
                            invokeMissingExecve()
                        }
                    }
                assertTrue(
                    leakedErr.violations.any {
                        it.rule == ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC && it.detail.contains("fd=$rawFdNum")
                    },
                    leakedErr.message,
                )

                val childLeakedErr =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(leakedSpec) {
                            spawnTrueWithoutCloexecActions(native, arch)
                        }
                    }
                assertTrue(
                    childLeakedErr.violations.any {
                        it.rule == ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC &&
                            it.detail.contains("fd=$rawFdNum") &&
                            it.detail.contains(tempFileName)
                    },
                    childLeakedErr.message,
                )
            } finally {
                if (openedFd.isLiveForIo()) {
                    openedFd.close(native.fileSystem)
                }
                Files.deleteIfExists(tempFile)
            }
        } finally {
            KernelHound.shutdown()
        }
    }

    fun processBuilderJspawnhelperBody() {
        assertEquals("POSIX_SPAWN", System.getProperty("jdk.lang.Process.launchMechanism"))
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val tempFile = Files.createTempFile("mazewall-jspawn-non-cloexec-", ".tmp")
        val openedFd = openWithoutCloexec(native, arch, tempFile.toString())
        val tempPath = tempFile.toString()
        try {
            for (inspectDescendants in listOf(false, true)) {
                val leakedSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("kernel-jspawn-leaked-$inspectDescendants")
                        .descendantPolicy(DescendantPolicy.InspectDescendants(forbidLeakedExecFds = true))
                        .orphanWindow(Duration.ZERO)
                        .build()

                // (a) ProcessBuilder("/bin/true") passes even with a host non-CLOEXEC FD open.
                KernelHound.assertIoBoundary(leakedSpec) {
                    val proc = ProcessBuilder("/bin/true").start()
                    assertEquals(0, proc.waitFor())
                }

                // (b) Child spawning grandchild with inherited non-CLOEXEC fd=9 still fails.
                val grandchildErr =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(leakedSpec) {
                            val proc = ProcessBuilder("/bin/sh", "-c", "exec 9<\"\$1\"; /bin/true", "_", tempPath).start()
                            assertEquals(0, proc.waitFor())
                        }
                    }
                assertTrue(
                    grandchildErr.violations.any {
                        it.rule == ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC && it.detail.contains("fd=9")
                    },
                    "Expected fd=9 leak (inspectDescendants=$inspectDescendants), got: ${grandchildErr.message}",
                )
            }

            // (c) forbidProcessExec(true) still flags ProcessBuilder("/bin/true").
            val execSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-jspawn-forbid-exec")
                    .descendantPolicy(DescendantPolicy.ForbidExec)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val execErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(execSpec) {
                        val proc = ProcessBuilder("/bin/true").start()
                        assertEquals(0, proc.waitFor())
                    }
                }
            assertTrue(execErr.violations.any { it.rule == ViolationRule.FORBID_PROCESS_EXEC }, execErr.message)
        } finally {
            if (openedFd.isLiveForIo()) {
                openedFd.close(native.fileSystem)
            }
            Files.deleteIfExists(tempFile)
            KernelHound.shutdown()
        }
    }

    fun networkAndNativeLibBody() {
        val dir = Files.createTempDirectory("mazewall-net-lib-")
        val fakeSo = dir.resolve("libfake.so.1.2.3")
        val unixSockPath = dir.resolve("test.sock")
        Files.writeString(fakeSo, "not-an-elf")
        try {
            val unixSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-unix")
                    .networkPolicy(NetworkPolicy.Restricted(forbidUnixSockets = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val unixErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(unixSpec) {
                        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { srv ->
                            srv.bind(UnixDomainSocketAddress.of(unixSockPath))
                        }
                    }
                }
            assertTrue(unixErr.violations.any { it.rule == ViolationRule.FORBID_UNIX_DOMAIN_SOCKET }, unixErr.message)

            val bindSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-bind-listen")
                    .networkPolicy(NetworkPolicy.Restricted(forbidBindListen = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val bindErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(bindSpec) {
                        ServerSocket().use { srv ->
                            srv.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                        }
                    }
                }
            assertTrue(bindErr.violations.any { it.rule == ViolationRule.FORBID_NETWORK_BIND_LISTEN }, bindErr.message)

            ServerSocket().use { server ->
                server.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
                server.soTimeout = 5_000
                val port = server.localPort
                val acceptSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("kernel-accept")
                        .networkPolicy(NetworkPolicy.Restricted(forbidAccept = true))
                        .orphanWindow(Duration.ZERO)
                        .build()
                val connectorError = java.util.concurrent.atomic
                    .AtomicReference<Throwable?>(null)
                val acceptErr =
                    assertThrows<MazewallAssertionError> {
                        KernelHound.assertIoBoundary(acceptSpec) {
                            val connector =
                                Thread.ofPlatform().daemon(true).start {
                                    try {
                                        Socket(InetAddress.getLoopbackAddress(), port).use { }
                                    } catch (ex: Throwable) {
                                        connectorError.set(ex)
                                    }
                                }
                            server.accept().use { }
                            connector.join(5_000L)
                        }
                    }
                connectorError.get()?.let { throw it }
                assertTrue(acceptErr.violations.any { it.rule == ViolationRule.FORBID_NETWORK_ACCEPT }, acceptErr.message)
            }

            verifyDatagramAndNativeLibRules(fakeSo)

            // Confirm Unix client connect outside dbUnixPrefixes also triggers.
            val unixClientErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(unixSpec) {
                        SocketChannel.open(StandardProtocolFamily.UNIX).use { ch ->
                            try {
                                ch.connect(UnixDomainSocketAddress.of(unixSockPath))
                            } catch (_: java.io.IOException) {
                                // Expected connect failure on closed/absent peer.
                            }
                        }
                    }
                }
            assertTrue(unixClientErr.violations.any { it.rule == ViolationRule.FORBID_UNIX_DOMAIN_SOCKET }, unixClientErr.message)
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(unixSockPath)
            Files.deleteIfExists(fakeSo)
            Files.deleteIfExists(dir)
        }
    }

    private fun verifyDatagramAndNativeLibRules(fakeSo: java.nio.file.Path) {
        val dgramSpec =
            IoBoundarySpec
                .builder()
                .scopeName("kernel-dgram")
                .networkPolicy(NetworkPolicy.Restricted(forbidDatagrams = true))
                .orphanWindow(Duration.ZERO)
                .build()
        val dgramErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(dgramSpec) {
                    DatagramSocket(0, InetAddress.getLoopbackAddress()).use { ds ->
                        val payload = byteArrayOf(1, 2, 3)
                        ds.send(DatagramPacket(payload, payload.size, InetAddress.getLoopbackAddress(), 9999))
                    }
                }
            }
        assertTrue(dgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET }, dgramErr.message)

        val idleDgramErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(dgramSpec) {
                    DatagramChannel.open().use { }
                }
            }
        assertTrue(
            idleDgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET && it.syscallName == "socket" },
            idleDgramErr.message,
        )

        val boundOnlyDgramErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(dgramSpec) {
                    DatagramSocket(0, InetAddress.getLoopbackAddress()).use { }
                }
            }
        assertTrue(
            boundOnlyDgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET },
            boundOnlyDgramErr.message,
        )

        KernelHound.assertIoBoundary(dgramSpec) {
            SocketChannel.open().use { }
        }

        val libSpec =
            IoBoundarySpec
                .builder()
                .scopeName("kernel-native-lib")
                .forbidNativeLibraryLoads(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val libErr =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(libSpec) {
                    Files.readString(fakeSo)
                }
            }
        assertTrue(libErr.violations.any { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD }, libErr.message)

        val javaHome = System.getProperty("java.home").trimEnd('/')
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        KernelHound.assertIoBoundary(libSpec) {
            val realRpath = openatRawReadOnly(native, arch, "$javaHome/bin/../lib/libnio.so")
            assertTrue(realRpath >= 0, "Expected openat($javaHome/bin/../lib/libnio.so) to succeed, got $realRpath")
            native.raw.syscall(arch[Syscall.CLOSE].toLong(), NativeArg.LongArg(realRpath.toLong()))
            val missingRpath = openatRawReadOnly(native, arch, "$javaHome/bin/../lib/libnonexistent-rpath.so.2")
            assertTrue(missingRpath < 0, "Expected ENOENT on missing RPATH probe, got fd=$missingRpath")
        }

        val tmpExec = Files.createTempFile("mazewall-exec-mmap-", ".tmp")
        Files.write(tmpExec, ByteArray(PAGE_BYTES.toInt()))
        val tmpExecFd = openatRawReadOnly(native, arch, tmpExec.toString())
        assertTrue(tmpExecFd >= 0, "Expected temp file open to succeed, got $tmpExecFd")
        try {
            val mmapErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(libSpec) {
                        val mapped =
                            native.raw.syscall(
                                arch[Syscall.MMAP].toLong(),
                                NativeArg.LongArg(0L),
                                NativeArg.LongArg(PAGE_BYTES),
                                NativeArg.LongArg((PROT_READ or PROT_EXEC).toLong()),
                                NativeArg.LongArg(MAP_PRIVATE.toLong()),
                                NativeArg.LongArg(tmpExecFd.toLong()),
                                NativeArg.LongArg(0L),
                            )
                        if (mapped is LinuxNative.SyscallResult.Success) {
                            native.raw.syscall(
                                arch[Syscall.MUNMAP].toLong(),
                                NativeArg.LongArg(mapped.value),
                                NativeArg.LongArg(PAGE_BYTES),
                            )
                        }
                    }
                }
            assertTrue(
                mmapErr.violations.any { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD && it.syscallName == "mmap" },
                mmapErr.message,
            )

            KernelHound.assertIoBoundary(libSpec) {
                val anon =
                    native.raw.syscall(
                        arch[Syscall.MMAP].toLong(),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(PAGE_BYTES),
                        NativeArg.LongArg((PROT_READ or PROT_EXEC).toLong()),
                        NativeArg.LongArg((MAP_PRIVATE or MAP_ANONYMOUS).toLong()),
                        NativeArg.LongArg(-1L),
                        NativeArg.LongArg(0L),
                    )
                if (anon is LinuxNative.SyscallResult.Success) {
                    native.raw.syscall(
                        arch[Syscall.MUNMAP].toLong(),
                        NativeArg.LongArg(anon.value),
                        NativeArg.LongArg(PAGE_BYTES),
                    )
                }
            }
        } finally {
            native.raw.syscall(arch[Syscall.CLOSE].toLong(), NativeArg.LongArg(tmpExecFd.toLong()))
            Files.deleteIfExists(tmpExec)
        }
    }

    fun negativeSockFdProbeBody() {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("kernel-negative-sockfd-probe")
                .networkPolicy(NetworkPolicy.Restricted(forbidDatagrams = true, forbidUnixSockets = true, forbidExternalTcp = true, forbidBindListen = true))
                .orphanWindow(Duration.ZERO)
                .build()
        try {
            KernelHound.assertIoBoundary(spec) {
                val signExtendedRes =
                    native.raw.syscall(
                        arch[dev.mazewall.platform.syscall.Syscall.SENDMMSG].toLong(),
                        NativeArg.LongArg(-1L),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                    )
                assertTrue(
                    signExtendedRes is LinuxNative.SyscallResult.Error &&
                        signExtendedRes.errno == NativeConstants.EBADF &&
                        signExtendedRes.rawValue == -1L,
                    "Expected -1 / EBADF from sendmmsg(-1, NULL, 0, 0), got: $signExtendedRes",
                )
                val zeroExtendedRes =
                    native.raw.syscall(
                        arch[dev.mazewall.platform.syscall.Syscall.SENDMMSG].toLong(),
                        NativeArg.LongArg(0x0000_0000_FFFF_FFFFL),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(0L),
                    )
                assertTrue(
                    zeroExtendedRes is LinuxNative.SyscallResult.Error &&
                        zeroExtendedRes.errno == NativeConstants.EBADF &&
                        zeroExtendedRes.rawValue == -1L,
                    "Expected -1 / EBADF from sendmmsg(0xFFFFFFFF, NULL, 0, 0), got: $zeroExtendedRes",
                )
            }

            val dgramErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(spec) {
                        DatagramChannel.open().use { }
                    }
                }
            assertTrue(
                dgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET },
                dgramErr.message,
            )
        } finally {
            KernelHound.shutdown()
        }
    }

    fun unixNonBlockingBody() {
        val dir = Files.createTempDirectory("mazewall-unix-nb-")
        val sockPath = dir.resolve("echo.sock")
        val ready = CountDownLatch(1)
        val serverErr = AtomicReference<Throwable?>(null)
        val server =
            Thread.ofPlatform().name("unix-echo-srv").daemon(true).start {
                try {
                    ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { srv ->
                        srv.bind(UnixDomainSocketAddress.of(sockPath))
                        ready.countDown()
                        repeat(2) {
                            srv.accept().use { ch ->
                                val buf = ByteBuffer.allocate(1)
                                if (ch.read(buf) > 0) {
                                    buf.flip()
                                    ch.write(buf)
                                }
                            }
                        }
                    }
                } catch (ex: Throwable) {
                    serverErr.set(ex)
                    ready.countDown()
                }
            }
        try {
            assertTrue(ready.await(5L, TimeUnit.SECONDS))
            val blockingSpec =
                NonBlockingSpec
                    .builder()
                    .scopeName("kernel-unix-nb-blocking")
                    .threadNamePattern("^nb-unix-block-1$")
                    .includeUnboundMatchingThreads(true)
                    .build()
            val workerErr = AtomicReference<Throwable?>(null)
            val blockingErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertNonBlockingThreads(blockingSpec) {
                        val t =
                            Thread.ofPlatform().name("nb-unix-block-1").start {
                                try {
                                    echoOneUnixByte(sockPath, 0x2A.toByte())
                                } catch (ex: Throwable) {
                                    workerErr.set(ex)
                                }
                            }
                        t.join(5_000L)
                    }
                }
            workerErr.get()?.let { throw it }
            assertTrue(
                blockingErr.violations.any { it.rule == ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD },
                blockingErr.message,
            )

            KernelHound.resetToIdle()
            val vtSpec =
                NonBlockingSpec
                    .builder()
                    .scopeName("kernel-unix-nb-vt")
                    .threadNamePattern("^(vt-unix-nb|ForkJoinPool-\\d+-worker-\\d+)$")
                    .includeUnboundMatchingThreads(true)
                    .build()
            val vtErr = AtomicReference<Throwable?>(null)
            KernelHound.assertNonBlockingThreads(vtSpec) {
                val vt =
                    Thread.ofVirtual().name("vt-unix-nb").start {
                        try {
                            echoOneUnixByte(sockPath, 0x55.toByte())
                        } catch (ex: Throwable) {
                            vtErr.set(ex)
                        }
                    }
                vt.join(5_000L)
            }
            vtErr.get()?.let { throw it }
            server.join(5_000L)
            serverErr.get()?.let { throw it }
        } finally {
            KernelHound.shutdown()
            Files.deleteIfExists(sockPath)
            Files.deleteIfExists(dir)
        }
    }

    fun ioUringMmapBody() {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        try {
            val supported = probeIoUringSupported(native, arch)
            if (!supported) return

            val denySpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-iouring-mmap-deny")
                    .allowIoUring(false)
                    .diskPolicy(DiskPolicy.ReadOnly())
                    .orphanWindow(Duration.ZERO)
                    .build()
            val denyErr =
                assertThrows<MazewallAssertionError> {
                    KernelHound.assertIoBoundary(denySpec) {
                        setupAndMmapIoUringRing(native, arch)
                    }
                }
            assertTrue(
                denyErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_IO_URING_BYPASS },
                denyErr.message,
            )
            assertTrue(
                denyErr.violations.any { it.rule == ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP },
                denyErr.message,
            )

            KernelHound.resetToIdle()
            val allowSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-iouring-mmap-allow")
                    .allowIoUring(true)
                    .diskPolicy(DiskPolicy.ReadOnly())
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(allowSpec) {
                setupAndMmapIoUringRing(native, arch)
            }
        } finally {
            KernelHound.shutdown()
        }
    }

    private fun echoOneUnixByte(
        sockPath: java.nio.file.Path,
        value: Byte,
    ) {
        SocketChannel.open(UnixDomainSocketAddress.of(sockPath)).use { ch ->
            val out = ByteBuffer.wrap(byteArrayOf(value))
            ch.write(out)
            val reply = ByteBuffer.allocate(1)
            assertEquals(1, ch.read(reply))
            reply.flip()
            assertEquals(value, reply.get())
        }
    }

    private fun probeIoUringSupported(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val params = arena.allocate(IO_URING_PARAMS_BYTES, Long.SIZE_BYTES.toLong())
            when (
                val res =
                    native.raw.syscall(
                        arch[Syscall.IO_URING_SETUP].toLong(),
                        NativeArg.LongArg(2L),
                        NativeArg.LongArg(params.address()),
                    )
            ) {
                is LinuxNative.SyscallResult.Success -> {
                    native.raw.syscall(arch[Syscall.CLOSE].toLong(), NativeArg.LongArg(res.value))
                    true
                }
                is LinuxNative.SyscallResult.Error ->
                    if (res.errno == NativeConstants.ENOSYS || res.errno == NativeConstants.EPERM || res.errno == NativeConstants.EACCES) {
                        false
                    } else {
                        error("Unexpected io_uring_setup failure: errno=${res.errno}")
                    }
            }
        }

    private fun setupAndMmapIoUringRing(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
    ) {
        NativeArena.ofConfined().use { arena ->
            val params = arena.allocate(IO_URING_PARAMS_BYTES, Long.SIZE_BYTES.toLong())
            val setupRes =
                native.raw.syscall(
                    arch[Syscall.IO_URING_SETUP].toLong(),
                    NativeArg.LongArg(2L),
                    NativeArg.LongArg(params.address()),
                )
            check(setupRes is LinuxNative.SyscallResult.Success) { "io_uring_setup failed: $setupRes" }
            val ringFd = setupRes.value
            try {
                val mmapRes =
                    native.raw.syscall(
                        arch[Syscall.MMAP].toLong(),
                        NativeArg.LongArg(0L),
                        NativeArg.LongArg(PAGE_BYTES),
                        NativeArg.LongArg((PROT_READ or PROT_WRITE).toLong()),
                        NativeArg.LongArg(MAP_SHARED.toLong()),
                        NativeArg.LongArg(ringFd),
                        NativeArg.LongArg(0L),
                    )
                check(mmapRes is LinuxNative.SyscallResult.Success) { "io_uring mmap failed: $mmapRes" }
                native.raw.syscall(
                    arch[Syscall.MUNMAP].toLong(),
                    NativeArg.LongArg(mmapRes.value),
                    NativeArg.LongArg(PAGE_BYTES),
                )
            } finally {
                native.raw.syscall(arch[Syscall.CLOSE].toLong(), NativeArg.LongArg(ringFd))
            }
        }
    }

    private fun invokeMissingExecve() {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        NativeArena.ofConfined().use { arena ->
            val pathBytes = "/nonexistent/mazewall-exec-probe\u0000".toByteArray(StandardCharsets.UTF_8)
            val pathSeg = arena.allocate(pathBytes.size.toLong()).also { ManagedSegment.copy(pathBytes, 0, it, 0L, pathBytes.size) }
            val res =
                native.raw.syscall(
                    arch[dev.mazewall.platform.syscall.Syscall.EXECVE].toLong(),
                    NativeArg.LongArg(pathSeg.address()),
                    NativeArg.LongArg(0L),
                    NativeArg.LongArg(0L),
                )
            assertTrue(res is LinuxNative.SyscallResult.Error)
        }
    }

    private fun openatRawReadOnly(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
        path: String,
    ): Int =
        NativeArena.ofConfined().use { arena ->
            val pathBytes = "$path\u0000".toByteArray(StandardCharsets.UTF_8)
            val pathSeg = arena.allocate(pathBytes.size.toLong()).also { ManagedSegment.copy(pathBytes, 0, it, 0L, pathBytes.size) }
            when (
                val res =
                    native.raw.syscall(
                        arch[dev.mazewall.platform.syscall.Syscall.OPENAT].toLong(),
                        NativeArg.LongArg(-100L),
                        NativeArg.LongArg(pathSeg.address()),
                        NativeArg.LongArg((NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC).toLong()),
                        NativeArg.LongArg(0L),
                    )
            ) {
                is LinuxNative.SyscallResult.Success -> res.value.toInt()
                is LinuxNative.SyscallResult.Error -> -res.errno
            }
        }

    private fun openWithoutCloexec(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
        path: String,
    ): FileDescriptor<dev.mazewall.platform.fd.FileDescriptorRole.Generic, dev.mazewall.platform.fd.FdState.Open, dev.mazewall.platform.fd.FdOwnership.Owned> =
        NativeArena.ofConfined().use { arena ->
            val pathBytes = "$path\u0000".toByteArray(StandardCharsets.UTF_8)
            val pathSeg = arena.allocate(pathBytes.size.toLong()).also { ManagedSegment.copy(pathBytes, 0, it, 0L, pathBytes.size) }
            native.raw
                .syscall(
                    arch[dev.mazewall.platform.syscall.Syscall.OPENAT].toLong(),
                    NativeArg.LongArg(-100L),
                    NativeArg.LongArg(pathSeg.address()),
                    NativeArg.LongArg(NativeConstants.O_RDONLY.toLong()),
                    NativeArg.LongArg(0L),
                ).getFdOrThrow("openat(non-cloexec)", dev.mazewall.platform.fd.FileDescriptorRole.Generic)
        }

    private fun spawnTrueWithoutCloexecActions(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
    ) {
        NativeArena.ofConfined().use { arena ->
            val pidOut = arena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
            val pathSeg = arena.allocateFrom("/bin/true")
            val argvPtrs = arena.allocatePointerArray(listOf(pathSeg))
            val envpPtrs = arena.allocatePointerArray(emptyList())
            val spawnRes =
                native.subprocess.posixSpawn(
                    pidOut = pidOut,
                    executablePath = pathSeg,
                    fileActions = ManagedSegment.NULL,
                    attrp = ManagedSegment.NULL,
                    argv = argvPtrs,
                    envp = envpPtrs,
                )
            val childPid =
                when (spawnRes) {
                    is LinuxNative.SyscallResult.Success -> pidOut.readInt(0L)
                    is LinuxNative.SyscallResult.Error ->
                        error("posix_spawn(/bin/true) failed with errno=${spawnRes.errno}")
                }
            reapChildPid(native, arch, arena, childPid)
        }
    }

    private fun reapChildPid(
        native: dev.mazewall.platform.engine.NativeEngine,
        arch: Arch,
        arena: NativeArena,
        childPid: Int,
    ) {
        val pidfd =
            native.raw
                .syscall(
                    arch[dev.mazewall.platform.syscall.Syscall.PIDFD_OPEN].toLong(),
                    NativeArg.LongArg(childPid.toLong()),
                    NativeArg.LongArg(0L),
                ).getFdOrThrow("pidfd_open($childPid)", dev.mazewall.platform.fd.FileDescriptorRole.Pid)
        try {
            val siginfo = SigInfoSegment.allocate(arena)
            while (true) {
                when (val res = native.subprocess.waitidPidfd(pidfd, siginfo.managed, NativeConstants.WEXITED)) {
                    is LinuxNative.SyscallResult.Success -> return
                    is LinuxNative.SyscallResult.Error -> {
                        if (res.errno == NativeConstants.EINTR) continue
                        error("waitid(P_PIDFD, pid=$childPid) failed with errno=${res.errno}")
                    }
                }
            }
        } finally {
            if (pidfd.isLiveForIo()) {
                pidfd.close(native.fileSystem)
            }
        }
    }

    private companion object {
        private const val PAGE_BYTES = 4096L
        private const val IO_URING_PARAMS_BYTES = 120L
        private const val MAP_SHARED = 0x1
        private const val MAP_PRIVATE = 0x2
        private const val MAP_ANONYMOUS = 0x20
        private const val PROT_READ = 0x1
        private const val PROT_WRITE = 0x2
        private const val PROT_EXEC = 0x4
    }
}
