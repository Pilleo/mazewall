@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.IsolatedTestRunner
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.SigInfoSegment
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.testing.api.IoBoundarySpec
import dev.mazewall.testing.api.MazewallAssertionError
import dev.mazewall.testing.api.TestProfiler
import dev.mazewall.testing.api.ViolationRule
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
import java.nio.channels.DatagramChannel
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.time.Duration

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
                    .forbidDiskWritesOnly(true)
                    .allowFileBackedMmap(true)
                    .orphanWindow(Duration.ZERO)
                    .build()

            TestProfiler.assertIoBoundary(spec) {
                assertEquals("seed", Files.readString(src))
                Files.list(dir).use { stream -> assertEquals(1L, stream.count()) }
            }

            val writeErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(spec) { Files.writeString(src, "mut") }
                }
            assertTrue(writeErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, writeErr.message)

            val chmodErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(spec) {
                        Files.setPosixFilePermissions(src, PosixFilePermissions.fromString("rw-r-----"))
                    }
                }
            assertTrue(chmodErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, chmodErr.message)

            val linkErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(spec) { Files.createLink(hardLink, src) }
                }
            assertTrue(linkErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, linkErr.message)

            val symErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(spec) { Files.createSymbolicLink(symLink, src) }
                }
            assertTrue(symErr.violations.any { it.rule == ViolationRule.FORBID_DISK_WRITE }, symErr.message)
        } finally {
            TestProfiler.shutdown()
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
                    .forbidProcessExec(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val execErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(execSpec) {
                        invokeMissingExecve()
                    }
                }
            assertTrue(execErr.violations.any { it.rule == ViolationRule.FORBID_PROCESS_EXEC }, execErr.message)

            val leakedSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("kernel-leaked-exec-fd")
                    .forbidLeakedExecFds(true)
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
                        TestProfiler.assertIoBoundary(leakedSpec) {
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
                        TestProfiler.assertIoBoundary(leakedSpec) {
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
            TestProfiler.shutdown()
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
                        .forbidLeakedExecFds(true)
                        .inspectDescendantProcesses(enabled = inspectDescendants)
                        .orphanWindow(Duration.ZERO)
                        .build()

                // (a) ProcessBuilder("/bin/true") passes even with a host non-CLOEXEC FD open.
                TestProfiler.assertIoBoundary(leakedSpec) {
                    val proc = ProcessBuilder("/bin/true").start()
                    assertEquals(0, proc.waitFor())
                }

                // (b) Child spawning grandchild with inherited non-CLOEXEC fd=9 still fails.
                val grandchildErr =
                    assertThrows<MazewallAssertionError> {
                        TestProfiler.assertIoBoundary(leakedSpec) {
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
                    .forbidProcessExec(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val execErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(execSpec) {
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
            TestProfiler.shutdown()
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
                    .forbidUnixDomainSockets(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val unixErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(unixSpec) {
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
                    .forbidBindListen(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val bindErr =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertIoBoundary(bindSpec) {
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
                        .forbidAccept(true)
                        .orphanWindow(Duration.ZERO)
                        .build()
                val connectorError = java.util.concurrent.atomic
                    .AtomicReference<Throwable?>(null)
                val acceptErr =
                    assertThrows<MazewallAssertionError> {
                        TestProfiler.assertIoBoundary(acceptSpec) {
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
                    TestProfiler.assertIoBoundary(unixSpec) {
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
            TestProfiler.shutdown()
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
                .forbidDatagramSockets(true)
                .orphanWindow(Duration.ZERO)
                .build()
        val dgramErr =
            assertThrows<MazewallAssertionError> {
                TestProfiler.assertIoBoundary(dgramSpec) {
                    DatagramSocket(0, InetAddress.getLoopbackAddress()).use { ds ->
                        val payload = byteArrayOf(1, 2, 3)
                        ds.send(DatagramPacket(payload, payload.size, InetAddress.getLoopbackAddress(), 9999))
                    }
                }
            }
        assertTrue(dgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET }, dgramErr.message)

        val idleDgramErr =
            assertThrows<MazewallAssertionError> {
                TestProfiler.assertIoBoundary(dgramSpec) {
                    DatagramChannel.open().use { }
                }
            }
        assertTrue(
            idleDgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET && it.syscallName == "socket" },
            idleDgramErr.message,
        )

        val boundOnlyDgramErr =
            assertThrows<MazewallAssertionError> {
                TestProfiler.assertIoBoundary(dgramSpec) {
                    DatagramSocket(0, InetAddress.getLoopbackAddress()).use { }
                }
            }
        assertTrue(
            boundOnlyDgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET },
            boundOnlyDgramErr.message,
        )

        TestProfiler.assertIoBoundary(dgramSpec) {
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
                TestProfiler.assertIoBoundary(libSpec) {
                    Files.readString(fakeSo)
                }
            }
        assertTrue(libErr.violations.any { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD }, libErr.message)

        val javaHome = System.getProperty("java.home").trimEnd('/')
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        TestProfiler.assertIoBoundary(libSpec) {
            val realRpath = openatRawReadOnly(native, arch, "$javaHome/bin/../lib/libnio.so")
            assertTrue(realRpath >= 0, "Expected openat($javaHome/bin/../lib/libnio.so) to succeed, got $realRpath")
            native.raw.syscall(arch[dev.mazewall.platform.syscall.Syscall.CLOSE].toLong(), NativeArg.LongArg(realRpath.toLong()))
            val missingRpath = openatRawReadOnly(native, arch, "$javaHome/bin/../lib/libnonexistent-rpath.so.2")
            assertTrue(missingRpath < 0, "Expected ENOENT on missing RPATH probe, got fd=$missingRpath")
        }
    }

    fun negativeSockFdProbeBody() {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("kernel-negative-sockfd-probe")
                .forbidDatagramSockets(true)
                .forbidUnixDomainSockets(true)
                .forbidExternalNetwork(true)
                .forbidBindListen(true)
                .orphanWindow(Duration.ZERO)
                .build()
        try {
            TestProfiler.assertIoBoundary(spec) {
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
                    TestProfiler.assertIoBoundary(spec) {
                        DatagramChannel.open().use { }
                    }
                }
            assertTrue(
                dgramErr.violations.any { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET },
                dgramErr.message,
            )
        } finally {
            TestProfiler.shutdown()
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
}
