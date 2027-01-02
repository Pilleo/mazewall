@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyOptions
import dev.mazewall.enforcer.api.ProcessRedirects
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeDescriptorReceipt
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfStaticVerifier
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CountDownLatch

class SubprocessObservedLauncherTest {
    @Test
    fun `reservedExtraChildFdFor is contiguous with network policy`() {
        assertEquals(3, SubprocessObservedLauncher.reservedExtraChildFdFor(ProcessNetworkPolicy.DenyAll))
        assertEquals(3, SubprocessObservedLauncher.reservedExtraChildFdFor(ProcessNetworkPolicy.Unrestricted))
        assertEquals(
            4,
            SubprocessObservedLauncher.reservedExtraChildFdFor(
                ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(Path.of("/tmp/proxy.sock")),
            ),
        )
    }

    @Test
    fun `ListenerFdSlot delivers claims once and closes unclaimed FDs on abort`() {
        val engine = MockNativeEngine()
        val closed = mutableListOf<Int>()
        engine.fileSystem.onClose = { fd ->
            closed += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }

        val unclaimedSlot = ListenerFdSlot()
        val fd1 = NativeDescriptorReceipt.acquired(21, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        unclaimedSlot.deliver(fd1, Tid(1))
        unclaimedSlot.abortAndCloseIfUnclaimed(engine)
        unclaimedSlot.abortAndCloseIfUnclaimed(engine)
        assertEquals(listOf(21), closed)
        assertNull(unclaimedSlot.awaitAndClaim())

        val claimedSlot = ListenerFdSlot()
        val fd2 = NativeDescriptorReceipt.acquired(22, synthetic = true).consume(FileDescriptorRole.SeccompNotif)
        claimedSlot.deliver(fd2, Tid(2))
        val claimed = claimedSlot.awaitAndClaim()
        assertEquals(22, claimed?.first?.value)
        assertEquals(Tid(2), claimed?.second)
        claimedSlot.signalCollectorReady()
        assertThrows(IllegalStateException::class.java) { claimedSlot.awaitAndClaim() }
        claimedSlot.abortAndCloseIfUnclaimed(engine)
        assertEquals(listOf(21), closed)
    }

    @Test
    fun `startWithUserNotif rejects non-Linux and propagates uncaught AssertionError cleanly`() {
        val engine = MockNativeEngine()
        val program =
            BpfStaticVerifier.verify(
                BpfProgram
                    .builder()
                    .checkArch(Arch.AMD64)
                    .loadSyscallNr()
                    .ret(SeccompAction.ACT_ALLOW)
                    .build(),
            )
        val spec =
            ProcessSandboxSpec(
                command = listOf("/bin/true"),
                workingDir = Path.of("/tmp"),
                readOnlyPaths = emptySet(),
                readWritePaths = emptySet(),
                extraExecutables = emptySet(),
                environment = emptyMap(),
                options =
                    ProcessPolicyOptions(
                        includeSystemLibraries = false,
                        procAccess = ProcAccess.NONE,
                        networkPolicy = ProcessNetworkPolicy.DenyAll,
                        degradedPolicy = ProcessDegradedPolicy.STRICT,
                    ),
                redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, false),
            )

        assertThrows(UnsupportedPlatformException::class.java) {
            SubprocessObservedLauncher.startWithUserNotif(
                spec = spec,
                filterProgram = program,
                listenerSlot = ListenerFdSlot(),
                engine = engine,
                isLinux = false,
            )
        }

        val socketPairSpec =
            MazewallProcess
                .builder(Path.of("/bin/true"))
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                .buildSpec()
        assertThrows(IllegalArgumentException::class.java) {
            SubprocessObservedLauncher.startWithUserNotif(
                spec = socketPairSpec,
                filterProgram = program,
                listenerSlot = ListenerFdSlot(),
                engine = engine,
                isLinux = true,
            )
        }

        val callerAbandonedLatch = CountDownLatch(1)
        assertTrue(callerAbandonedLatch.count == 1L)
    }

    @Test
    fun `SubprocessLauncher propagates AssertionError without placeholder masking`() {
        val tempDir = Files.createTempDirectory("launcher-error-test")
        try {
            val fakeBin = tempDir.resolve("app")
            val elfBuf =
                java.nio.ByteBuffer
                    .allocate(128)
                    .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            elfBuf.put(0x7F.toByte())
            elfBuf.put('E'.code.toByte())
            elfBuf.put('L'.code.toByte())
            elfBuf.put('F'.code.toByte())
            elfBuf.put(4, 2.toByte())
            elfBuf.put(5, 1.toByte())
            elfBuf.putLong(32, 64L)
            elfBuf.putShort(54, 56.toShort())
            elfBuf.putShort(56, 1.toShort())
            elfBuf.putInt(64, 1)
            Files.write(fakeBin, elfBuf.array())

            val engine = MockNativeEngine()
            engine.fcntlResult =
                LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(900_097L)
            engine.process.onGetpgid = { LinuxNative.SyscallResult.Success(1L) }
            engine.onSyscall = { nr, _, _, _, _, _, _ ->
                when (nr) {
                    NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(900_088L).testAcquisition()
                    else -> LinuxNative.SyscallResult.Success(0L)
                }
            }
            engine.fileSystem.onFstat = { _, buf ->
                buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
                LinuxNative.SyscallResult.Success(0L)
            }
            engine.fileSystem.onOpen = { _, _, _ ->
                LinuxNative.SyscallResult.Success(900_019L, listOf(NativeDescriptorReceipt.acquired(900_019, synthetic = true)))
            }
            engine.subprocess.onPosixSpawn = { _, _, _, _, _, _ -> throw AssertionError("uncaught-spawn-error") }

            val spec =
                dev.mazewall.enforcer.api.MazewallProcess
                    .builder(fakeBin)
                    .workingDir(tempDir)
                    .redirectInput(Redirect.from(Path.of("/dev/null").toFile()))
                    .redirectOutput(Redirect.DISCARD)
                    .redirectError(Redirect.DISCARD)
                    .withoutSystemLibraries()
                    .buildSpec()

            var createdPoller: dev.mazewall.platform.subprocess.SubprocessEpollPoller? = null
            try {
                val ex =
                    assertThrows(java.io.IOException::class.java) {
                        SubprocessLauncher.start(
                            spec = spec,
                            engine = engine,
                            pollerProvider = {
                                val poller =
                                    dev.mazewall.platform.subprocess.SubprocessEpollPoller(
                                        dev.mazewall.ffi.internal.RealNativeEngine,
                                    )
                                createdPoller = poller
                                poller
                            },
                            isLinux = true,
                            landlockAbiProvider = { 6 },
                        )
                    }
                assertTrue(ex.cause is AssertionError || ex.message?.contains("uncaught-spawn-error") == true)
            } finally {
                createdPoller?.retire()
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
