@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyOptions
import dev.mazewall.enforcer.api.ProcessRedirects
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.networking.SeqpacketMessage
import dev.mazewall.landlock.SealedHelperLandlockConfig
import dev.mazewall.landlock.SubprocessLandlockComposer
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.TestFileDescriptors
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.subprocess.ChildCloseStrategy
import dev.mazewall.platform.subprocess.ElfInterpreterParser
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.subprocess.SubprocessReaper
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.seccomp.ProtectedProcessTarget
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.lang.ProcessBuilder.Redirect
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class SealedHelperPreparationAndCeilingTest {
    @AfterEach
    fun cleanupGlobalTestState() {
        SealedSpawnerHelperState.resetForTests()
        SealedSpawnerRegistry.resetForTests()
    }

    private fun minimalElf64(
        dir: Path,
        name: String = "elf-bin",
    ): Path {
        val elf = dir.resolve(name)
        val buf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F.toByte())
        buf.put('E'.code.toByte())
        buf.put('L'.code.toByte())
        buf.put('F'.code.toByte())
        buf.put(4, 2.toByte())
        buf.put(5, 1.toByte())
        buf.putLong(32, 64L)
        buf.putShort(54, 56.toShort())
        buf.putShort(56, 1.toShort())
        buf.putInt(64, 1)
        Files.write(elf, buf.array())
        return elf.toRealPath()
    }

    private fun configuredMockEngine(): Pair<MockNativeEngine, AtomicBoolean> {
        val shutdownFlag = AtomicBoolean(false)
        val wakeups = Semaphore(0)
        var nextFd = 600L
        val engine =
            object : MockNativeEngine() {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    when (nr) {
                        NativeConstants.LANDLOCK_CREATE_RULESET_NR ->
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition()
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }

                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) {
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition()
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
            }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(nextFd++) }
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(nextFd++) }
        engine.subprocess.onEpollCreate1 = { LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition() }
        engine.subprocess.onEventfd = { _, _ -> LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(nextFd++).testAcquisition() }
        engine.memory.onWrite = { _, _, count ->
            wakeups.release()
            LinuxNative.SyscallResult.Success(count)
        }
        engine.subprocess.onEpollWait = { _, _, _, _ ->
            wakeups.tryAcquire(200, TimeUnit.MILLISECONDS)
            if (shutdownFlag.get()) {
                LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        engine.subprocess.onPipe2 = { fdsOut, _ ->
            fdsOut.writeInt(0L, (nextFd++).toInt())
            fdsOut.writeInt(Int.SIZE_BYTES.toLong(), (nextFd++).toInt())
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.networking.onSocketpair = { _, _, _, sv ->
            sv.writeInt(0L, (nextFd++).toInt())
            sv.writeInt(Int.SIZE_BYTES.toLong(), (nextFd++).toInt())
            LinuxNative.SyscallResult.Success(0L)
        }
        return engine to shutdownFlag
    }

    @Test
    fun `SubprocessLandlockComposer prepareSealedHelperCeiling checks ABIs and builds union ruleset`(
        @TempDir tempDir: Path,
    ) {
        val (engine, shutdownFlag) = configuredMockEngine()
        try {
            val exec = minimalElf64(tempDir)
            val ro = Files.createDirectory(tempDir.resolve("ro"))
            val rw = Files.createDirectory(tempDir.resolve("rw"))
            val jarFile = Files.writeString(tempDir.resolve("helper.jar"), "jar")
            val tcpSpec =
                ProcessSandboxSpec(
                    command = listOf(exec.toString()),
                    workingDir = tempDir,
                    readOnlyPaths = setOf(ro),
                    readWritePaths = setOf(rw),
                    extraExecutables = emptySet(),
                    environment = emptyMap(),
                    options =
                        ProcessPolicyOptions(
                            includeSystemLibraries = true,
                            procAccess = ProcAccess.BASIC_SYSINFO,
                            networkPolicy = ProcessNetworkPolicy.AllowTcpConnect(setOf(443, 8443)),
                            degradedPolicy = ProcessDegradedPolicy.STRICT,
                        ),
                    redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, false),
                )
            val linkages = mapOf(exec to ElfInterpreterParser.parse(exec))
            val config = SealedHelperLandlockConfig(tempDir, listOf(jarFile), listOf(tcpSpec), linkages)

            assertThrows<UnsupportedKernelFeatureException> {
                SubprocessLandlockComposer.prepareSealedHelperCeiling(config, abi = 0, native = engine)
            }
            assertThrows<UnsupportedKernelFeatureException> {
                SubprocessLandlockComposer.prepareSealedHelperCeiling(config, abi = 3, native = engine)
            }

            SubprocessLandlockComposer.prepareSealedHelperCeiling(config, abi = 8, native = engine).retireAfter { ruleset ->
                assertTrue(ruleset.netRestricted)
                assertTrue(ruleset.ipcScoped)
                assertEquals(8, ruleset.abi)
            }

            val denySpec =
                tcpSpec.withCompiledRules(setOf(ro), setOf(rw), emptySet(), ProcAccess.NONE, ProcessNetworkPolicy.DenyAll)
            val denyConfig = SealedHelperLandlockConfig(tempDir, listOf(jarFile), listOf(denySpec), linkages)
            SubprocessLandlockComposer.prepareSealedHelperCeiling(denyConfig, abi = 1, native = engine).retireAfter { ruleset ->
                assertFalse(ruleset.netRestricted)
                assertFalse(ruleset.ipcScoped)
            }
        } finally {
            shutdownFlag.set(true)
        }
    }

    @Test
    fun `SealedHelperProcessPreparation verifies prerequisites builds commands prepares stdio and launches helper and child`(
        @TempDir tempDir: Path,
    ) {
        val (engine, shutdownFlag) = configuredMockEngine()
        val poller = SubprocessEpollPoller(engine, threadName = "test-helper-prep-poller")
        try {
            engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = false)
            assertThrows<UnsupportedKernelFeatureException> {
                SealedHelperProcessPreparation.verifyPrerequisites(engine, landlockAbi = 8)
            }
            engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
            assertThrows<UnsupportedKernelFeatureException> {
                SealedHelperProcessPreparation.verifyPrerequisites(engine, landlockAbi = 0)
            }
            assertEquals(
                ChildCloseStrategy.CloseRangeUnshare(4),
                SealedHelperProcessPreparation.buildCloseStrategy(engine),
            )
            engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
            assertEquals(
                ChildCloseStrategy.CloseFrom(4),
                SealedHelperProcessPreparation.buildCloseStrategy(engine),
            )

            val exec = minimalElf64(tempDir, "java-mock")
            val jar = Files.writeString(tempDir.resolve("a.jar"), "x")
            val cmd = SealedHelperProcessPreparation.buildJvmCommand(exec, listOf(jar))
            assertTrue("-Xint" in cmd && "-XX:+DisableAttachMechanism" in cmd && "--enable-native-access=ALL-UNNAMED" in cmd)

            assertThrows<UnsupportedPlatformException> {
                SealedHelperProcessPreparation.startSealedHelper(
                    SealedHelperLaunchRequest(exec, tempDir, listOf(jar), emptyList(), emptyMap()),
                    engine = engine,
                    poller = poller,
                    isLinux = false,
                )
            }

            val spec =
                ProcessSandboxSpec(
                    command = listOf(exec.toString(), "arg1"),
                    workingDir = tempDir,
                    readOnlyPaths = emptySet(),
                    readWritePaths = emptySet(),
                    extraExecutables = emptySet(),
                    environment = mapOf("PATH" to "/usr/bin"),
                    options = ProcessPolicyOptions(false, ProcAccess.NONE, ProcessNetworkPolicy.DenyAll, ProcessDegradedPolicy.STRICT),
                    redirects = ProcessRedirects(Redirect.PIPE, Redirect.PIPE, Redirect.PIPE, false),
                )
            val linkages = mapOf(exec to ElfInterpreterParser.parse(exec))
            val started =
                SealedHelperProcessPreparation.startSealedHelper(
                    SealedHelperLaunchRequest(exec, tempDir, listOf(jar), listOf(spec), linkages),
                    engine = engine,
                    poller = poller,
                    isLinux = true,
                    landlockAbi = 8,
                    arch = Arch.AMD64,
                )
            assertNotNull(started.reaper)
            started.stderrDrain.retire()
            if (started.controlSocket.isLiveForIo()) {
                started.controlSocket.close(engine.fileSystem)
            }

            // startFromSealedHelper requires SealedSpawnerHelperState sealed
            assertThrows<IllegalStateException> {
                SealedHelperProcessPreparation.startFromSealedHelper(
                    spec = spec,
                    hostTarget = ProtectedProcessTarget(100, 100),
                    helperTarget = ProtectedProcessTarget(200, 200),
                    denyChildProcessFork = true,
                    engine = engine,
                    poller = poller,
                    landlockAbi = 8,
                    arch = Arch.AMD64,
                )
            }
            SealedSpawnerHelperState.markSealed()
            val spawnedChild =
                SealedHelperProcessPreparation.startFromSealedHelper(
                    spec = spec,
                    hostTarget = ProtectedProcessTarget(100, 100),
                    helperTarget = ProtectedProcessTarget(200, 200),
                    denyChildProcessFork = true,
                    engine = engine,
                    poller = poller,
                    landlockAbi = 8,
                    arch = Arch.AMD64,
                )
            assertEquals(4242, spawnedChild.childPid)
            SubprocessLauncher.closeDescriptorsQuietly(
                engine,
                listOfNotNull(spawnedChild.parentStdinFd, spawnedChild.parentStdoutFd, spawnedChild.parentStderrFd, spawnedChild.parentProxyFd),
            )
        } finally {
            shutdownFlag.set(true)
            poller.retire()
        }
    }

    @Test
    fun `SealedSpawnerClient adopts all 5 FD types validates error codes and closes helper reaper`() {
        val (engine, shutdownFlag) = configuredMockEngine()
        val poller = SubprocessEpollPoller(engine, threadName = "test-client-fd-poller")
        val replies = ArrayBlockingQueue<SeqpacketMessage>(16)
        val transport =
            object : SealedSpawnerTransport {
                override val rawFd: Int = 900

                override fun writeRequest(payload: ByteArray) = Unit

                override fun sendReply(
                    payload: ByteArray,
                    descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
                ) = Unit

                override fun recvPacket(
                    maxPayloadBytes: Int,
                    maxFds: Int,
                    rejectAnyAncillary: Boolean,
                ): SeqpacketMessage? = replies.poll()

                override fun retire() = Unit
            }
        var nextGen = 700

        fun genericFd() = TestFileDescriptors.adopt(nextGen++, FileDescriptorRole.Generic)

        val helperReaper = SubprocessReaper.attach(engine, poller, 5150) { java.util.Optional.empty() }
        // Make reaper waitFor instant after kill by marking pidfd reaped cleanly on first waitid call
        engine.subprocess.onWaitidPidfd = { _, siginfo, _ ->
            siginfo.writeInt(dev.mazewall.ffi.Layouts.SIGINFO_T_SI_PID_OFFSET, 5150)
            siginfo.writeInt(dev.mazewall.ffi.Layouts.SIGINFO_T_SI_CODE_OFFSET, NativeConstants.CLD_EXITED)
            siginfo.writeInt(dev.mazewall.ffi.Layouts.SIGINFO_T_SI_STATUS_OFFSET, 0)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPidfdSendSignal = { _, _, _, _ ->
            helperReaper.onPidfdReadable()
            LinuxNative.SyscallResult.Success(0L)
        }
        val client = SealedSpawnerClient(engine, poller, transport, helperReaper = helperReaper)
        try {
            // Full 5-FD SpawnOk (STDIN | STDOUT | STDERR | PROXY | EXIT)
            val fullMask =
                SealedSpawnerProtocol.FD_MASK_STDIN or
                    SealedSpawnerProtocol.FD_MASK_STDOUT or
                    SealedSpawnerProtocol.FD_MASK_STDERR or
                    SealedSpawnerProtocol.FD_MASK_PROXY or
                    SealedSpawnerProtocol.FD_MASK_EXIT
            val fullFds = List(5) { genericFd() }
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.SpawnOk(1L, 999, fullMask)), fullFds))
            val proc = client.spawn("job", emptyMap())
            assertNotNull(proc.proxyChannel)
            assertEquals(999L, proc.pid())
            (proc as RemoteSandboxedProcess).use { it.shutdownCleanerForClose() }

            // Error code mappings & signal ACK/Error
            for (code in listOf(SpawnerErrorCode.CAPACITY_EXCEEDED, SpawnerErrorCode.INTEGRITY_FAILURE, SpawnerErrorCode.INVALID_STATE, SpawnerErrorCode.SPAWN_FAILED)) {
                replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Error(code, "err")), emptyList()))
                assertThrows<Throwable> { client.spawn("job", emptyMap()) }
            }
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()))
            client.sendSignal(1L, force = true)
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Error(SpawnerErrorCode.UNKNOWN_HANDLE, "bad")), emptyList()))
            assertThrows<IOException> { client.sendSignal(1L, force = false) }
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Error(SpawnerErrorCode.INVALID_STATE, "fail")), emptyList()))
            assertThrows<IOException> { client.sealCatalog(SealedSpawnerRequest.SealCatalog(1, 1, 1, null, emptyList())) }

            // Null reply -> unexpected EOF
            assertThrows<IOException> { client.spawn("job", emptyMap()) }

            // Shutdown ack on close
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()))
            client.retire()

            // Malformed FD count closes FDs, sends forced kill, throws IOException, and poisons fail-closed
            replies.clear()
            val malformedClient = SealedSpawnerClient(engine, poller, transport, helperReaper = null)
            val malformedFd = genericFd()
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.SpawnOk(2L, 998, fullMask)), listOf(malformedFd)))
            replies.put(SeqpacketMessage(SealedSpawnerProtocol.encodeResponse(SealedSpawnerResponse.Ack), emptyList()))
            assertThrows<IOException> { malformedClient.spawn("job", emptyMap()) }
            assertFalse(malformedFd.isLiveForIo())
            assertFalse(malformedClient.isOpen)
        } finally {
            shutdownFlag.set(true)
            poller.retire()
        }
    }

    @Test
    fun `SealedSpawnerRegistry bounds underflow and BoundedHelperStderrDrain truncates above 8 KiB`() {
        SealedSpawnerRegistry.resetForTests()
        assertFalse(SealedSpawnerRegistry.hasOpenChannel())
        SealedSpawnerRegistry.unregisterOpen()
        assertFalse(SealedSpawnerRegistry.hasOpenChannel())
        SealedSpawnerRegistry.registerOpen()
        assertTrue(SealedSpawnerRegistry.hasOpenChannel())
        SealedSpawnerRegistry.unregisterOpen()
        assertFalse(SealedSpawnerRegistry.hasOpenChannel())

        val realEngine = LinuxNative.snapshot()
        val poller = SubprocessEpollPoller(realEngine, threadName = "test-stderr-drain")
        try {
            val (rEnd, wEnd) =
                NativeArena.ofConfined().use { arena ->
                    realEngine.subprocess
                        .pipe2(arena.allocate(8L), NativeConstants.O_CLOEXEC or NativeConstants.O_NONBLOCK.toInt())
                        .let { res ->
                            (res as LinuxNative.SyscallResult.Success)
                            res.takeDescriptorReceipt().consume(FileDescriptorRole.Pipe) to
                                res.takeDescriptorReceipt().consume(FileDescriptorRole.Pipe)
                        }
                }
            val closedBarrier = CountDownLatch(1)
            val drain = BoundedHelperStderrDrain(realEngine, poller, rEnd) { closedBarrier.countDown() }
            val payload = ByteArray(9000) { 'A'.code.toByte() }
            NativeArena.ofConfined().use { arena ->
                val seg = arena.allocate(payload.size.toLong())
                ManagedSegment.copy(payload, 0, seg, 0L, payload.size)
                realEngine.memory.write(wEnd, seg, payload.size.toLong())
            }
            wEnd.close(realEngine.fileSystem)

            assertTrue(closedBarrier.await(5, TimeUnit.SECONDS), "Expected stderr drain to finish on pipe EOF")
            val snapped = drain.snapshot()
            assertTrue(snapped.endsWith("...[truncated]"), "Expected truncated stderr snapshot but got length=${snapped.length}")
            drain.retire()
        } finally {
            poller.retire()
        }
    }
}
