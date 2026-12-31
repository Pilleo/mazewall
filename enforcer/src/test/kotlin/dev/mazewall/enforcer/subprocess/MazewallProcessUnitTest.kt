@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.SpawnCapabilities
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.platform.lifecycle.testAcquisition
import dev.mazewall.platform.subprocess.SubprocessEpollPoller
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.lang.ProcessBuilder.Redirect
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

internal class MazewallProcessUnitTest {
    @AfterEach
    fun resetState() {
        ContainmentStateRegistry.processState = ContainerState()
        ContainmentStateRegistry.threadState = ContainerState()
    }

    private fun minimalElf64(tempDir: Path): Path {
        val elf = tempDir.resolve("dummy-elf")
        val buf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F.toByte())
        buf.put('E'.code.toByte())
        buf.put('L'.code.toByte())
        buf.put('F'.code.toByte())
        buf.put(4, 2.toByte()) // ELFCLASS64
        buf.put(5, 1.toByte()) // ELFDATA2LSB
        buf.putLong(32, 64L) // e_phoff
        buf.putShort(54, 56.toShort()) // e_phentsize
        buf.putShort(56, 1.toShort()) // e_phnum
        buf.putInt(64, 1) // PT_LOAD (static)
        Files.write(elf, buf.array())
        return elf
    }

    private fun configuredMockEngine(): MockNativeEngine {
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
                            LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(88L).testAcquisition()
                        else -> super.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }

                override fun fcntl(
                    fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                    cmd: Int,
                    arg: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    if (cmd == NativeConstants.F_DUPFD || cmd == NativeConstants.F_DUPFD_CLOEXEC) {
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(97L).testAcquisition()
                    } else {
                        LinuxNative.SyscallResult.Success(0L)
                    }
            }
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(95L) }
        engine.fileSystem.onFstat = { _, buf ->
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, dev.mazewall.ffi.NativeConstants.S_IFREG)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(96L) }
        return engine
    }

    @Test
    fun `Builder validates NUL bytes, paths, env keys, ports, and redacts env in toString`(
        @TempDir tempDir: Path,
    ) {
        val exec = minimalElf64(tempDir)
        val ro = Files.createDirectory(tempDir.resolve("ro"))
        val rw = Files.createDirectory(tempDir.resolve("rw"))

        assertThrows<IllegalArgumentException> { MazewallProcess.builder(Path.of("relative/bin")) }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec, "bad\u0000arg") }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).workingDir(Path.of("rel")) }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).allowReadOnly(Path.of("rel")) }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).allowReadWrite(Path.of("rel")) }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).allowExecutable(Path.of("rel")) }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).env("", "v") }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).env("A=B", "v") }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).env("A", "val\u0000") }
        assertThrows<IllegalArgumentException> { MazewallProcess.builder(exec).passThroughEnv("BAD=KEY") }
        assertThrows<IllegalArgumentException> { ProcessNetworkPolicy.AllowTcpConnect(emptySet()) }
        assertThrows<IllegalArgumentException> { ProcessNetworkPolicy.AllowTcpConnect(setOf(0)) }
        assertThrows<IllegalArgumentException> { ProcessNetworkPolicy.AllowTcpConnect(setOf(65536)) }

        assertEquals(ProcessNetworkPolicy.DenyAll, ProcessNetworkPolicy.denyAll())
        assertEquals(ProcessNetworkPolicy.Unrestricted, ProcessNetworkPolicy.unrestricted())
        assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)), ProcessNetworkPolicy.allowTcpConnect(setOf(443)))
        assertEquals(ProcessNetworkPolicy.PreConnectedProxy.SocketPair, ProcessNetworkPolicy.preConnectedSocketPair())
        assertEquals(
            ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(Path.of("/tmp/proxy.sock")),
            ProcessNetworkPolicy.preConnectedUnixSocket(Path.of("/tmp/proxy.sock")),
        )
        assertThrows<IllegalArgumentException> { ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(Path.of("relative.sock")) }
        assertThrows<IllegalArgumentException> { ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(Path.of("/tmp/bad\u0000.sock")) }

        val builder =
            MazewallProcess
                .builder(exec, listOf("--flag", "1"))
                .workingDir(tempDir)
                .allowReadOnly(ro)
                .allowReadWrite(rw)
                .allowExecutable(exec)
                .withoutSystemLibraries()
                .procAccess(ProcAccess.BASIC_SYSINFO)
                .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(443)))
                .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                .env("API_SECRET", "super-secret-value")
                .env("LANG", "en_US.UTF-8")
                .passThroughEnv("CUSTOM_HOST_VAR", "MISSING_HOST_VAR")
                .redirectErrorStream(true)

        val spec = builder.buildSpecWithHostEnv(mapOf("CUSTOM_HOST_VAR" to "passed"), tempDir)
        assertEquals("super-secret-value", spec.environment["API_SECRET"])
        assertEquals("passed", spec.environment["CUSTOM_HOST_VAR"])
        assertFalse(spec.environment.containsKey("MISSING_HOST_VAR"))
        assertEquals(rw.toString(), spec.environment["HOME"])
        assertEquals(rw.toString(), spec.environment["TMPDIR"])
        assertEquals("en_US.UTF-8", spec.environment["LANG"])
        assertFalse(spec.toString().contains("super-secret-value"))
        assertTrue(spec.toString().contains("API_SECRET"))
        assertEquals(spec, builder.buildSpecWithHostEnv(mapOf("CUSTOM_HOST_VAR" to "passed"), tempDir))
        assertEquals(spec.hashCode(), builder.buildSpecWithHostEnv(mapOf("CUSTOM_HOST_VAR" to "passed"), tempDir).hashCode())
        assertNotEquals(spec, MazewallProcess.builder(exec).buildSpecWithHostEnv(emptyMap(), tempDir))
    }

    @Test
    fun `SubprocessLauncher rejects non-Linux, missing spawn capabilities, Tier 1 NO_EXEC, and shebangs`(
        @TempDir tempDir: Path,
    ) {
        val exec = minimalElf64(tempDir)
        val engine = configuredMockEngine()
        val executor = Executors.newSingleThreadExecutor()
        try {
            SubprocessEpollPoller(engine, executor).retireAfter { poller ->
                val spec = MazewallProcess.builder(exec).degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX).buildSpecWithHostEnv(emptyMap(), tempDir)
                assertThrows<UnsupportedPlatformException> {
                    SubprocessLauncher.start(spec, engine, { poller }, isLinux = false, { 6 }, Arch.current(), 1000)
                }

                engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = true)
                assertThrows<UnsupportedKernelFeatureException> {
                    SubprocessLauncher.start(spec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 1000)
                }

                engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
                val strictSpec = MazewallProcess.builder(exec).degradedPolicy(ProcessDegradedPolicy.STRICT).buildSpecWithHostEnv(emptyMap(), tempDir)
                assertTrue(SubprocessLauncher.verifySpawnCapabilities(engine, strictSpec.degradedPolicy), "STRICT must fall back to CloseRangeUnshare when addclosefrom_np is absent")

                engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
                val shebang = tempDir.resolve("script.sh")
                Files.writeString(shebang, "#!/bin/sh\necho hi\n")
                val shebangSpec = MazewallProcess.builder(shebang).buildSpecWithHostEnv(emptyMap(), tempDir)
                assertThrows<IllegalArgumentException> {
                    SubprocessLauncher.start(shebangSpec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 1000)
                }

                ContainmentStateRegistry.processState =
                    ContainerState(
                        filterDepth = 1,
                        syscallActions = mapOf(Syscall.EXECVE to SeccompAction.ACT_ERRNO()),
                    )
                assertThrows<dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException> {
                    SubprocessLauncher.start(strictSpec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 1000)
                }
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun `SubprocessLauncher orchestrates redirects, fallback close scan, and timeout kill via MockNativeEngine`(
        @TempDir tempDir: Path,
    ) {
        val exec = minimalElf64(tempDir)
        val inFile = Files.writeString(tempDir.resolve("in.txt"), "input")
        val outFile = tempDir.resolve("out.txt")
        val errFile = tempDir.resolve("err.txt")
        val engine = configuredMockEngine()
        var recordedCloses: IntArray = intArrayOf()
        val closedAddFds = mutableListOf<Int>()
        engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
        engine.subprocess.onPosixSpawnFileActionsAddClose = { _, fd ->
            closedAddFds.add(fd)
            LinuxNative.SyscallResult.Success(0L)
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            SubprocessEpollPoller(engine, executor).retireAfter { poller ->
                val procFdDir = Files.createDirectory(tempDir.resolve("procfd"))
                Files.createFile(procFdDir.resolve("0"))
                Files.createFile(procFdDir.resolve("55"))
                Files.createFile(procFdDir.resolve("77"))

                val spec =
                    MazewallProcess
                        .builder(exec)
                        .workingDir(tempDir)
                        .withoutSystemLibraries()
                        .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                        .redirectInput(Redirect.from(inFile.toFile()))
                        .redirectOutput(Redirect.to(outFile.toFile()))
                        .redirectError(Redirect.appendTo(errFile.toFile()))
                        .buildSpecWithHostEnv(emptyMap(), tempDir)

                val proc =
                    SubprocessLauncher.start(
                        spec = spec,
                        engine = engine,
                        pollerProvider = { poller },
                        isLinux = true,
                        landlockAbiProvider = { 6 },
                        arch = Arch.current(),
                        hostPid = 900,
                        procFdDir = procFdDir,
                    )
                try {
                    assertEquals(4242L, proc.pid())
                    assertTrue(proc.supportsNormalTermination())
                    assertTrue(proc.isAlive)
                    recordedCloses = closedAddFds.toIntArray()
                    assertEquals(emptyList<Int>(), recordedCloses.toList(), "CloseRangeUnshare replaces /proc/self/fd explicit closes")

                    var killedSignal = -1
                    engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
                        killedSignal = sig
                        LinuxNative.SyscallResult.Success(0L)
                    }
                    assertThrows<TimeoutException> { proc.runAndWait(Duration.ofMillis(1)) }
                    assertEquals(NativeConstants.SIGKILL, killedSignal)
                } finally {
                    proc.outputStream.close()
                    proc.inputStream.close()
                    proc.errorStream.close()
                    proc.proxyChannel?.close()
                }

                // Exercise INHERIT + redirectErrorStream + DISCARD + posix_spawn failure rollback
                val inheritMergedSpec =
                    MazewallProcess
                        .builder(exec)
                        .workingDir(tempDir)
                        .withoutSystemLibraries()
                        .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                        .inheritIO()
                        .redirectErrorStream(true)
                        .buildSpecWithHostEnv(emptyMap(), tempDir)
                engine.subprocess.onPosixSpawn = { _, _, _, _, _, _ ->
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                }
                assertThrows<IOException> {
                    SubprocessLauncher.start(inheritMergedSpec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 900, procFdDir)
                }
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun `SubprocessLauncher interruption abandons spawn cleanly and runAndWait returns exit code`(
        @TempDir tempDir: Path,
    ) {
        val exec = minimalElf64(tempDir)
        val engine = configuredMockEngine()
        val spawnStarted = CountDownLatch(1)
        val releaseSpawn = CountDownLatch(1)
        val abandonedKilled = CountDownLatch(1)
        engine.subprocess.onPosixSpawn = { pidOut, _, _, _, _, _ ->
            spawnStarted.countDown()
            releaseSpawn.await(5, TimeUnit.SECONDS)
            pidOut.writeInt(0L, 5151)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
            if (sig == NativeConstants.SIGKILL) abandonedKilled.countDown()
            LinuxNative.SyscallResult.Success(0L)
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            SubprocessEpollPoller(engine, executor).retireAfter { poller ->
                val spec = MazewallProcess.builder(exec).withoutSystemLibraries().buildSpecWithHostEnv(emptyMap(), tempDir)
                val callerDone = CountDownLatch(1)
                val capturedError = arrayOfNulls<Throwable>(1)
                val caller =
                    Thread.ofPlatform().start {
                        try {
                            SubprocessLauncher.start(spec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 900)
                        } catch (t: Throwable) {
                            capturedError[0] = t
                        } finally {
                            callerDone.countDown()
                        }
                    }
                assertTrue(spawnStarted.await(5, TimeUnit.SECONDS))
                caller.interrupt()
                assertTrue(callerDone.await(5, TimeUnit.SECONDS))
                assertTrue(capturedError[0] is IOException)
                releaseSpawn.countDown()
                assertTrue(abandonedKilled.await(5, TimeUnit.SECONDS), "Abandoned spawn must be killed asynchronously")
            }
        } finally {
            releaseSpawn.countDown()
            executor.shutdownNow()
        }
    }

    @Test
    fun `SubprocessLauncher wires PreConnectedProxy SocketPair and UnixSocket at FD 3 and rolls back FDs on error`(
        @TempDir tempDir: Path,
    ) {
        val exec = minimalElf64(tempDir)
        val engine = configuredMockEngine()
        val closedFds = mutableListOf<Int>()
        val dup2Bindings = mutableListOf<Pair<Int, Int>>()
        val explicitCloses = mutableListOf<Int>()
        engine.fileSystem.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
        engine.subprocess.onPosixSpawnFileActionsAddDup2 = { _, src, dst ->
            dup2Bindings += src to dst
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.subprocess.onPosixSpawnFileActionsAddClose = { _, fd ->
            explicitCloses += fd
            LinuxNative.SyscallResult.Success(0L)
        }
        val procFdDir = Files.createDirectory(tempDir.resolve("procfd-proxy"))
        Files.createFile(procFdDir.resolve("3"))
        Files.createFile(procFdDir.resolve("55"))

        val executor = Executors.newSingleThreadExecutor()
        try {
            SubprocessEpollPoller(engine, executor).retireAfter { poller ->
                val socketPairSpec =
                    MazewallProcess
                        .builder(exec)
                        .workingDir(tempDir)
                        .withoutSystemLibraries()
                        .degradedPolicy(ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                        .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                        .redirectInput(Redirect.from(Path.of("/dev/null").toFile()))
                        .redirectOutput(Redirect.DISCARD)
                        .redirectError(Redirect.DISCARD)
                        .buildSpecWithHostEnv(emptyMap(), tempDir)

                val proc =
                    SubprocessLauncher.start(
                        spec = socketPairSpec,
                        engine = engine,
                        pollerProvider = { poller },
                        isLinux = true,
                        landlockAbiProvider = { 6 },
                        arch = Arch.current(),
                        hostPid = 900,
                        procFdDir = procFdDir,
                    )
                try {
                    assertTrue((112 to ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD) in dup2Bindings)
                    assertEquals(emptyList<Int>(), explicitCloses, "CloseRangeUnshare replaces /proc/self/fd explicit closes")
                    assertTrue(112 in closedFds)
                    assertFalse(113 in closedFds)
                    proc.proxyChannel?.close()
                    assertTrue(113 in closedFds)
                } finally {
                    proc.outputStream.close()
                    proc.inputStream.close()
                    proc.errorStream.close()
                    proc.proxyChannel?.close()
                }

                // UnixSocket path: fails closed cleanly when posix_spawn fails, closing both client and O_PATH FDs.
                closedFds.clear()
                dup2Bindings.clear()
                engine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
                engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(201L) }
                engine.networking.onSocket = { _, _, _ -> LinuxNative.SyscallResult.Success(202L) }
                engine.subprocess.onPosixSpawn = { _, _, _, _, _, _ ->
                    LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
                }
                val unixSpec =
                    MazewallProcess
                        .builder(exec)
                        .workingDir(tempDir)
                        .withoutSystemLibraries()
                        .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(tempDir.resolve("envoy.sock")))
                        .redirectInput(Redirect.from(Path.of("/dev/null").toFile()))
                        .redirectOutput(Redirect.DISCARD)
                        .redirectError(Redirect.DISCARD)
                        .buildSpecWithHostEnv(emptyMap(), tempDir)
                assertThrows<IOException> {
                    SubprocessLauncher.start(
                        spec = unixSpec,
                        engine = engine,
                        pollerProvider = { poller },
                        isLinux = true,
                        landlockAbiProvider = { 6 },
                        arch = Arch.current(),
                        hostPid = 900,
                    )
                }
                assertTrue(201 in closedFds)
                assertTrue(202 in closedFds)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun `Wave C rollback closes socketpair on nonblocking failure, kills child on pidfd failure, and closes validation socket`(
        @TempDir tempDir: Path,
    ) {
        // 1. SubprocessProxyPreparation SocketPair rollback closes both FDs when fcntl(O_NONBLOCK) fails.
        val closedFds = mutableListOf<Int>()
        val proxyEngine = MockNativeEngine()
        proxyEngine.fileSystem.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        proxyEngine.networking.onSocketpair = { _, _, _, sv ->
            sv.writeInt(0L, 140)
            sv.writeInt(Int.SIZE_BYTES.toLong(), 141)
            LinuxNative.SyscallResult.Success(0L)
        }
        proxyEngine.onFcntl = { fd, cmd, _ ->
            if (cmd == NativeConstants.F_SETFL && fd.value == 141) {
                LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        assertThrows<Exception> {
            prepareProxy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair, proxyEngine, 3)
        }
        assertTrue(140 in closedFds)
        assertTrue(141 in closedFds)

        // 2. SubprocessLauncher kills childPid with SIGKILL if pidfdOpen fails after posix_spawn.
        val exec = minimalElf64(tempDir)
        val reaperEngine = configuredMockEngine()
        val killedPids = mutableListOf<Pair<Int, Int>>()
        reaperEngine.subprocess.onPosixSpawn = { pidOut, _, _, _, _, _ ->
            pidOut.writeInt(0L, 6262)
            LinuxNative.SyscallResult.Success(0L)
        }
        reaperEngine.process.onPidfdOpen = { _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.EIO, -1L)
        }
        reaperEngine.process.onKill = { pid, sig ->
            killedPids += pid to sig
            LinuxNative.SyscallResult.Success(0L)
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            SubprocessEpollPoller(reaperEngine, executor, "test-reaper-rollback").retireAfter { poller ->
                val spec =
                    MazewallProcess
                        .builder(exec)
                        .workingDir(tempDir)
                        .withoutSystemLibraries()
                        .redirectInput(Redirect.from(Path.of("/dev/null").toFile()))
                        .redirectOutput(Redirect.DISCARD)
                        .redirectError(Redirect.DISCARD)
                        .buildSpecWithHostEnv(emptyMap(), tempDir)
                assertThrows<Exception> {
                    SubprocessLauncher.start(spec, reaperEngine, { poller }, isLinux = true, { 6 }, Arch.current(), 900)
                }
            }
        } finally {
            executor.shutdownNow()
        }
        assertTrue((6262 to NativeConstants.SIGKILL) in killedPids)

        // 3. SupervisorValidationChannel closes socketFd if fcntl(O_NONBLOCK) fails during init.
        val valEngine = MockNativeEngine()
        val valClosed = mutableListOf<Int>()
        valEngine.fileSystem.onClose = { fd ->
            valClosed += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        valEngine.onFcntl = { _, _, _ ->
            LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
        }
        val socketFd =
            dev.mazewall.platform.lifecycle.TestFileDescriptors
                .replace<dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket>(555)
        assertThrows<IOException> {
            dev.mazewall.ffi.enforcer.networking
                .SupervisorValidationChannel(socketFd, valEngine)
        }
        assertTrue(555 in valClosed)
    }

    @Test
    fun `Wave C withHandoff, withRunning, and UnixSocket normalize rollback release resources`() {
        // 1. SupervisorReplyHandoff.withHandoff executes block and closes undisposed Continue/Error effects safely.
        val continueValue =
            dev.mazewall.enforcer.internal.supervisor.SupervisorReplyHandoff
                .withHandoff(dev.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect.Continue) { "ok" }
        assertEquals("ok", continueValue)

        assertThrows<IllegalStateException> {
            dev.mazewall.enforcer.internal.supervisor.SupervisorReplyHandoff
                .withHandoff(
                    dev.mazewall.enforcer.internal.supervisor.SupervisorReplyEffect
                        .Error(NativeConstants.EPERM),
                ) {
                    throw IllegalStateException("handoff abort")
                }
        }

        // 2. UncontainedCoordinator.withRunning starts and cleanly closes on both normal and exceptional exits.
        val started =
            dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller.UncontainedCoordinator
                .withRunning { coordinator -> coordinator.isAliveForTest() }
        assertTrue(started)

        assertThrows<IllegalStateException> {
            dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller.UncontainedCoordinator
                .withRunning { throw IllegalStateException("coordinator abort") }
        }

        // 3. SupervisorDaemonEngine.close() is idempotent and closes helper pool + delegate.
        val mockEngine = MockNativeEngine()
        dev.mazewall.enforcer.internal.supervisor
            .SupervisorDaemonEngine("/unused/wave-c-close.sock", engine = mockEngine)
            .retireAfter { daemon ->
                daemon.triggerGlobalShutdown("wave-c-test")
                assertTrue(daemon.state is dev.mazewall.platform.daemon.UnixListenDaemonState.ShuttingDown)
            }

        // 4. SubprocessStdioPreparation handles PIPE, WRITE, APPEND, and closed-host INHERIT redirects.
        val stdioEngine = MockNativeEngine()
        var nextFd = 20L
        stdioEngine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success(nextFd++) }
        stdioEngine.subprocess.onPipe2 = { fdsOut, _ ->
            fdsOut.writeInt(0L, (nextFd++).toInt())
            fdsOut.writeInt(Int.SIZE_BYTES.toLong(), (nextFd++).toInt())
            LinuxNative.SyscallResult.Success(0L)
        }
        stdioEngine.onFcntl = { _, cmd, _ ->
            when (cmd) {
                NativeConstants.F_GETFD -> LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                NativeConstants.F_DUPFD_CLOEXEC -> LinuxNative.SyscallResult.Success(nextFd++)
                else -> LinuxNative.SyscallResult.Success(0L)
            }
        }
        val exec = Path.of("/bin/true")
        val tmpFile = Path.of("/tmp/mazewall-stdio-test.out").toFile()
        val appendSpec =
            MazewallProcess
                .builder(exec)
                .withoutSystemLibraries()
                .redirectInput(Redirect.INHERIT)
                .redirectOutput(Redirect.appendTo(tmpFile))
                .redirectError(Redirect.to(tmpFile))
                .buildSpecWithHostEnv(emptyMap(), Path.of("/tmp"))
        val prepared = SubprocessStdioPreparation.prepareStdio(appendSpec, stdioEngine, 3)
        assertEquals(3, prepared.bindings.size)
        SubprocessLauncher.closeDescriptorsQuietly(stdioEngine, prepared.allOwnedFds())
        val pipeSpec =
            MazewallProcess
                .builder(exec)
                .withoutSystemLibraries()
                .redirectInput(Redirect.PIPE)
                .redirectOutput(Redirect.PIPE)
                .redirectError(Redirect.PIPE)
                .buildSpecWithHostEnv(emptyMap(), Path.of("/tmp"))
        val pipePrepared = SubprocessStdioPreparation.prepareStdio(pipeSpec, stdioEngine, 3)
        assertEquals(3, pipePrepared.bindings.size)
        SubprocessLauncher.closeDescriptorsQuietly(stdioEngine, pipePrepared.allOwnedFds())
        val readMergeSpec =
            MazewallProcess
                .builder(exec)
                .withoutSystemLibraries()
                .redirectInput(Redirect.from(tmpFile))
                .redirectOutput(Redirect.DISCARD)
                .redirectErrorStream(true)
                .buildSpecWithHostEnv(emptyMap(), Path.of("/tmp"))
        val readMergePrepared = SubprocessStdioPreparation.prepareStdio(readMergeSpec, stdioEngine, 3)
        assertEquals(3, readMergePrepared.bindings.size)
        SubprocessLauncher.closeDescriptorsQuietly(stdioEngine, readMergePrepared.allOwnedFds())

        // 5. SealedHelperProcessPreparation.verifyPrerequisites rejects missing addchdir_np and Landlock ABI 0.
        val capEngine = MockNativeEngine()
        capEngine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = false, hasAddCloseFromNp = true)
        assertThrows<UnsupportedKernelFeatureException> {
            SealedHelperProcessPreparation.verifyPrerequisites(capEngine, landlockAbi = 6)
        }
        capEngine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = false)
        assertTrue(
            SealedHelperProcessPreparation.buildCloseStrategy(capEngine) is dev.mazewall.platform.subprocess.ChildCloseStrategy.CloseRangeUnshare,
        )
        capEngine.subprocess.capabilities = SpawnCapabilities(hasAddChdirNp = true, hasAddCloseFromNp = true)
        assertTrue(
            SealedHelperProcessPreparation.buildCloseStrategy(capEngine) is dev.mazewall.platform.subprocess.ChildCloseStrategy.CloseFrom,
        )
        assertThrows<UnsupportedKernelFeatureException> {
            SealedHelperProcessPreparation.verifyPrerequisites(capEngine, landlockAbi = 0)
        }
        val dummyReq =
            SealedHelperLaunchRequest(
                javaExecutable = exec,
                javaHome = Path.of("/usr"),
                helperClasspath = emptyList(),
                catalogSpecs = emptyList(),
                linkages = emptyMap(),
            )
        assertThrows<dev.mazewall.enforcer.api.UnsupportedPlatformException> {
            SealedHelperProcessPreparation.startSealedHelper(dummyReq, capEngine, isLinux = false, landlockAbi = 6)
        }
        val dummySpec =
            MazewallProcess
                .builder(exec)
                .withoutSystemLibraries()
                .buildSpecWithHostEnv(emptyMap(), Path.of("/tmp"))
        val dummyTarget = dev.mazewall.seccomp.ProtectedProcessTarget(tgid = 100, pgid = 100)
        assertThrows<IllegalStateException> {
            SealedHelperProcessPreparation.startFromSealedHelper(
                spec = dummySpec,
                hostTarget = dummyTarget,
                helperTarget = dummyTarget,
                denyChildProcessFork = true,
                engine = capEngine,
                landlockAbi = 6,
            )
        }
    }
}
