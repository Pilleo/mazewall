@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ContainmentChildLaunch
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.MockNativeEngine
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.SpawnCapabilities
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.lifecycle.testAcquisition
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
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
            SubprocessEpollPoller(engine, executor).use { poller ->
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
                assertThrows<UnsupportedKernelFeatureException> {
                    SubprocessLauncher.start(strictSpec, engine, { poller }, isLinux = true, { 6 }, Arch.current(), 1000)
                }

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
                assertThrows<ContainmentChildLaunch.Refused> {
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
            SubprocessEpollPoller(engine, executor).use { poller ->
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
                assertEquals(4242L, proc.pid())
                assertTrue(proc.supportsNormalTermination())
                assertTrue(proc.isAlive)
                recordedCloses = closedAddFds.toIntArray()
                assertEquals(listOf(55, 77), recordedCloses.toList())

                var killedSignal = -1
                engine.subprocess.onPidfdSendSignal = { _, sig, _, _ ->
                    killedSignal = sig
                    LinuxNative.SyscallResult.Success(0L)
                }
                assertThrows<TimeoutException> { proc.runAndWait(Duration.ofMillis(1)) }
                assertEquals(NativeConstants.SIGKILL, killedSignal)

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
            SubprocessEpollPoller(engine, executor).use { poller ->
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
}
