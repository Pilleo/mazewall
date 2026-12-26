package io.mazewall.portal.worker

import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.portal.spi.PortalFilePin
import io.mazewall.portal.spi.PortalSealedGroupEntry
import io.mazewall.portal.spi.PortalSealedSpawnerProtocol
import io.mazewall.portal.spi.PortalSealedSpawnerRequest
import io.mazewall.portal.spi.PortalSealedSpawnerResponse
import io.mazewall.portal.spi.PortalSeqpacketBridge
import io.mazewall.portal.spi.PortalSpawnerErrorCode
import io.mazewall.portal.spi.PortalWorkerArgs
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalWorkerInheritedFdAndSpawnerTest {
    @Test
    fun `PortalWorkerInheritedFd accepts only canonical fd 3 and rejects invalid values`() {
        assertNull(PortalWorkerInheritedFd.parse(arrayOf("/sock")))
        assertEquals(3, PortalWorkerInheritedFd.parse(arrayOf("inherited-fd:3", "--inherited-fd", "3")))
        assertFailsWith<IllegalArgumentException> { PortalWorkerInheritedFd.parse(arrayOf("x", "--inherited-fd", "4")) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerInheritedFd.parse(arrayOf("x", "--inherited-fd", "03")) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerInheritedFd.parse(arrayOf("x", "--inherited-fd")) }
        assertFailsWith<IllegalArgumentException> { PortalWorkerInheritedFd.parse(arrayOf("x", "--inherited-fd", "3", "--inherited-fd", "3")) }
    }

    @Test
    fun `PortalSealedSpawnerMain validates group options spawn requests and builds FD-3 worker command`() {
        val pin = PortalFilePin(1L, 2L)
        val group =
            PortalSealedGroupEntry(
                groupId = "echo",
                modulePath = listOf("/opt/m.jar"),
                modulePathPins = listOf(pin),
                guestClasspath = emptyList(),
                guestClasspathPins = emptyList(),
                workerBundle = null,
                workerBundlePin = null,
                workingDir = "/tmp",
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = 128,
                maxConcurrency = 2,
                activeProcessorCount = 1,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        PortalSealedSpawnerSupport.validateSealedGroup(group)
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("-javaagent:/evil.jar")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("-Dio.mazewall.bad=1")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(
                group.copy(rawHandlerClassName = "a.Raw", runtimeContractClassName = "a.Runtime"),
            )
        }

        val contractRecord = "format=2\npreparation=strict\nstdio=jdk-pipes\nfds=no-startup-transfer\n"
        val contractArg = Base64.getUrlEncoder().withoutPadding().encodeToString(contractRecord.toByteArray(Charsets.US_ASCII))
        val spawn =
            PortalSealedSpawnerRequest.SpawnWorker(
                groupId = "echo",
                parentSession = "a".repeat(32),
                startupTimeoutMs = 5_000L,
                launchContractArg = contractArg,
                workerGeneration = "${"1".repeat(64)}:${"2".repeat(64)}:${"3".repeat(64)}",
            )
        assertNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn))
        assertNotNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn.copy(parentSession = "bad")))
        assertNotNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn.copy(startupTimeoutMs = 0L)))
        assertNotNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn.copy(startupTimeoutMs = 999_999L)))
        assertNotNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn.copy(workerGeneration = "bad")))
        assertNotNull(PortalSealedSpawnerSupport.validateSpawnRequest(spawn.copy(launchContractArg = "not-base64!")))

        val cmd = PortalSealedSpawnerSupport.buildWorkerCommand("/opt/jdk/bin/java", group, spawn, Path.of("/tmp/s"))
        assertTrue(
            cmd.containsAll(
                listOf(
                    "-XX:-UsePerfData",
                    "-XX:-UseContainerSupport",
                    "-XX:+DisableAttachMechanism",
                    "-Djava.io.tmpdir=/tmp/s",
                    PortalWorkerArgs.PRE_EXEC_LANDLOCK,
                    "--inherited-fd",
                    "3",
                ),
            ),
        )
        assertFalse(cmd.contains(PortalWorkerArgs.WORKER_GROUP))
        assertEquals("128", cmd[cmd.indexOf("--worker-max-open-files") + 1])
        assertEquals("2", cmd[cmd.indexOf(PortalWorkerArgs.WORKER_MAX_CONCURRENCY) + 1])

        val rawCmd =
            PortalSealedSpawnerSupport.buildWorkerCommand(
                "/opt/jdk/bin/java",
                group.copy(
                    rawHandlerClassName = "demo.Raw",
                    guestClasspath = listOf("/opt/g.jar"),
                    guestClasspathPins = listOf(pin),
                    allowScratchFsWrites = true,
                ),
                spawn,
            )
        assertTrue(rawCmd.containsAll(listOf("--raw-handler", "demo.Raw", PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES)))

        val rtCmd =
            PortalSealedSpawnerSupport.buildWorkerCommand(
                "/opt/jdk/bin/java",
                group.copy(
                    runtimeContractClassName = "demo.Contract",
                    runtimeImplClassName = "demo.Impl",
                    runtimeSchemaFingerprint = "fp",
                    guestClasspath = listOf("/opt/g.jar"),
                    guestClasspathPins = listOf(pin),
                ),
                spawn,
            )
        assertTrue(rtCmd.containsAll(listOf("--runtime-contract", "demo.Contract", "--runtime-impl", "demo.Impl", PortalWorkerArgs.GUEST_CLASSPATH)))

        val bundleCmd =
            PortalSealedSpawnerSupport.buildWorkerCommand(
                "/opt/jdk/bin/java",
                group.copy(passWorkerGroup = true, workerBundle = "/opt/b.zip", workerBundlePin = pin),
                spawn,
            )
        assertTrue(bundleCmd.containsAll(listOf(PortalWorkerArgs.WORKER_GROUP, "echo")))
    }

    @Test
    fun `PortalSealedSpawnerSupport manages scratch trees cgroup files and output drain`(
        @TempDir tempDir: Path,
    ) {
        val scratch = tempDir.resolve("scratch")
        Files.createDirectories(scratch.resolve("nested"))
        Files.writeString(scratch.resolve("nested/data.txt"), "hello")
        val target = tempDir.resolve("outside.txt").also { Files.writeString(it, "keep") }
        Files.createSymbolicLink(scratch.resolve("link"), target)
        PortalSealedSpawnerSupport.deleteTreeNoFollow(scratch)
        assertFalse(Files.exists(scratch))
        assertTrue(Files.exists(target))

        val cgroupRoot = Files.createDirectory(tempDir.resolve("cg"))
        val pin = PortalFilePin(1L, 2L)
        val group =
            PortalSealedGroupEntry(
                groupId = "cg",
                modulePath = listOf("/opt/m.jar"),
                modulePathPins = listOf(pin),
                guestClasspath = emptyList(),
                guestClasspathPins = emptyList(),
                workerBundle = null,
                workerBundlePin = null,
                workingDir = tempDir.toString(),
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = null,
                maxConcurrency = 1,
                activeProcessorCount = null,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        val cgDir = PortalSealedSpawnerSupport.createCgroupDir(cgroupRoot, 7L, group)
        Files.writeString(cgDir.resolve("cgroup.procs"), "")
        Files.writeString(cgDir.resolve("pids.current"), "2\n")
        PortalSealedSpawnerSupport.attachPidToCgroup(cgDir, 1234L, 4)
        assertEquals("1234\n", Files.readString(cgDir.resolve("cgroup.procs")))
        Files.writeString(cgDir.resolve("pids.current"), "9\n")
        assertFailsWith<IllegalStateException> { PortalSealedSpawnerSupport.attachPidToCgroup(cgDir, 1234L, 4) }
        Files.deleteIfExists(cgDir.resolve("pids.current"))
        Files.writeString(cgDir.resolve("cgroup.procs"), "")
        assertFailsWith<java.nio.file.DirectoryNotEmptyException> { PortalSealedSpawnerSupport.removeCgroupDir(cgDir) }
        Files.deleteIfExists(cgDir.resolve("cgroup.procs"))
        PortalSealedSpawnerSupport.removeCgroupDir(cgDir)
        assertFalse(Files.exists(cgDir))
    }

    @Test
    fun `PortalSealedSpawnerMain validates seal metadata pins and probes Landlock ABI`(
        @TempDir tempDir: Path,
    ) {
        val mod = Files.writeString(tempDir.resolve("m.jar"), "mod")
        val guest = Files.writeString(tempDir.resolve("g.jar"), "guest")
        val bundle = Files.writeString(tempDir.resolve("b.zip"), "bundle")
        val java = Files.writeString(tempDir.resolve("java"), "bin")
        val group =
            PortalSealedGroupEntry(
                groupId = "ok",
                modulePath = listOf(mod.toString()),
                modulePathPins = listOf(PortalFilePin.capture(mod)),
                guestClasspath = listOf(guest.toString()),
                guestClasspathPins = listOf(PortalFilePin.capture(guest)),
                workerBundle = bundle.toString(),
                workerBundlePin = PortalFilePin.capture(bundle),
                workingDir = tempDir.toString(),
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = null,
                maxConcurrency = 1,
                activeProcessorCount = null,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        val seal =
            PortalSealedSpawnerRequest.Seal(
                hostPid = 100,
                hostPgid = 100,
                javaExecutable = java.toString(),
                javaExecutablePin = PortalFilePin.capture(java),
                javaHome = tempDir.toString(),
                maxConcurrentWorkers = 2,
                groups = listOf(group),
            )
        PortalSealedSpawnerMain.validateSealMetadata(seal)
        PortalSealedSpawnerMain.verifyPins(seal)
        PortalSealedSpawnerMain.verifyGroupPins(group)
        assertFailsWith<IllegalArgumentException> { PortalSealedSpawnerMain.validateSealMetadata(seal.copy(hostPid = 0)) }
        assertFailsWith<IllegalArgumentException> { PortalSealedSpawnerMain.validateSealMetadata(seal.copy(maxConcurrentWorkers = 0)) }
        assertFailsWith<IllegalArgumentException> { PortalSealedSpawnerMain.validateSealMetadata(seal.copy(groups = emptyList())) }
        assertTrue(PortalSealedSpawnerMain.probeLandlockAbi(LinuxNative.snapshot()) >= -1)
    }

    @Test
    fun `PortalSealedSpawnerMain event loop dispatches all request types and enforces errors over SEQPACKET`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val selfPid = ProcessHandle.current().pid().toInt()
        val java = Files.writeString(tempDir.resolve("java"), "bin")
        val mod = Files.writeString(tempDir.resolve("m.jar"), "mod")
        val group =
            PortalSealedGroupEntry(
                groupId = "svc",
                modulePath = listOf(mod.toString()),
                modulePathPins = listOf(PortalFilePin.capture(mod)),
                guestClasspath = emptyList(),
                guestClasspathPins = emptyList(),
                workerBundle = null,
                workerBundlePin = null,
                workingDir = tempDir.toString(),
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = null,
                maxConcurrency = 1,
                activeProcessorCount = null,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        val seal =
            PortalSealedSpawnerRequest.Seal(
                hostPid = selfPid,
                hostPgid = selfPid,
                javaExecutable = java.toString(),
                javaExecutablePin = PortalFilePin.capture(java),
                javaHome = tempDir.toString(),
                maxConcurrentWorkers = 2,
                groups = listOf(group),
            )
        val hostPidfd = engine.process.pidfdOpen(Pid(selfPid), 0).getFdOrThrow("pidfd_open(self)", FileDescriptorRole.Pid)
        val state = PortalSealedSpawnerMain.SpawnerState(engine, hostPidfd, 1, seal, mapOf(group.groupId to group))
        val pair = PortalSeqpacketBridge.createSeqpacketPair(engine)
        val client = pair.first
        val server = pair.second
        try {
            PortalSealedSpawnerMain.verifyPeerCredentials(engine, server, selfPid)
            assertFailsWith<IllegalStateException> { PortalSealedSpawnerMain.verifyPeerCredentials(engine, server, selfPid + 1) }

            fun dispatchAndRead(req: PortalSealedSpawnerRequest): Pair<Boolean, PortalSealedSpawnerResponse> {
                val keepRunning = PortalSealedSpawnerMain.dispatchRequest(engine, server, state, req)
                val reply = PortalSeqpacketBridge.recvPacket(engine, client, PortalSealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds = 0)
                assertNotNull(reply)
                return keepRunning to PortalSealedSpawnerProtocol.decodeResponse(reply.payload)
            }

            assertEquals(PortalSpawnerErrorCode.INVALID_STATE, (dispatchAndRead(seal).second as PortalSealedSpawnerResponse.Error).code)

            val contractRecord = "format=2\npreparation=strict\nstdio=jdk-pipes\nfds=no-startup-transfer\n"
            val contractArg = Base64.getUrlEncoder().withoutPadding().encodeToString(contractRecord.toByteArray(Charsets.US_ASCII))
            val validSpawn =
                PortalSealedSpawnerRequest.SpawnWorker(
                    groupId = "svc",
                    parentSession = "a".repeat(32),
                    startupTimeoutMs = 5_000L,
                    launchContractArg = contractArg,
                    workerGeneration = "${"1".repeat(64)}:${"2".repeat(64)}:${"3".repeat(64)}",
                )
            assertEquals(
                PortalSpawnerErrorCode.UNKNOWN_GROUP,
                (dispatchAndRead(validSpawn.copy(groupId = "missing")).second as PortalSealedSpawnerResponse.Error).code,
            )
            assertEquals(
                PortalSpawnerErrorCode.INVALID_ARGUMENT,
                (dispatchAndRead(validSpawn.copy(parentSession = "bad")).second as PortalSealedSpawnerResponse.Error).code,
            )

            // Populate live and exited stub workers to cover WorkerStatus, TerminateWorker, and exit-code eviction.
            val liveProc = StubProcess(initiallyAlive = true, exitCode = 7)
            val liveDrain = PortalSealedSpawnerSupport.startBoundedOutputDrain(1L, liveProc)
            state.activeWorkers[1L] = PortalSealedSpawnerMain.ActiveWorker(1L, liveProc, 1, null, null, liveDrain)
            val liveStatus = dispatchAndRead(PortalSealedSpawnerRequest.WorkerStatus(1L)).second as PortalSealedSpawnerResponse.Status
            assertTrue(liveStatus.alive)
            assertNull(liveStatus.exitCode)

            val exitedProc = StubProcess(initiallyAlive = true, exitCode = 42)
            val exitedDrain = PortalSealedSpawnerSupport.startBoundedOutputDrain(2L, exitedProc)
            state.activeWorkers[2L] = PortalSealedSpawnerMain.ActiveWorker(2L, exitedProc, 1, null, null, exitedDrain)
            assertEquals(
                PortalSpawnerErrorCode.CAPACITY_EXCEEDED,
                (dispatchAndRead(validSpawn).second as PortalSealedSpawnerResponse.Error).code,
            )
            exitedProc.destroy()
            val exitedStatus = dispatchAndRead(PortalSealedSpawnerRequest.WorkerStatus(2L)).second as PortalSealedSpawnerResponse.Status
            assertFalse(exitedStatus.alive)
            assertEquals(42, exitedStatus.exitCode)

            assertEquals(PortalSealedSpawnerResponse.Ack, dispatchAndRead(PortalSealedSpawnerRequest.TerminateWorker(1L, force = false)).second)
            assertTrue(liveProc.destroyed.get())
            assertFalse(liveProc.destroyedForcibly.get())
            val scratchCleanup = PortalSealedSpawnerSupport.createScratchDir(88L)
            val forceProc = StubProcess(initiallyAlive = true, exitCode = 137)
            val forceDrain = PortalSealedSpawnerSupport.startBoundedOutputDrain(88L, forceProc)
            PortalSealedSpawnerMain.ActiveWorker(88L, forceProc, 1, null, scratchCleanup, forceDrain).terminateAndCleanup(force = true)
            assertTrue(forceProc.destroyedForcibly.get())
            assertFalse(Files.exists(scratchCleanup))
            val missingStatus = dispatchAndRead(PortalSealedSpawnerRequest.WorkerStatus(999L)).second as PortalSealedSpawnerResponse.Status
            assertFalse(missingStatus.alive)
            assertNull(missingStatus.exitCode)

            // Exercise executeSpawn -> launchWorkerProcess rollback when the pinned java path is non-executable.
            val spawnFail = dispatchAndRead(validSpawn).second as PortalSealedSpawnerResponse.Error
            assertEquals(PortalSpawnerErrorCode.INVALID_ARGUMENT, spawnFail.code)

            // Exercise handleControlEvent on non-EPOLLIN event flags (EPOLLHUP / EPOLLERR / empty).
            assertTrue(PortalSealedSpawnerMain.handleControlEvent(engine, server, state, 0))
            assertFalse(PortalSealedSpawnerMain.handleControlEvent(engine, server, state, io.mazewall.ffi.NativeConstants.EPOLLHUP))
            assertFalse(PortalSealedSpawnerMain.handleControlEvent(engine, server, state, io.mazewall.ffi.NativeConstants.EPOLLERR))

            // Trigger INTEGRITY_FAILURE via replaced pinned java executable.
            val replacement = Files.writeString(tempDir.resolve("java-new"), "new")
            Files.move(replacement, java, StandardCopyOption.REPLACE_EXISTING)
            assertEquals(
                PortalSpawnerErrorCode.INTEGRITY_FAILURE,
                (dispatchAndRead(validSpawn).second as PortalSealedSpawnerResponse.Error).code,
            )

            // Cover exitCodes eviction beyond MAX_RETAINED_EXIT_CODES.
            repeat(300) { idx ->
                val proc = StubProcess(initiallyAlive = false, exitCode = idx)
                val drain = PortalSealedSpawnerSupport.startBoundedOutputDrain(100L + idx, proc)
                state.activeWorkers[100L + idx] = PortalSealedSpawnerMain.ActiveWorker(100L + idx, proc, 1, null, null, drain)
            }
            state.reapExitedWorkers()
            assertTrue(state.exitCodes.size <= 256)

            // Exercise the real epoll event loop with Shutdown over SEQPACKET and then peer EOF.
            val loopFailure = AtomicReference<Throwable?>(null)
            val loopThread =
                Thread.ofPlatform().daemon(true).name("spawner-loop-test").start {
                    try {
                        PortalSealedSpawnerMain.runEventLoop(engine, server, state)
                    } catch (t: Throwable) {
                        loopFailure.set(t)
                    }
                }
            PortalSeqpacketBridge.sendPacket(engine, client, PortalSealedSpawnerProtocol.encodeRequest(PortalSealedSpawnerRequest.Shutdown))
            val shutdownReply = PortalSeqpacketBridge.recvPacket(engine, client, PortalSealedSpawnerProtocol.MAX_PACKET_BYTES, maxFds = 0)
            assertNotNull(shutdownReply)
            assertEquals(PortalSealedSpawnerResponse.Ack, PortalSealedSpawnerProtocol.decodeResponse(shutdownReply.payload))
            loopThread.join(5_000L)
            assertFalse(loopThread.isAlive)
            assertNull(loopFailure.get())

            // Exercise peer-close EOF exit.
            val eofPair = PortalSeqpacketBridge.createSeqpacketPair(engine)
            val eofFailure = AtomicReference<Throwable?>(null)
            val eofThread =
                Thread.ofPlatform().daemon(true).name("spawner-eof-test").start {
                    try {
                        PortalSealedSpawnerMain.runEventLoop(engine, eofPair.second, state)
                    } catch (t: Throwable) {
                        eofFailure.set(t)
                    }
                }
            eofPair.first.close(engine.fileSystem)
            eofThread.join(5_000L)
            assertFalse(eofThread.isAlive)
            assertNull(eofFailure.get())
            eofPair.second.close(engine.fileSystem)
        } finally {
            state.shutdownAll()
            client.close(engine.fileSystem)
            server.close(engine.fileSystem)
        }
    }

    @Test
    fun `PortalSealedSpawnerMain classifySpawnError maps exception types to wire codes`() {
        assertEquals(PortalSpawnerErrorCode.INTEGRITY_FAILURE, PortalSealedSpawnerMain.classifySpawnError(IllegalStateException("x")))
        assertEquals(PortalSpawnerErrorCode.INVALID_ARGUMENT, PortalSealedSpawnerMain.classifySpawnError(IllegalArgumentException("x")))
        assertEquals(PortalSpawnerErrorCode.SPAWN_FAILED, PortalSealedSpawnerMain.classifySpawnError(IOException("x")))
    }

    @Test
    fun `PortalSealedSpawnerSupport covers scratch creation readOnlyPaths and cgroup validation`(
        @TempDir tempDir: Path,
    ) {
        val scratch = PortalSealedSpawnerSupport.createScratchDir(55L)
        assertTrue(Files.isDirectory(scratch))
        PortalSealedSpawnerSupport.deleteTreeNoFollow(scratch)
        assertFalse(Files.exists(scratch))

        val mod = Files.writeString(tempDir.resolve("m.jar"), "mod")
        val guest = Files.writeString(tempDir.resolve("g.jar"), "guest")
        val bundle = Files.writeString(tempDir.resolve("b.zip"), "bundle")
        val pin = PortalFilePin(1L, 2L)
        val group =
            PortalSealedGroupEntry(
                groupId = "ro",
                modulePath = listOf(mod.toString()),
                modulePathPins = listOf(pin),
                guestClasspath = listOf(guest.toString()),
                guestClasspathPins = listOf(pin),
                workerBundle = bundle.toString(),
                workerBundlePin = pin,
                workingDir = tempDir.toString(),
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = null,
                maxConcurrency = 1,
                activeProcessorCount = null,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        val roPaths = PortalSealedSpawnerSupport.buildReadOnlyPaths(tempDir.toString(), group)
        assertTrue(roPaths.contains(Path.of(tempDir.toString())))
        assertTrue(roPaths.contains(tempDir.resolve("m.jar")))
        assertTrue(roPaths.contains(tempDir.resolve("g.jar")))
        assertTrue(roPaths.contains(bundle))
        val minimalRoPaths =
            PortalSealedSpawnerSupport.buildReadOnlyPaths(
                tempDir.toString(),
                group.copy(guestClasspath = emptyList(), guestClasspathPins = emptyList(), workerBundle = null, workerBundlePin = null),
            )
        assertFalse(minimalRoPaths.contains(bundle))
        PortalSealedSpawnerSupport.validateSealedGroup(group.copy(runtimeContractClassName = "demo.C", rawHandlerClassName = null))
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(cgroupRoot = "relative/cg"))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(cgroupRoot = tempDir.toString()))
        }
        val symlinkCg = Files.createSymbolicLink(tempDir.resolve("cg-link"), tempDir)
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(cgroupRoot = symlinkCg.toString()))
        }
        PortalSealedSpawnerSupport.validateSealedGroup(
            group.copy(extraJvmArgs = listOf("-Dio.mazewall.portal.worker.idleTimeoutMs=10")),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("-XX:Flags=/tmp/evil")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("-XX:SharedArchiveFile=/tmp/x.jsa")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(environment = mapOf("JAVA_TOOL_OPTIONS" to "-javaagent:/evil.jar")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(environment = mapOf("LD_PRELOAD" to "/evil.so")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("EvilMainClass")))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(extraJvmArgs = listOf("-Djava.io.tmpdir=/tmp")))
        }
        val noOptCmd =
            PortalSealedSpawnerSupport.buildWorkerCommand(
                "/opt/jdk/bin/java",
                group.copy(
                    modulePathPins = listOf(pin),
                    guestClasspath = emptyList(),
                    guestClasspathPins = emptyList(),
                    workerBundle = null,
                    workerBundlePin = null,
                    maxOpenFiles = null,
                    maxConcurrency = 1,
                    activeProcessorCount = null,
                ),
                PortalSealedSpawnerRequest.SpawnWorker(
                    groupId = "ro",
                    parentSession = "a".repeat(32),
                    startupTimeoutMs = 5_000L,
                    launchContractArg =
                        Base64
                            .getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(
                                "format=2\npreparation=strict\nstdio=jdk-pipes\nfds=no-startup-transfer\n".toByteArray(Charsets.US_ASCII),
                            ),
                    workerGeneration = "${"1".repeat(64)}:${"2".repeat(64)}:${"3".repeat(64)}",
                ),
            )
        assertFalse(noOptCmd.contains("-XX:ActiveProcessorCount=1"))
        assertFalse(noOptCmd.contains(PortalWorkerArgs.WORKER_MAX_CONCURRENCY))
        val rtEmptyGuest =
            PortalSealedSpawnerSupport.buildWorkerCommand(
                "/opt/jdk/bin/java",
                group.copy(
                    runtimeContractClassName = "demo.C",
                    runtimeImplClassName = "demo.I",
                    runtimeSchemaFingerprint = "fp",
                    guestClasspath = emptyList(),
                    guestClasspathPins = emptyList(),
                    cgroupRoot = "/sys/fs/cgroup",
                ),
                PortalSealedSpawnerRequest.SpawnWorker(
                    groupId = "ro",
                    parentSession = "a".repeat(32),
                    startupTimeoutMs = 5_000L,
                    launchContractArg =
                        Base64
                            .getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(
                                "format=2\npreparation=strict\nstdio=jdk-pipes\nfds=no-startup-transfer\n".toByteArray(Charsets.US_ASCII),
                            ),
                    workerGeneration = "${"1".repeat(64)}:${"2".repeat(64)}:${"3".repeat(64)}",
                ),
            )
        assertTrue(rtEmptyGuest.contains(PortalWorkerArgs.REQUIRE_CGROUP))
        assertFalse(rtEmptyGuest.contains(PortalWorkerArgs.GUEST_CLASSPATH))
    }

    @Test
    fun `PortalSealedSpawnerMain retains exit codes and validates workingDir and env stripping`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val selfPid = ProcessHandle.current().pid().toInt()
        val javaBin = Files.writeString(tempDir.resolve("java"), "bin")
        val mod = Files.writeString(tempDir.resolve("m.jar"), "mod")
        val pin = PortalFilePin.capture(mod)
        val group =
            PortalSealedGroupEntry(
                groupId = "wd",
                modulePath = listOf(mod.toString()),
                modulePathPins = listOf(pin),
                guestClasspath = emptyList(),
                guestClasspathPins = emptyList(),
                workerBundle = null,
                workerBundlePin = null,
                workingDir = tempDir.toString(),
                maxHeapBytes = 67_108_864L,
                maxOpenFiles = null,
                maxConcurrency = 1,
                activeProcessorCount = null,
                cgroupRoot = null,
                memoryMaxBytes = null,
                cpuQuotaMicros = null,
                cpuPeriodMicros = null,
                maxTasks = null,
                environment = emptyMap(),
                extraJvmArgs = emptyList(),
                passWorkerGroup = false,
            )
        // workingDir validation: relative, symlink, and regular file all rejected.
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(workingDir = "relative/dir"))
        }
        val linkDir = Files.createSymbolicLink(tempDir.resolve("wd-link"), tempDir)
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(workingDir = linkDir.toString()))
        }
        assertFailsWith<IllegalArgumentException> {
            PortalSealedSpawnerSupport.validateSealedGroup(group.copy(workingDir = mod.toString()))
        }
        // Repeat WorkerStatus retains exit code.
        val seal =
            PortalSealedSpawnerRequest.Seal(
                hostPid = selfPid,
                hostPgid = selfPid,
                javaExecutable = javaBin.toString(),
                javaExecutablePin = PortalFilePin.capture(javaBin),
                javaHome = tempDir.toString(),
                maxConcurrentWorkers = 1,
                groups = listOf(group),
            )
        val hostPidfd = engine.process.pidfdOpen(Pid(selfPid), 0).getFdOrThrow("pidfd_open(self)", FileDescriptorRole.Pid)
        val state = PortalSealedSpawnerMain.SpawnerState(engine, hostPidfd, 1, seal, mapOf(group.groupId to group))
        val pair = PortalSeqpacketBridge.createSeqpacketPair(engine)
        try {
            val exited = StubProcess(initiallyAlive = false, exitCode = 99)
            val drain = PortalSealedSpawnerSupport.startBoundedOutputDrain(7L, exited)
            state.activeWorkers[7L] = PortalSealedSpawnerMain.ActiveWorker(7L, exited, 1, null, null, drain)
            assertTrue(PortalSealedSpawnerMain.dispatchRequest(engine, pair.second, state, PortalSealedSpawnerRequest.WorkerStatus(7L)))
            val first = PortalSealedSpawnerProtocol.decodeResponse(assertNotNull(PortalSeqpacketBridge.recvPacket(engine, pair.first, 4096, 0)).payload)
            assertEquals(PortalSealedSpawnerResponse.Status(alive = false, exitCode = 99), first)
            assertTrue(PortalSealedSpawnerMain.dispatchRequest(engine, pair.second, state, PortalSealedSpawnerRequest.WorkerStatus(7L)))
            val second = PortalSealedSpawnerProtocol.decodeResponse(assertNotNull(PortalSeqpacketBridge.recvPacket(engine, pair.first, 4096, 0)).payload)
            assertEquals(PortalSealedSpawnerResponse.Status(alive = false, exitCode = 99), second)
        } finally {
            state.shutdownAll()
            pair.first.close(engine.fileSystem)
            pair.second.close(engine.fileSystem)
        }
        // PortalWorkerMain rejects non-canonical socket placeholder when --inherited-fd 3 is set.
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.parseWorkerLaunchPlan(arrayOf("/tmp/not-fd3", "--inherited-fd", "3")) { null }
        }
    }

    @Test
    fun `inheritedFdBootFrame round-trips and fails closed on session pid kind or method mismatch`() {
        val session = "a".repeat(32)
        val pid = 4242L
        val frame = io.mazewall.portal.spi.PortalParentAuthorization
            .inheritedFdBootFrame(session, pid)
        io.mazewall.portal.spi.PortalParentAuthorization
            .acceptInheritedFdBoot(frame, session, pid)

        assertFailsWith<IllegalArgumentException> {
            io.mazewall.portal.spi.PortalParentAuthorization
                .acceptInheritedFdBoot(frame, "b".repeat(32), pid)
        }
        assertFailsWith<IllegalArgumentException> {
            io.mazewall.portal.spi.PortalParentAuthorization
                .acceptInheritedFdBoot(frame, session, pid + 1L)
        }
        val wrongKind =
            io.mazewall.portal.spi.PortalFrame(
                io.mazewall.portal.spi.PortalKind.Request,
                0,
                frame.method,
                frame.payload,
                0,
            )
        assertFailsWith<IllegalArgumentException> {
            io.mazewall.portal.spi.PortalParentAuthorization
                .acceptInheritedFdBoot(wrongKind, session, pid)
        }
        val wrongMethod =
            io.mazewall.portal.spi.PortalFrame(
                io.mazewall.portal.spi.PortalKind.Response,
                0,
                io.mazewall.portal.wire.PortalMethod.Echo,
                frame.payload,
                0,
            )
        assertFailsWith<IllegalArgumentException> {
            io.mazewall.portal.spi.PortalParentAuthorization
                .acceptInheritedFdBoot(wrongMethod, session, pid)
        }
    }

    private class StubProcess(
        initiallyAlive: Boolean,
        private val exitCode: Int,
    ) : Process() {
        private val alive = AtomicBoolean(initiallyAlive)
        val destroyed = AtomicBoolean(false)
        val destroyedForcibly = AtomicBoolean(false)
        private val exitCounter = AtomicInteger(exitCode)

        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()

        override fun getInputStream(): InputStream = ByteArrayInputStream("worker output".toByteArray(Charsets.UTF_8))

        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))

        override fun waitFor(): Int = exitCounter.get()

        override fun waitFor(
            timeout: Long,
            unit: TimeUnit,
        ): Boolean = !alive.get()

        override fun exitValue(): Int = exitCounter.get()

        override fun isAlive(): Boolean = alive.get()

        override fun destroy() {
            destroyed.set(true)
            alive.set(false)
        }

        override fun destroyForcibly(): Process {
            destroyedForcibly.set(true)
            alive.set(false)
            return this
        }
    }
}
