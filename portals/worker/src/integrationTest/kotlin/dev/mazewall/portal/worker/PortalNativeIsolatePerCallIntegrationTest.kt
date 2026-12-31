package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalInternalMethods
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.Adler32
import kotlin.system.measureNanoTime

class PortalNativeIsolatePerCallIntegrationTest {
    @Test
    fun `isolate-per-call tears down static state and handles exceptions wx and granted fds on same worker pid`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val binaryPath =
            System
                .getProperty("dev.mazewall.portal.native.worker.test.binary")
                ?.let(Path::of)
                ?: Path.of("build/native/portal-native-worker-test")
        assumeTrue(Files.isExecutable(binaryPath), "GraalVM native worker test binary not built at $binaryPath")

        val engine = LinuxNative.snapshot()
        val sockets = RealSocketManager
        val pair = SeqpacketSocket.createStreamPair(engine)
        val brokerFd = pair.first
        val workerFd = pair.second
        val dupFdForSendmsg =
            engine.raw
                .fcntl(brokerFd, NativeConstants.F_DUPFD_CLOEXEC, 0)
                .getFdOrThrow("dup broker fd for scm_rights checksum", FileDescriptorRole.UnixSocket)
        val channel = PortalChannel(brokerFd, sockets, useEpollWait = false)
        var process: Process? = null
        var outputReader: BufferedReader? = null
        var failed = false
        try {
            val launch =
                PreExecLandlockLauncher.start(
                    PreExecLandlockLaunchRequest(
                        command = listOf(binaryPath.toString(), "--inherited-fd", "3", "--isolate-per-call"),
                        workingDir = tempDir,
                        readOnlyPaths = setOf(binaryPath.toAbsolutePath().normalize()),
                        environment = emptyMap(),
                        readWritePaths = emptySet(),
                        inheritedFd3 = workerFd,
                        redirectErrorStream = true,
                    ),
                )
            process = launch.process
            outputReader = BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8))
            val readyLine = outputReader.readLine()
            assertEquals(PortalNativeWorkerMain.READY, readyLine)

            val sentinelMethod = PortalInternalMethods.NATIVE_TEST_ISOLATE_STATIC_SENTINEL
            val exceptionMethod = PortalInternalMethods.NATIVE_TEST_ISOLATE_EXCEPTION

            // Call 1: mutate static sentinel inside first child Isolate
            var reply1 = ""
            val call1Nanos =
                measureNanoTime {
                    channel.send(
                        PortalFrame(
                            PortalKind.Request,
                            1,
                            sentinelMethod,
                            "tenant-alpha-secret".toByteArray(Charsets.UTF_8),
                            0,
                        ),
                    )
                    val (frame, fds) = channel.receive(5_000L)
                    assertTrue(fds.isEmpty())
                    assertEquals(PortalKind.Response, frame.kind)
                    reply1 = frame.payload.unsafeBytes().toString(Charsets.UTF_8)
                }
            val pid1 = parsePid(reply1)
            assertEquals("prev=<clean>,pid=$pid1", reply1)

            // Call 2: immediately following RPC on the same worker PID must observe clean static state
            var reply2 = ""
            val call2Nanos =
                measureNanoTime {
                    channel.send(
                        PortalFrame(
                            PortalKind.Request,
                            2,
                            sentinelMethod,
                            "tenant-beta-secret".toByteArray(Charsets.UTF_8),
                            0,
                        ),
                    )
                    val (frame, fds) = channel.receive(5_000L)
                    assertTrue(fds.isEmpty())
                    assertEquals(PortalKind.Response, frame.kind)
                    reply2 = frame.payload.unsafeBytes().toString(Charsets.UTF_8)
                }
            val pid2 = parsePid(reply2)
            assertEquals("prev=<clean>,pid=$pid2", reply2)
            assertEquals(pid1, pid2, "both isolate-per-call RPCs must execute on the same worker PID")
            println(
                "portal-native-worker isolate-per-call RTT: call1=%.2f ms, call2=%.2f ms (pid=%d)".format(
                    call1Nanos / 1_000_000.0,
                    call2Nanos / 1_000_000.0,
                    pid1,
                ),
            )

            // Call 3: guest exception mutates static sentinel and throws; worker must return Error and stay alive
            channel.send(
                PortalFrame(
                    PortalKind.Request,
                    3,
                    exceptionMethod,
                    "boom".toByteArray(Charsets.UTF_8),
                    0,
                ),
            )
            val (errFrame, errFds) = channel.receive(5_000L)
            assertTrue(errFds.isEmpty())
            assertEquals(PortalKind.Error, errFrame.kind)
            assertEquals(3, errFrame.requestId)
            assertTrue(
                errFrame.payload
                    .unsafeBytes()
                    .toString(Charsets.UTF_8)
                    .contains("guest isolate boom: boom"),
                "expected guest exception detail in Call 3 error payload",
            )

            // Call 4: poisoned static state from Call 3 must be completely gone on the same worker PID
            channel.send(
                PortalFrame(
                    PortalKind.Request,
                    4,
                    sentinelMethod,
                    "tenant-gamma".toByteArray(Charsets.UTF_8),
                    0,
                ),
            )
            val (reply4Frame, reply4Fds) = channel.receive(5_000L)
            assertTrue(reply4Fds.isEmpty())
            assertEquals(PortalKind.Response, reply4Frame.kind)
            assertEquals("prev=<clean>,pid=$pid1", reply4Frame.payload.unsafeBytes().toString(Charsets.UTF_8))

            verifyWxProbe(channel)
            verifyChecksumWithGrantedFd(tempDir, engine, dupFdForSendmsg, channel)
        } catch (t: Throwable) {
            failed = true
            throw t
        } finally {
            channel.retire()
            runCatching { engine.fileSystem.close(dupFdForSendmsg) }
            val exitedCleanly = process?.waitFor(5, TimeUnit.SECONDS) == true
            if (!exitedCleanly) {
                process?.destroyForcibly()
                process?.waitFor()
            }
            val exitCode = process?.exitValue()
            if (failed || (exitCode != null && exitCode != 0)) {
                val remaining = outputReader?.let { reader -> runCatching { reader.readText() }.getOrNull() }.orEmpty()
                if (remaining.isNotBlank()) {
                    System.err.println("portal-native-worker output (exit=$exitCode):\n$remaining")
                }
            }
            runCatching { outputReader?.close() }
            runCatching { process?.outputStream?.close() }
            runCatching { process?.inputStream?.close() }
            runCatching { process?.errorStream?.close() }
        }
    }

    private fun verifyWxProbe(channel: PortalChannel) {
        channel.send(
            PortalFrame(
                PortalKind.Request,
                5,
                PortalInternalMethods.NATIVE_TEST_MMAP_WX_PROBE,
                ByteArray(0),
                0,
            ),
        )
        val (wxFrame, wxFds) = channel.receive(5_000L)
        assertTrue(wxFds.isEmpty())
        assertEquals(PortalKind.Response, wxFrame.kind)
        val wxErrno = ByteBuffer.wrap(wxFrame.payload.unsafeBytes()).order(ByteOrder.BIG_ENDIAN).int
        assertEquals(NativeConstants.EPERM, wxErrno, "mmap(PROT_READ|PROT_EXEC) must fail with EPERM inside child Isolate")
    }

    private fun verifyChecksumWithGrantedFd(
        tempDir: Path,
        engine: dev.mazewall.platform.engine.NativeEngine,
        dupFdForSendmsg: dev.mazewall.platform.fd.FileDescriptor<
            dev.mazewall.platform.fd.FileDescriptorRole.UnixSocket,
            dev.mazewall.platform.fd.FdState.Open,
            dev.mazewall.platform.fd.FdOwnership.Owned,
        >,
        channel: PortalChannel,
    ) {
        val dataBytes = "graal-isolate-scm-rights-checksum-payload".toByteArray(Charsets.UTF_8)
        val dataFile = tempDir.resolve("checksum-input.bin")
        Files.write(dataFile, dataBytes)
        val expectedAdler = Adler32().apply { update(dataBytes) }.value.toInt()
        val checksumFrame = PortalFrame(PortalKind.Request, 6, PortalMethod.Checksum, ByteArray(0), 1)
        val grantedFd =
            NativeArena.ofConfined().use { arena ->
                engine.fileSystem
                    .open(
                        arena.allocateFrom(dataFile.toAbsolutePath().toString()),
                        OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                    ).getFdOrThrow("open checksum fixture", FileDescriptorRole.Granted)
            }
        try {
            NativeArena.ofConfined().use { arena ->
                val prepared =
                    SupervisorSocketUtils.prepareFrameSend(
                        arena,
                        checksumFrame.headerBytes(),
                        checksumFrame.payload.unsafeBytes(),
                        listOf(grantedFd),
                    )
                val sent =
                    requireNotNull(prepared.sendOnce(dupFdForSendmsg, engine.networking)) {
                        "sendOnce returned null"
                    }.getOrThrow("sendmsg checksum frame with granted fd")
                assertEquals(prepared.totalBytes.toLong(), sent)
            }
        } finally {
            engine.fileSystem.close(grantedFd)
        }
        val (checksumReply, checksumFds) = channel.receive(5_000L)
        assertTrue(checksumFds.isEmpty())
        assertEquals(PortalKind.Response, checksumReply.kind)
        assertEquals(6, checksumReply.requestId)
        val actualAdler = ByteBuffer.wrap(checksumReply.payload.unsafeBytes()).order(ByteOrder.BIG_ENDIAN).int
        assertEquals(expectedAdler, actualAdler, "child Isolate Checksum must match Adler-32 of granted FD")
    }

    private fun parsePid(reply: String): Long =
        reply
            .substringAfter("pid=")
            .toLong()
}
