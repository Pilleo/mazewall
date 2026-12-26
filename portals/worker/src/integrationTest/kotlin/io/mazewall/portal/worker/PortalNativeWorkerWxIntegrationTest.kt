package io.mazewall.portal.worker

import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalInternalMethods
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalSeqpacketBridge
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertArrayEquals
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
import kotlin.system.measureNanoTime

class PortalNativeWorkerWxIntegrationTest {
    @Test
    fun `native worker boots under pre-exec Landlock and strict W^X Seccomp`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val binaryPath =
            System
                .getProperty("io.mazewall.portal.native.worker.test.binary")
                ?.let(Path::of)
                ?: Path.of("build/native/portal-native-worker-test")
        assumeTrue(Files.isExecutable(binaryPath), "GraalVM native worker test binary not built at $binaryPath")

        val engine = LinuxNative.snapshot()
        val sockets = RealSocketManager
        val pair = PortalSeqpacketBridge.createStreamPair(engine)
        val brokerFd = pair.first
        val workerFd = pair.second
        val channel = PortalChannel(brokerFd, sockets, useEpollWait = false)
        var process: Process? = null
        var outputReader: BufferedReader? = null
        var failed = false
        try {
            val startNanos = System.nanoTime()
            val launch =
                PreExecLandlockLauncher.start(
                    PreExecLandlockLaunchRequest(
                        command = listOf(binaryPath.toString(), "--inherited-fd", "3"),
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
            val coldReadyMs = (System.nanoTime() - startNanos) / 1_000_000.0
            println("portal-native-worker cold readiness: %.2f ms".format(coldReadyMs))
            assertEquals(PortalNativeWorkerMain.READY, readyLine)

            // Echo RPC parity
            val payload = "native-wx-rpc-parity".toByteArray(Charsets.UTF_8)
            val echoNanos =
                measureNanoTime {
                    channel.send(PortalFrame(PortalKind.Request, 1, PortalMethod.Echo, payload, 0))
                    val (reply, fds) = channel.receive(5_000L)
                    assertTrue(fds.isEmpty())
                    assertEquals(PortalKind.Response, reply.kind)
                    assertEquals(1, reply.requestId)
                    assertArrayEquals(payload, reply.payload.unsafeBytes())
                }
            println("portal-native-worker echo RTT: %.2f ms".format(echoNanos / 1_000_000.0))

            // In-worker mmap(PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) probe must return EPERM
            channel.send(
                PortalFrame(
                    PortalKind.Request,
                    2,
                    PortalInternalMethods.NATIVE_TEST_MMAP_WX_PROBE,
                    ByteArray(0),
                    0,
                ),
            )
            val (probeReply, probeFds) = channel.receive(5_000L)
            assertTrue(probeFds.isEmpty())
            assertEquals(PortalKind.Response, probeReply.kind)
            assertEquals(2, probeReply.requestId)
            val probeErrno = ByteBuffer.wrap(probeReply.payload.unsafeBytes()).order(ByteOrder.BIG_ENDIAN).int
            assertEquals(NativeConstants.EPERM, probeErrno, "mmap(PROT_READ|PROT_EXEC) must fail with EPERM in native worker")
        } catch (t: Throwable) {
            failed = true
            throw t
        } finally {
            channel.retire()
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

    @Test
    fun `production native worker rejects all legacy and negative test probe method IDs`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val binaryPath =
            System
                .getProperty("io.mazewall.portal.native.worker.binary")
                ?.let(Path::of)
                ?: Path.of("build/native/portal-native-worker")
        assumeTrue(Files.isExecutable(binaryPath), "GraalVM native worker binary not built at $binaryPath")

        val engine = LinuxNative.snapshot()
        val sockets = RealSocketManager
        val pair = PortalSeqpacketBridge.createStreamPair(engine)
        val channel = PortalChannel(pair.first, sockets, useEpollWait = false)
        var process: Process? = null
        var outputReader: BufferedReader? = null
        try {
            val launch =
                PreExecLandlockLauncher.start(
                    PreExecLandlockLaunchRequest(
                        command = listOf(binaryPath.toString(), "--inherited-fd", "3"),
                        workingDir = tempDir,
                        readOnlyPaths = setOf(binaryPath.toAbsolutePath().normalize()),
                        environment = emptyMap(),
                        readWritePaths = emptySet(),
                        inheritedFd3 = pair.second,
                        redirectErrorStream = true,
                    ),
                )
            process = launch.process
            outputReader = BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8))
            assertEquals(PortalNativeWorkerMain.READY, outputReader.readLine())

            var requestId = 1
            for (forbidden in listOf(
                PortalMethod.Generated(9_001),
                PortalMethod.Generated(9_002),
                PortalMethod.Generated(9_003),
                PortalInternalMethods.NATIVE_TEST_MMAP_WX_PROBE,
                PortalInternalMethods.NATIVE_TEST_ISOLATE_STATIC_SENTINEL,
                PortalInternalMethods.NATIVE_TEST_ISOLATE_EXCEPTION,
            )) {
                channel.send(PortalFrame(PortalKind.Request, requestId, forbidden, ByteArray(0), 0))
                val (reply, fds) = channel.receive(5_000L)
                assertTrue(fds.isEmpty())
                assertEquals(PortalKind.Error, reply.kind, "production native worker must reject $forbidden")
                assertEquals(requestId, reply.requestId)
                requestId++
            }
        } finally {
            channel.retire()
            val exitedCleanly = process?.waitFor(5, TimeUnit.SECONDS) == true
            if (!exitedCleanly) {
                process?.destroyForcibly()
                process?.waitFor()
            }
            runCatching { outputReader?.close() }
            runCatching { process?.outputStream?.close() }
            runCatching { process?.inputStream?.close() }
            runCatching { process?.errorStream?.close() }
        }
    }
}
