@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.PrctlCommand
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.TimeUnit

@EnabledIfLinuxAndSupported
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class MazewallProcessProxyChannelIntegrationTest : BaseIntegrationTest() {
    private lateinit var probeBinary: Path
    private lateinit var probeDir: Path

    @BeforeAll
    fun compileProbe() {
        probeDir = Files.createTempDirectory("mazewall-proxy-probe")
        probeBinary = probeDir.resolve("probe")
        val sourceFile = probeDir.resolve("subprocess_security_probe.c")
        val resourceStream =
            requireNotNull(this::class.java.getResourceAsStream("/subprocess_security_probe.c")) {
                "Missing /subprocess_security_probe.c test resource"
            }
        resourceStream.use { input ->
            Files.copy(input, sourceFile)
        }
        val compiler = listOf("clang", "gcc", "cc").first { commandExists(it) }
        val compile =
            ProcessBuilder(compiler, "-O1", "-pthread", sourceFile.toString(), "-o", probeBinary.toString())
                .redirectErrorStream(true)
                .start()
        val output = compile.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertEquals(0, compile.waitFor(), "Failed to compile probe with $compiler: $output")
    }

    @AfterAll
    fun cleanupProbe() {
        if (::probeDir.isInitialized) {
            probeDir.toFile().deleteRecursively()
        }
    }

    private fun commandExists(cmd: String): Boolean {
        val check = ProcessBuilder("/usr/bin/env", "which", cmd).redirectErrorStream(true).start()
        return check.waitFor() == 0
    }

    @Test
    fun `T-12a PreConnectedProxy SocketPair delivers half-closed stream at FD 3 and blocks all socket escapes`() {
        MazewallProcess
            .builder(probeBinary, "t12-proxy")
            .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
            .start()
            .use { proc ->
                val channel = requireNotNull(proc.proxyChannel) { "Expected non-null proxyChannel for SocketPair" }

                channel.outputStream.write("hello-proxy".toByteArray(StandardCharsets.UTF_8))
                channel.outputStream.close()
                assertEquals(0, proc.waitFor())

                // Drain post-waitFor to verify buffered kernel socket data survives child exit.
                val response = channel.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                channel.close()
                assertProxyProbeContract(parseKeyValues(response), expectedEcho = "hello-proxy")
            }

        // Verify concurrent Virtual Threads using PreConnectedProxy.SocketPair never poison carriers.
        val baselineSeccomp =
            CompletableFuture
                .supplyAsync(
                    { LinuxNative.process.prctl(PrctlCommand.GetSeccomp).getOrThrow("PR_GET_SECCOMP") },
                    ForkJoinPool.commonPool(),
                ).get(5, TimeUnit.SECONDS)

        val vtFutures =
            (0 until 12).map { idx ->
                val done = CompletableFuture<Unit>()
                Thread.ofVirtual().start {
                    try {
                        MazewallProcess
                            .builder(probeBinary, "t12-proxy")
                            .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                            .start()
                            .use { vtProc ->
                                requireNotNull(vtProc.proxyChannel) { "Expected non-null proxyChannel for SocketPair" }.use { ch ->
                                    val payload = "vt-$idx"
                                    ch.outputStream.write(payload.toByteArray(StandardCharsets.UTF_8))
                                    ch.shutdownOutput()
                                    assertEquals(0, vtProc.waitFor())
                                    val resp = ch.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                                    assertProxyProbeContract(parseKeyValues(resp), expectedEcho = payload)
                                }
                            }
                        val carrierSeccomp = LinuxNative.process.prctl(PrctlCommand.GetSeccomp).getOrThrow("PR_GET_SECCOMP")
                        assertEquals(baselineSeccomp, carrierSeccomp)
                        done.complete(Unit)
                    } catch (failure: Throwable) {
                        done.completeExceptionally(failure)
                    }
                }
                done
            }
        vtFutures.forEach { it.get(30, TimeUnit.SECONDS) }
    }

    @Test
    fun `T-12b PreConnectedProxy UnixSocket connects via O_PATH past sun_path limits and rejects symlinks`(
        @TempDir tempDir: Path,
    ) {
        val realSocketPath = tempDir.resolve("proxy.sock")
        val longDirLink = tempDir.resolve("nested-segment-exceeding-108-bytes-".repeat(3) + "link")
        Files.createSymbolicLink(longDirLink, tempDir)
        val socketPath = longDirLink.resolve("proxy.sock")
        assertTrue(socketPath.toString().toByteArray(StandardCharsets.UTF_8).size > 110)

        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(realSocketPath))
            val childResponseFuture = CompletableFuture<String>()
            val serverThread =
                Thread.ofPlatform().name("test-uds-proxy").start {
                    try {
                        server.accept().use { conn ->
                            conn.write(ByteBuffer.wrap("uds-request".toByteArray(StandardCharsets.UTF_8)))
                            conn.shutdownOutput()
                            val bytes = java.io.ByteArrayOutputStream()
                            val buf = ByteBuffer.allocate(1024)
                            while (conn.read(buf) >= 0) {
                                buf.flip()
                                val chunk = ByteArray(buf.remaining())
                                buf.get(chunk)
                                bytes.write(chunk)
                                buf.clear()
                            }
                            childResponseFuture.complete(bytes.toString(StandardCharsets.UTF_8))
                        }
                    } catch (failure: Throwable) {
                        childResponseFuture.completeExceptionally(failure)
                    }
                }

            MazewallProcess
                .builder(probeBinary, "t12-proxy")
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(socketPath))
                .start()
                .use { proc ->
                    assertNull(proc.proxyChannel)
                    assertEquals(0, proc.waitFor())
                }
            serverThread.join(5000)

            val response = childResponseFuture.get(5, TimeUnit.SECONDS)
            assertProxyProbeContract(parseKeyValues(response), expectedEcho = "uds-request")
        }

        // Leaf symlink to socket must fail closed with IOException (O_NOFOLLOW -> ELOOP).
        val symlinkPath = tempDir.resolve("symlink.sock")
        Files.createSymbolicLink(symlinkPath, realSocketPath)
        val symlinkErr =
            assertThrows<IOException> {
                MazewallProcess
                    .builder(probeBinary, "t12-proxy")
                    .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(symlinkPath))
                    .start()
            }
        assertNotNull(symlinkErr.message)

        // Regular file and missing socket path must fail closed with IOException.
        val regularFile = Files.writeString(tempDir.resolve("not-a-socket.txt"), "data")
        assertThrows<IOException> {
            MazewallProcess
                .builder(probeBinary, "t12-proxy")
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(regularFile))
                .start()
        }
        assertThrows<IOException> {
            MazewallProcess
                .builder(probeBinary, "t12-proxy")
                .networkPolicy(ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(tempDir.resolve("missing.sock")))
                .start()
        }
    }

    private fun assertProxyProbeContract(
        results: Map<String, String>,
        expectedEcho: String,
    ) {
        val eperm = NativeConstants.EPERM.toString()
        assertEquals("0", results["fd3_cloexec"])
        assertEquals("0", results["fd3_nonblock"])
        assertEquals(eperm, results["sock_unix"])
        assertEquals(eperm, results["sock_inet"])
        assertEquals(eperm, results["sock_inet6"])
        assertEquals(eperm, results["pair_dgram"])
        assertEquals(eperm, results["pair_raw"])
        assertEquals("0", results["pair_stream"])
        assertEquals(eperm, results["connect_res"])
        assertEquals(eperm, results["bind_res"])
        assertEquals(eperm, results["listen_res"])
        assertEquals(eperm, results["accept4_res"])
        assertEquals(eperm, results["sendmsg_res"])
        assertEquals(eperm, results["sendto_addr"])
        assertEquals(expectedEcho, results["echo"])
    }

    private fun parseKeyValues(text: String): Map<String, String> =
        text
            .lineSequence()
            .filter { '=' in it }
            .associate { line ->
                val idx = line.indexOf('=')
                line.substring(0, idx) to line.substring(idx + 1)
            }
}
