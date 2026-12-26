package io.mazewall.portal

import io.mazewall.portal.spi.JdkUnixDomainPortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalKind
import io.mazewall.portal.spi.PortalPayload
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

internal class PortalContainmentPolicyTest {
    @Test
    fun `CrossPlatformDevOnly runs child JVM RPC over JDK UNIX SocketChannel without FFM`(
        @TempDir tempDir: Path,
    ) {
        val socketPath = tempDir.resolve("dev-portal.sock")
        val payload = "hello-jdk-uds".encodeToByteArray()

        assertTrue(PortalContainmentPolicy.LinuxKernelStrict.osContainmentActive)
        assertTrue(PortalContainmentPolicy.LinuxContainerSeccompOnly.osContainmentActive)
        assertFalse(PortalContainmentPolicy.CrossPlatformDevOnly.osContainmentActive)

        val childJava = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val classpath = System.getProperty("java.class.path")

        val reply =
            JdkUnixDomainPortalChannel.openServer(socketPath).use { server ->
                val process =
                    ProcessBuilder(
                        childJava,
                        "-cp",
                        classpath,
                        EchoChildMain::class.java.name,
                        socketPath.toString(),
                    ).redirectErrorStream(true).start()
                try {
                    val response =
                        server.accept().use { channel ->
                            val request =
                                PortalFrame(
                                    kind = PortalKind.Request,
                                    requestId = 7,
                                    method = PortalMethod.Echo,
                                    payload = PortalPayload(payload),
                                    fdCount = 0,
                                )
                            channel.send(request)
                            val received = channel.receive()
                            assertThrows(IllegalArgumentException::class.java) {
                                channel.send(
                                    PortalFrame(
                                        kind = PortalKind.Request,
                                        requestId = 8,
                                        method = PortalMethod.Echo,
                                        payload = PortalPayload(ByteArray(0)),
                                        fdCount = 1,
                                    ),
                                )
                            }
                            received
                        }
                    val finished = process.waitFor(15, TimeUnit.SECONDS)
                    val output = process.inputStream.bufferedReader().readText()
                    assertTrue(finished, "child JVM timed out: $output")
                    assertEquals(0, process.exitValue(), "child JVM failed: $output")
                    response
                } finally {
                    if (process.isAlive) process.destroyForcibly()
                }
            }

        assertFalse(Files.exists(socketPath), "socket file should be deleted on server close")
        assertEquals(PortalKind.Response, reply.kind)
        assertEquals(7, reply.requestId)
        assertEquals(PortalMethod.Echo, reply.method)
        assertEquals(0, reply.fdCount)
        assertArrayEquals(payload, reply.payload.copyToByteArray())
    }

    @Test
    fun `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT hard-refuses CrossPlatformDevOnly`() {
        val strictEnv: (String) -> String? = { name ->
            if (name == PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV) "true" else null
        }
        val upperEnv: (String) -> String? = { name ->
            if (name == PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV) " TRUE " else null
        }
        val relaxedEnv: (String) -> String? = { name ->
            if (name == PortalContainmentPolicy.REQUIRE_KERNEL_CONTAINMENT_ENV) "false" else null
        }

        assertThrows(PortalIsolationException::class.java) {
            PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly, strictEnv)
        }
        assertThrows(PortalIsolationException::class.java) {
            PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly, upperEnv)
        }
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.LinuxKernelStrict, strictEnv)
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.LinuxContainerSeccompOnly, strictEnv)
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly, relaxedEnv)
        PortalContainmentPolicy.requireAllowed(PortalContainmentPolicy.CrossPlatformDevOnly) { null }
    }

    @Test
    fun `RawPortalClasspathValidation rejects empty JARs bad magic symlink traversal and writable parents`(
        @TempDir tempDir: Path,
    ) {
        val safeDir = Files.createDirectory(tempDir.resolve("safe"))
        Files.setPosixFilePermissions(safeDir, PosixFilePermissions.fromString("rwx------"))
        val validJar = writeValidJar(safeDir.resolve("valid.jar"))

        // Root-owned sticky /tmp ancestor + private 0700 parent must pass under LinuxKernelStrict.
        val validated = RawPortalClasspathValidation.validateHandlerClasspath(listOf(validJar))
        assertEquals(listOf(validJar.toRealPath()), validated)

        val emptyJar = Files.createFile(safeDir.resolve("empty.jar"))
        Files.setPosixFilePermissions(emptyJar, PosixFilePermissions.fromString("rw-r--r--"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(listOf(emptyJar))
        }

        val badMagicJar = Files.write(safeDir.resolve("bad-magic.jar"), byteArrayOf(0x01, 0x02, 0x03, 0x04))
        Files.setPosixFilePermissions(badMagicJar, PosixFilePermissions.fromString("rw-r--r--"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(listOf(badMagicJar))
        }

        val realSub = Files.createDirectory(safeDir.resolve("real-sub"))
        Files.setPosixFilePermissions(realSub, PosixFilePermissions.fromString("rwx------"))
        val symlinkDir = Files.createSymbolicLink(safeDir.resolve("link-sub"), realSub)
        val traversalPath = symlinkDir.resolve("..").resolve(validJar.fileName)
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(listOf(traversalPath))
        }

        val groupWritableDir = Files.createDirectory(safeDir.resolve("gw"))
        Files.setPosixFilePermissions(groupWritableDir, PosixFilePermissions.fromString("rwxrwxr-x"))
        val jarInGroupWritable = writeValidJar(groupWritableDir.resolve("handler.jar"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(listOf(jarInGroupWritable))
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(jarInGroupWritable),
                PortalContainmentPolicy.LinuxKernelStrict,
            )
        }

        val worldWritableDir = Files.createDirectory(safeDir.resolve("ww"))
        Files.setPosixFilePermissions(worldWritableDir, PosixFilePermissions.fromString("rwxr-xrwx"))
        val jarInWorldWritable = writeValidJar(worldWritableDir.resolve("handler.jar"))
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(listOf(jarInWorldWritable))
        }

        // CrossPlatformDevOnly skips strict POSIX parent-directory trust while keeping JAR integrity checks.
        assertEquals(
            listOf(jarInGroupWritable.toRealPath()),
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(jarInGroupWritable),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(emptyJar),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            RawPortalClasspathValidation.validateHandlerClasspath(
                listOf(traversalPath),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        }
    }

    private fun writeValidJar(path: Path): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("marker.txt"))
            out.write("ok".toByteArray(Charsets.UTF_8))
            out.closeEntry()
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }

    internal object EchoChildMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val socketPath = Path.of(args[0])
            JdkUnixDomainPortalChannel.connect(socketPath).use { channel ->
                val request = channel.receive()
                check(request.kind == PortalKind.Request) { "expected request frame, got ${request.kind}" }
                channel.send(
                    PortalFrame(
                        kind = PortalKind.Response,
                        requestId = request.requestId,
                        method = request.method,
                        payload = request.payload,
                        fdCount = 0,
                    ),
                )
                try {
                    channel.receive()
                    error("expected peer EOF after response")
                } catch (_: PortalPeerClosedException) {
                    // Clean shutdown from parent.
                }
            }
        }
    }
}
