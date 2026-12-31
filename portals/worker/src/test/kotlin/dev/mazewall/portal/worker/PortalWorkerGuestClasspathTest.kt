package dev.mazewall.portal.worker

import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalServiceId
import dev.mazewall.portal.PortalServiceManifest
import dev.mazewall.portal.spi.PortalWorkerArgs
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalProtocol
import dev.mazewall.portal.wire.PortalMethod
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

internal class PortalWorkerGuestClasspathTest {
    @Test
    fun `parse handles absent valid and invalid guest classpath arguments`(
        @TempDir dir: Path,
    ) {
        val jarA = writeJar(dir.resolve("a.jar"))
        val jarB = writeJar(dir.resolve("b.jar"))
        val nonJar = Files.writeString(dir.resolve("note.txt"), "x")
        val subDir = Files.createDirectory(dir.resolve("classes"))
        val symlinkJar = Files.createSymbolicLink(dir.resolve("link.jar"), jarA)

        assertEquals(emptyList(), PortalWorkerGuestClasspath.parse(arrayOf("/tmp/portal.sock")))
        assertEquals(
            listOf(jarA.toRealPath(), jarB.toRealPath()),
            PortalWorkerGuestClasspath.parse(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA${File.pathSeparator}$jarB"),
            ),
        )

        val invalidArgLists =
            listOf(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, ""),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "--other"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, jarA.toString(), PortalWorkerArgs.GUEST_CLASSPATH, jarB.toString()),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA${File.pathSeparator}"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "${dir.resolve("*.jar")}"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA\n"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA\r"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA\u0000"),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, nonJar.toString()),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, subDir.toString()),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, symlinkJar.toString()),
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA${File.pathSeparator}$jarA"),
            )
        for (bad in invalidArgLists) {
            assertFailsWith<IllegalArgumentException>(bad.joinToString(" ")) {
                PortalWorkerGuestClasspath.parse(bad)
            }
        }
    }

    @Test
    fun `parse canonicalizes symlinks under CrossPlatformDevOnly and rejects missing or duplicate targets`(
        @TempDir dir: Path,
    ) {
        val jarA = writeJar(dir.resolve("a.jar"))
        val symlinkJar = Files.createSymbolicLink(dir.resolve("link-a.jar"), jarA)
        val missingJar = dir.resolve("missing.jar")

        assertEquals(
            listOf(jarA.toRealPath()),
            PortalWorkerGuestClasspath.parse(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, symlinkJar.toString()),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerGuestClasspath.parse(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, missingJar.toString()),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerGuestClasspath.parse(
                arrayOf("/tmp/portal.sock", PortalWorkerArgs.GUEST_CLASSPATH, "$jarA${File.pathSeparator}$symlinkJar"),
                PortalContainmentPolicy.CrossPlatformDevOnly,
            )
        }

        val devDecision =
            PortalWorkerMain.parseWorkerLaunchPlan(
                arrayOf(
                    PortalWorkerArgs.DEV_UNCONTAINED_SOCKET,
                    dir.resolve("dev.sock").toString(),
                    PortalWorkerArgs.GUEST_CLASSPATH,
                    symlinkJar.toString(),
                ),
            ) as PortalWorkerMain.WorkerLaunchDecision.Ready
        assertEquals(listOf(jarA.toRealPath()), devDecision.plan.guestClasspath)
    }

    @Test
    fun `combineWithBootPath prefers jdk module path and appends guest classpath`() {
        val guest = listOf(Path.of("/opt/g1.jar"), Path.of("/opt/g2.jar"))
        assertEquals("/opt/mod.jar", PortalWorkerGuestClasspath.combineWithBootPath(emptyList(), "/opt/mod.jar", "/opt/cp.jar"))
        assertEquals("/opt/cp.jar", PortalWorkerGuestClasspath.combineWithBootPath(emptyList(), "", "/opt/cp.jar"))
        assertEquals(
            "/opt/mod.jar${File.pathSeparator}/opt/g1.jar${File.pathSeparator}/opt/g2.jar",
            PortalWorkerGuestClasspath.combineWithBootPath(guest, "/opt/mod.jar", "/opt/cp.jar"),
        )
        assertEquals(
            "/opt/g1.jar${File.pathSeparator}/opt/g2.jar",
            PortalWorkerGuestClasspath.combineWithBootPath(guest, null, ""),
        )
    }

    @Test
    fun `parseWorkerLaunchPlan and createWorkerDispatcher reject combining raw portal with guest classpath`(
        @TempDir dir: Path,
    ) {
        val jar = writeJar(dir.resolve("guest.jar"))
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.parseWorkerLaunchPlan(
                arrayOf(
                    "/tmp/portal.sock",
                    RawPortalProtocol.RAW_HANDLER_ARG,
                    "com.example.Handler",
                    RawPortalProtocol.RAW_CLASSPATH_ARG,
                    jar.toString(),
                    PortalWorkerArgs.GUEST_CLASSPATH,
                    jar.toString(),
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.createWorkerDispatcher(
                rawConfig = RawPortalWorkerConfig("com.example.Handler", listOf(jar)),
                group = null,
                auditCanary = null,
                maxResponseBytes = 1024,
                guestClasspath = listOf(jar),
                onRawHandle = {},
            )
        }
    }

    @Test
    fun `createWorkerDispatcher loads guest jar in child URLClassLoader and rolls back on failure`(
        @TempDir dir: Path,
    ) {
        val jar = writeJar(dir.resolve("empty-guest.jar"))
        var capturedLoader: URLClassLoader? = null
        val dispatcher =
            PortalWorkerMain.createWorkerDispatcher(
                rawConfig = null,
                group = null,
                auditCanary = null,
                maxResponseBytes = 1024,
                guestClasspath = listOf(jar),
                onGuestLoader = { capturedLoader = it },
                onRawHandle = {},
            )
        try {
            assertNotNull(capturedLoader)
            assertEquals("ok", dispatcher.dispatch(PortalMethod.Echo, "ok".toByteArray(), emptyList()).toString(Charsets.UTF_8))
        } finally {
            capturedLoader?.close()
        }

        // Missing required group throws and rolls back child URLClassLoader without invoking onGuestLoader.
        var rollbackCaptured: URLClassLoader? = null
        assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.createWorkerDispatcher(
                rawConfig = null,
                group = "missing-group",
                auditCanary = null,
                maxResponseBytes = 1024,
                guestClasspath = listOf(jar),
                onGuestLoader = { rollbackCaptured = it },
                onRawHandle = {},
            )
        }
        assertTrue(rollbackCaptured == null)
    }

    @Test
    fun `captureRequiredGeneration reads manifests from guest classpath when provided`(
        @TempDir dir: Path,
    ) {
        val jar = writeJar(dir.resolve("guest.jar"))
        val manifest =
            PortalServiceManifest(
                PortalServiceId("svc"),
                "pkg.Svc",
                "pkg.Impl",
                "pkg.Dispatcher",
                "schema-1",
                "grp",
                PortalInstanceMode.STATELESS,
                "prof",
                "art",
            )
        val expected = PortalWorkerGeneration("a".repeat(64), "b".repeat(64), "c".repeat(64))
        var readGuestCalled = false
        var loadManifestsCalled = false
        val observedClasspath = StringBuilder()

        val actual =
            PortalWorkerMain.captureRequiredGeneration(
                args = arrayOf("/tmp/portal.sock", PortalWorkerArgs.WORKER_GROUP, "grp", PortalWorkerArgs.WORKER_GENERATION, "${expected.inputs}:${expected.manifests}:${expected.runtime}"),
                group = "grp",
                rawConfig = null,
                guestClasspath = listOf(jar),
                loadManifests = {
                    loadManifestsCalled = true
                    emptyList()
                },
                readGuestManifests = {
                    readGuestCalled = true
                    listOf(manifest)
                },
                captureStandard = { cp, _, manifests ->
                    observedClasspath.append(cp)
                    assertEquals(listOf(manifest), manifests)
                    expected
                },
            )
        assertEquals(expected, actual)
        assertTrue(readGuestCalled)
        assertTrue(!loadManifestsCalled)
        assertTrue(observedClasspath.toString().endsWith(jar.toString()))
    }

    private fun writeJar(path: Path): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            out.putNextEntry(JarEntry("placeholder.txt"))
            out.write("ok".toByteArray())
            out.closeEntry()
        }
        return path
    }
}
