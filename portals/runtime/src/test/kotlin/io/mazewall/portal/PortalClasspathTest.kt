@file:OptIn(io.mazewall.platform.lifecycle.MazewallInternal::class)

package io.mazewall.portal

import io.mazewall.portal.spi.FileIdentity
import io.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ModuleDesc
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

internal interface SamplePortalContract {
    fun ping(input: String): String
}

internal class PortalClasspathTest {
    @Test
    fun `snapshotDirectory produces deterministic 0400 JAR and reuses inode`(
        @TempDir tempDir: Path,
    ) {
        val exploded = Files.createDirectories(tempDir.resolve("classes"))
        Files.createDirectories(exploded.resolve("com/example"))
        Files.writeString(exploded.resolve("com/example/a.txt"), "alpha")
        Files.writeString(exploded.resolve("com/example/b.txt"), "beta")
        val cache = tempDir.resolve("cache")

        val first = PortalClasspath.snapshotDirectory(exploded, cache)
        val second = PortalClasspath.snapshotDirectory(exploded, cache)

        assertEquals(first, second)
        assertTrue(Files.isRegularFile(first, NOFOLLOW_LINKS))
        assertEquals(0x100, PosixPathTrust.unixMode(first) and PosixPathTrust.FULL_MODE_MASK) // 0400
        assertEquals(0x1C0, PosixPathTrust.unixMode(cache) and PosixPathTrust.FULL_MODE_MASK) // 0700
        assertEquals(0x1C0, PosixPathTrust.unixMode(first.parent) and PosixPathTrust.FULL_MODE_MASK) // 0700

        // Different directory content produces a distinct content-hashed snapshot.
        Files.writeString(exploded.resolve("com/example/b.txt"), "beta-v2")
        val third = PortalClasspath.snapshotDirectory(exploded, cache)
        assertNotEquals(first, third)
        assertEquals(0x100, PosixPathTrust.unixMode(third) and PosixPathTrust.FULL_MODE_MASK)
    }

    @Test
    fun `snapshotDirectory rejects symlinks and untrusted cache modes`(
        @TempDir tempDir: Path,
    ) {
        val realDir = Files.createDirectories(tempDir.resolve("real-classes"))
        Files.writeString(realDir.resolve("Marker.txt"), "ok")
        val symlinkDir = Files.createSymbolicLink(tempDir.resolve("linked-classes"), realDir)
        val cache = tempDir.resolve("cache")

        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.snapshotDirectory(symlinkDir, cache)
        }

        // Symlink inside exploded directory.
        val insideSymlinkDir = Files.createDirectories(tempDir.resolve("inside-symlink"))
        val outsideFile = Files.writeString(tempDir.resolve("secret.txt"), "secret")
        Files.createSymbolicLink(insideSymlinkDir.resolve("leak.txt"), outsideFile)
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.snapshotDirectory(insideSymlinkDir, cache)
        }

        // Symlinked cache root.
        val realCache = Files.createDirectories(tempDir.resolve("real-cache"), PosixPathTrust.privateDirectoryAttributes())
        val symlinkCache = Files.createSymbolicLink(tempDir.resolve("linked-cache"), realCache)
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.snapshotDirectory(realDir, symlinkCache)
        }

        // Pre-existing cache directory with mode 0755 instead of 0700.
        val looseCache = Files.createDirectories(tempDir.resolve("loose-cache"))
        Files.setPosixFilePermissions(looseCache, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.snapshotDirectory(realDir, looseCache)
        }
    }

    @Test
    fun `snapshotDirectory detects tampered cached snapshot digest mismatch`(
        @TempDir tempDir: Path,
    ) {
        val exploded = Files.createDirectories(tempDir.resolve("classes"))
        Files.writeString(exploded.resolve("data.txt"), "original")
        val cache = tempDir.resolve("cache")

        val snapshot = PortalClasspath.snapshotDirectory(exploded, cache)
        // Make writable temporarily to tamper with content while preserving filename digest.
        Files.setPosixFilePermissions(snapshot, PosixPathTrust.PRIVATE_FILE_PERMISSIONS)
        Files.writeString(snapshot, "tampered")
        Files.setPosixFilePermissions(snapshot, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)

        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.snapshotDirectory(exploded, cache)
        }
    }

    @Test
    fun `verifyPinnedFile detects inode swap mode change and hardlink`(
        @TempDir tempDir: Path,
    ) {
        val exploded = Files.createDirectories(tempDir.resolve("classes"))
        Files.writeString(exploded.resolve("data.txt"), "payload")
        val cache = tempDir.resolve("cache")
        val snapshot = PortalClasspath.snapshotDirectory(exploded, cache)
        val originalIdentity = requireNotNull(FileIdentity.read(snapshot))

        assertEquals(snapshot, PortalClasspath.verifyPinnedFile(snapshot, originalIdentity))

        // Wrong expected inode fails.
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.verifyPinnedFile(snapshot, FileIdentity(originalIdentity.dev, originalIdentity.ino + 999L))
        }

        // Extra hardlink fails (nlink != 1).
        val hardlink = tempDir.resolve("hardlink.jar")
        Files.createLink(hardlink, snapshot)
        try {
            assertThrows(IllegalArgumentException::class.java) {
                PortalClasspath.verifyPinnedFile(snapshot, originalIdentity)
            }
        } finally {
            Files.deleteIfExists(hardlink)
        }

        // Relaxed mode fails (must be 0400).
        Files.setPosixFilePermissions(snapshot, PosixFilePermissions.fromString("rw-------"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.verifyPinnedFile(snapshot, originalIdentity)
        }
    }

    @Test
    fun `parseSpringBootArchivePath handles jar-nested nested and jar-file URLs`() {
        assertEquals(
            Path.of("/opt/app/service.jar"),
            PortalClasspath.parseSpringBootArchivePath(URI("jar:nested:/opt/app/service.jar/!BOOT-INF/lib/dep-1.0.jar!/")),
        )
        assertEquals(
            Path.of("/opt/app/service.jar"),
            PortalClasspath.parseSpringBootArchivePath(URI("nested:/opt/app/service.jar/!BOOT-INF/classes/!/")),
        )
        assertEquals(
            Path.of("/opt/app/service.jar"),
            PortalClasspath.parseSpringBootArchivePath(URI("jar:file:/opt/app/service.jar!/BOOT-INF/lib/dep-1.0.jar!/")),
        )
        assertNull(PortalClasspath.parseSpringBootArchivePath(URI("file:/opt/app/regular.jar")))
        assertNull(PortalClasspath.parseSpringBootArchivePath(URI("jar:file:/opt/app/regular.jar!/META-INF/MANIFEST.MF")))
    }

    @Test
    fun `parseWorkerDepsAllowlist enforces strict filenames and ignores comments`() {
        val text =
            """
            # Guest portal implementation
            my-impl-1.0.0.jar
            helper-2.1.jar # inline comment

            """.trimIndent()
        val parsed = PortalClasspath.parseWorkerDepsAllowlist(text.byteInputStream())
        assertEquals(setOf("my-impl-1.0.0.jar", "helper-2.1.jar"), parsed)

        for (bad in listOf("../evil.jar", "sub/dir.jar", "*.jar", "not-a-jar.txt", "a\\b.jar", "a:b.jar")) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalClasspath.parseWorkerDepsAllowlist(bad.byteInputStream())
            }, "expected rejection for: $bad")
        }
    }

    @Test
    fun `resolve extracts only 5 trusted runtime modules and allowlisted guest JARs from Spring Boot archive`(
        @TempDir tempDir: Path,
    ) {
        val fatJar = tempDir.resolve("app-boot.jar")
        val cache = tempDir.resolve("cache")
        val moduleNames =
            listOf(
                "io.mazewall.platform",
                "io.mazewall.enforcer",
                "io.mazewall.portal.runtime",
                "io.mazewall.portal.worker",
                "kotlin.stdlib",
            )
        createSyntheticSpringBootFatJar(
            target = fatJar,
            moduleJars = moduleNames.associateWith { name -> buildNamedModuleJarBytes(name) },
            guestJars =
                mapOf(
                    "allowed-impl-1.0.jar" to buildPlainJarBytes("com/example/AllowedImpl.class", "allowed"),
                    "forbidden-host-dep-9.9.jar" to buildPlainJarBytes("com/example/SecretHost.class", "secret"),
                ),
            workerDepsTxt = "allowed-impl-1.0.jar\n",
        )

        val resolved =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(fatJar),
                containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                cacheDirectory = cache,
            )

        assertEquals(5, resolved.modulePath.size)
        // Only the allowlisted guest JAR plus the snapshotted contract test dir (no forbidden-host-dep-9.9.jar).
        val bootInfDir = cache.resolve("boot-inf")
        val extractedBootJars = Files.list(bootInfDir).use { stream -> stream.toList() }
        // Exactly 5 trusted runtime modules + 1 allowlisted guest JAR = 6 files.
        assertEquals(6, extractedBootJars.size)
        for (jar in extractedBootJars) {
            assertEquals(0x100, PosixPathTrust.unixMode(jar) and PosixPathTrust.FULL_MODE_MASK) // 0400
            assertTrue(jar in resolved.pinnedReadOnlyPaths)
        }
        assertFalse(resolved.guestClasspath.any { it.toString().contains("forbidden-host-dep") })
        assertTrue(resolved.pinnedSnapshotCount >= 6)

        // Second resolve reuses the exact same 0400 extracted JAR inodes.
        val resolvedAgain =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(fatJar),
                containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                cacheDirectory = cache,
            )
        assertEquals(resolved.modulePath, resolvedAgain.modulePath)
        assertEquals(resolved.pinnedReadOnlyPaths, resolvedAgain.pinnedReadOnlyPaths)
    }

    @Test
    fun `resolve rejects Spring Boot archive with symlink and path traversal entry`(
        @TempDir tempDir: Path,
    ) {
        val cache = tempDir.resolve("cache")
        val realFatJar = tempDir.resolve("real-boot.jar")
        createSyntheticSpringBootFatJar(
            target = realFatJar,
            moduleJars = emptyMap(),
            guestJars = mapOf("ok.jar" to buildPlainJarBytes("a.txt", "ok")),
            workerDepsTxt = "ok.jar\n",
        )
        val symlinkFatJar = Files.createSymbolicLink(tempDir.resolve("linked-boot.jar"), realFatJar)
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(symlinkFatJar),
                cacheDirectory = cache,
            )
        }

        val traversalJar = tempDir.resolve("traversal-boot.jar")
        ZipOutputStream(Files.newOutputStream(traversalJar)).use { out ->
            out.putNextEntry(ZipEntry("BOOT-INF/lib/../evil.jar"))
            out.write(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
            out.closeEntry()
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(traversalJar),
                cacheDirectory = cache,
            )
        }
    }

    @Test
    fun `resolve fails fast on merged Shadow or Shade uber-JAR with actionable diagnostic`(
        @TempDir tempDir: Path,
    ) {
        val uberJar = tempDir.resolve("app-all.jar")
        JarOutputStream(Files.newOutputStream(uberJar)).use { out ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            out.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(out)
            out.closeEntry()
            out.putNextEntry(JarEntry("io/mazewall/portal/Portals.class"))
            out.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
            out.closeEntry()
            out.putNextEntry(JarEntry("io/mazewall/platform/engine/NativeEngine.class"))
            out.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
            out.closeEntry()
        }

        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalClasspath.resolve(
                    contract = SamplePortalContract::class.java,
                    configured = listOf(uberJar),
                    cacheDirectory = tempDir.resolve("cache"),
                )
            }
        val msg = failure.message.orEmpty()
        assertTrue(msg.contains("Merged Shadow/Shade uber-JAR"), msg)
        assertTrue(msg.contains("--module-path"), msg)
        assertTrue(msg.contains("--guest-classpath"), msg)
        assertTrue(msg.contains("enable-native-access"), msg)
        assertTrue(msg.contains("bootJar"), msg)
        assertTrue(msg.contains("worker-deps.txt"), msg)
    }

    @Test
    fun `resolve snapshots exploded directory and never passes raw directory to guestClasspath`(
        @TempDir tempDir: Path,
    ) {
        val exploded = Files.createDirectories(tempDir.resolve("exploded-impl"))
        Files.createDirectories(exploded.resolve("com/example"))
        Files.writeString(exploded.resolve("com/example/Impl.txt"), "impl")
        val cache = tempDir.resolve("cache")

        val resolved =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(exploded),
                containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                cacheDirectory = cache,
            )
        assertTrue(resolved.guestClasspath.isNotEmpty())
        assertTrue(resolved.guestClasspath.none { Files.isDirectory(it, NOFOLLOW_LINKS) })
        assertTrue(resolved.guestClasspath.none { it.toRealPath() == exploded.toRealPath() })
        assertTrue(resolved.guestClasspath.all { it.toString().endsWith(".jar") })
        assertTrue(resolved.modulePath.size == 5)
    }

    @Test
    fun `PortalIsolateConfig builder exposes cacheDirectory and guestJarAllowlist`(
        @TempDir tempDir: Path,
    ) {
        val cache = tempDir.resolve("cache")
        val config =
            PortalIsolateConfig
                .builder()
                .cacheDirectory(cache)
                .guestJarAllowlist(setOf("impl-1.0.jar"))
                .build()
        assertEquals(cache, config.cacheDirectory)
        assertEquals(setOf("impl-1.0.jar"), config.guestJarAllowlist)
    }

    private fun createSyntheticSpringBootFatJar(
        target: Path,
        moduleJars: Map<String, ByteArray>,
        guestJars: Map<String, ByteArray>,
        workerDepsTxt: String?,
    ) {
        ZipOutputStream(Files.newOutputStream(target)).use { out ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            manifest.write(out)
            out.closeEntry()
            if (workerDepsTxt != null) {
                out.putNextEntry(ZipEntry("BOOT-INF/classes/META-INF/mazewall/worker-deps.txt"))
                out.write(workerDepsTxt.toByteArray(Charsets.UTF_8))
                out.closeEntry()
            }
            for ((name, bytes) in moduleJars) {
                out.putNextEntry(ZipEntry("BOOT-INF/lib/$name-1.0.0.jar"))
                out.write(bytes)
                out.closeEntry()
            }
            for ((fileName, bytes) in guestJars) {
                out.putNextEntry(ZipEntry("BOOT-INF/lib/$fileName"))
                out.write(bytes)
                out.closeEntry()
            }
        }
    }

    private fun buildNamedModuleJarBytes(moduleName: String): ByteArray {
        val moduleInfoBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("module-info")) { cb ->
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                        mb.requires(ModuleDesc.of("java.base"), ClassFile.ACC_MANDATED, null)
                    },
                )
            }
        val out = ByteArrayOutputStream()
        JarOutputStream(out).use { jar ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            jar.putNextEntry(JarEntry("module-info.class"))
            jar.write(moduleInfoBytes)
            jar.closeEntry()
        }
        return out.toByteArray()
    }

    private fun buildPlainJarBytes(
        entryName: String,
        content: String,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        JarOutputStream(out).use { jar ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            jar.putNextEntry(JarEntry(entryName))
            jar.write(content.toByteArray(Charsets.UTF_8))
            jar.closeEntry()
        }
        return out.toByteArray()
    }
}
