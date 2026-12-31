@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.LazyPortalCacheRoot
import dev.mazewall.portal.spi.PortalClasspathResolutionState
import dev.mazewall.portal.spi.PortalClasspathSnapshots
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.SpringBootArchiveExtractor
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
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

internal interface SamplePortalContract {
    fun ping(input: String): String
}

internal fun discoverOrSynthesizeRuntimeModules(
    dir: Path,
    containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    cacheDirectory: Path? = null,
): List<Path> =
    if (System.getProperty("dev.mazewall.test") == "true" &&
        !System.getProperty("dev.mazewall.portal.worker.classpath").isNullOrBlank()
    ) {
        PortalClasspath.discoverRuntimeModules(containmentPolicy, cacheDirectory)
    } else {
        buildSyntheticRuntimeModuleJars(dir)
    }

internal fun buildSyntheticRuntimeModuleJars(dir: Path): List<Path> {
    Files.createDirectories(dir)
    val names =
        listOf(
            "dev.mazewall.platform",
            "dev.mazewall.enforcer",
            "dev.mazewall.portal.runtime",
            "dev.mazewall.portal.worker",
            "kotlin.stdlib",
        )
    return names.map { name ->
        val moduleInfoBytes =
            ClassFile.of().build(ClassDesc.ofInternalName("module-info")) { cb ->
                cb.withFlags(ClassFile.ACC_MODULE)
                cb.with(
                    ModuleAttribute.of(ModuleDesc.of(name)) { mb ->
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
        val jarPath = Files.write(dir.resolve("$name-1.0.0.jar"), out.toByteArray())
        Files.setPosixFilePermissions(jarPath, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
        jarPath
    }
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
                "dev.mazewall.platform",
                "dev.mazewall.enforcer",
                "dev.mazewall.portal.runtime",
                "dev.mazewall.portal.worker",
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
            out.putNextEntry(JarEntry("dev/mazewall/portal/Portals.class"))
            out.write(byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xBA.toByte(), 0xBE.toByte()))
            out.closeEntry()
            out.putNextEntry(JarEntry("dev/mazewall/platform/engine/NativeEngine.class"))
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
        val modulesDir = Files.createDirectories(tempDir.resolve("modules"))
        val packagedModules =
            MAZEWALL_RUNTIME_MODULE_NAMES.dropLast(1).map { name ->
                val jarPath = Files.write(modulesDir.resolve("$name-1.0.0.jar"), buildNamedModuleJarBytes(name))
                Files.setPosixFilePermissions(jarPath, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
                jarPath
            }
        val explodedModule = Files.createDirectories(tempDir.resolve("exploded-module"))
        Files.write(explodedModule.resolve("module-info.class"), buildModuleInfoBytes(MAZEWALL_RUNTIME_MODULE_NAMES.last()))
        val exploded = Files.createDirectories(tempDir.resolve("exploded-impl"))
        Files.createDirectories(exploded.resolve("com/example"))
        Files.writeString(exploded.resolve("com/example/Impl.txt"), "impl")
        val cache = tempDir.resolve("cache")

        val resolved =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = packagedModules + listOf(explodedModule, exploded),
                containmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
                cacheDirectory = cache,
            )
        assertTrue(resolved.guestClasspath.isNotEmpty())
        assertTrue(resolved.guestClasspath.none { Files.isDirectory(it, NOFOLLOW_LINKS) })
        assertTrue(resolved.guestClasspath.none { it.toRealPath() == exploded.toRealPath() })
        assertTrue(resolved.guestClasspath.all { it.toString().endsWith(".jar") })
        assertEquals(5, resolved.modulePath.size)
        assertTrue(resolved.modulePath.none { Files.isDirectory(it, NOFOLLOW_LINKS) })
        assertTrue(resolved.modulePath.all { it.toString().endsWith(".jar") })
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

    @Test
    fun `SpringBootArchiveExtractor fails closed on duplicate BOOT-INF lib entry names`(
        @TempDir tempDir: Path,
    ) {
        val dupFatJar = tempDir.resolve("dup-boot.jar")
        val jarA = buildPlainJarBytes("com/example/A.txt", "first")
        val jarB = buildPlainJarBytes("com/example/B.txt", "second")
        writeStoredZipWithDuplicates(
            dupFatJar,
            listOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8),
                "BOOT-INF/lib/dup-dep-1.0.jar" to jarA,
                "BOOT-INF/lib/dup-dep-1.0.jar" to jarB,
            ),
        )
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                PortalClasspath.resolve(
                    contract = SamplePortalContract::class.java,
                    configured = listOf(dupFatJar),
                    cacheDirectory = tempDir.resolve("cache"),
                    guestJarAllowlist = setOf("dup-dep-1.0.jar"),
                )
            }
        assertTrue(failure.message.orEmpty().contains("duplicate", ignoreCase = true), failure.message)
    }

    @Test
    fun `SpringBootArchiveExtractor scans modules in-stream within MAX_NESTED_SCAN_BYTES without writing non-Mazewall modular JARs`(
        @TempDir tempDir: Path,
    ) {
        val fatJar = tempDir.resolve("stream-scan-boot.jar")
        val cache = tempDir.resolve("cache")
        val nonMazewallMod = buildNamedModuleJarBytes("com.example.thirdparty")
        val versionedKotlinStdlib = buildVersionedNamedModuleJarBytes("kotlin.stdlib", release = 9)
        val paddedTrustedMod = buildPaddedModuleJarBytes("dev.mazewall.platform", paddingBytes = 8_192)
        ZipOutputStream(Files.newOutputStream(fatJar)).use { out ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            manifest.write(out)
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/thirdparty-1.0.jar"))
            out.write(nonMazewallMod)
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/kotlin-stdlib-2.3.jar"))
            out.write(versionedKotlinStdlib)
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/padded-platform.jar"))
            out.write(paddedTrustedMod)
            out.closeEntry()
        }

        // In-stream reader rejects non-Mazewall module, discovers versioned kotlin.stdlib, and stops when scan limit exceeded.
        ZipFile(fatJar.toFile()).use { zip ->
            assertNull(SpringBootArchiveExtractor.readTrustedModuleNameInStream(zip, zip.getEntry("BOOT-INF/lib/thirdparty-1.0.jar")))
            assertEquals(
                "kotlin.stdlib",
                SpringBootArchiveExtractor.readTrustedModuleNameInStream(zip, zip.getEntry("BOOT-INF/lib/kotlin-stdlib-2.3.jar")),
            )
            assertNull(
                SpringBootArchiveExtractor.readTrustedModuleNameInStream(
                    zip,
                    zip.getEntry("BOOT-INF/lib/padded-platform.jar"),
                    maxScanBytes = 2_048L,
                ),
            )
            assertEquals(
                "dev.mazewall.platform",
                SpringBootArchiveExtractor.readTrustedModuleNameInStream(
                    zip,
                    zip.getEntry("BOOT-INF/lib/padded-platform.jar"),
                    maxScanBytes = 64_000L,
                ),
            )
        }

        // Extracting with a small nested scan limit skips both thirdparty-1.0.jar and padded-platform.jar without writing them to disk.
        val uid = PosixPathTrust.currentUid()
        val state =
            PortalClasspathResolutionState(
                strictMode = true,
                trust = ClasspathTrustContext.currentProcess(),
                currentUid = uid,
                cache = LazyPortalCacheRoot(cache),
                explicitAllowlist = emptySet(),
                contractClassLoader = SamplePortalContract::class.java.classLoader,
            )
        SpringBootArchiveExtractor.extract(
            archivePath = fatJar,
            state = state,
            includeGuests = true,
            maxNestedScanBytes = 2_048L,
        )
        assertEquals(setOf("kotlin.stdlib"), state.trustedByModule.keys)
        val extracted = Files.list(cache.resolve("boot-inf")).use { it.toList() }
        assertEquals(1, extracted.size, "non-Mazewall and over-scan-limit modular JARs must not be written to disk")
    }

    @Test
    fun `SpringBootArchiveExtractor enforces cumulative MAX_TOTAL_EXTRACTED_BYTES across BOOT-INF lib entries`(
        @TempDir tempDir: Path,
    ) {
        val fatJar = tempDir.resolve("cumul-boot.jar")
        val cache = tempDir.resolve("cache")
        val jar1 = buildPlainJarBytes("data1.bin", "a".repeat(3_000))
        val jar2 = buildPlainJarBytes("data2.bin", "b".repeat(3_000))
        createSyntheticSpringBootFatJar(
            target = fatJar,
            moduleJars = emptyMap(),
            guestJars = mapOf("g1.jar" to jar1, "g2.jar" to jar2),
            workerDepsTxt = "g1.jar\ng2.jar\n",
        )
        val state =
            PortalClasspathResolutionState(
                strictMode = true,
                trust = ClasspathTrustContext.currentProcess(),
                currentUid = PosixPathTrust.currentUid(),
                cache = LazyPortalCacheRoot(cache),
                explicitAllowlist = emptySet(),
                contractClassLoader = SamplePortalContract::class.java.classLoader,
            )
        val maxTotal = (jar1.size + jar2.size - 10).toLong()
        val failure =
            assertThrows(IllegalArgumentException::class.java) {
                SpringBootArchiveExtractor.extract(
                    archivePath = fatJar,
                    state = state,
                    includeGuests = true,
                    maxTotalExtractedBytes = maxTotal,
                )
            }
        assertTrue(failure.message.orEmpty().contains("exceed"), failure.message)
    }

    @Test
    fun `moveWithoutReplacing uses createLink and preserves pinned destination inode without overwriting`(
        @TempDir tempDir: Path,
    ) {
        val dest = tempDir.resolve("pinned.jar")
        Files.writeString(dest, "pinned-v1")
        Files.setPosixFilePermissions(dest, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
        val pinnedIdentity = requireNotNull(FileIdentity.read(dest))

        val staging = tempDir.resolve(".staging.jar")
        Files.writeString(staging, "replacement-v2")
        Files.setPosixFilePermissions(staging, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)

        val moved = PortalClasspathSnapshots.moveWithoutReplacing(staging, dest)
        assertFalse(moved, "existing destination must not be replaced")
        assertFalse(Files.exists(staging, NOFOLLOW_LINKS), "staging file must be cleaned up on collision")
        assertEquals(pinnedIdentity, FileIdentity.read(dest), "pinned destination inode must remain unchanged")
        assertEquals("pinned-v1", Files.readString(dest))
    }

    @Test
    fun `resolveDefaultCacheDirectory verifies tmp fallback ancestor chain and 0700 non-symlink owner dir`(
        @TempDir tempDir: Path,
    ) {
        val uid = PosixPathTrust.currentUid()
        val trustedTmp = Files.createDirectory(tempDir.resolve("trusted-tmp"), PosixPathTrust.privateDirectoryAttributes())

        // Non-existent fallback under trusted tmpDir succeeds.
        val resolved =
            PortalClasspath.resolveDefaultCacheDirectory(
                configuredProperty = null,
                xdgCacheHome = null,
                userHome = null,
                tmpDir = trustedTmp.toString(),
                uid = uid,
            )
        assertEquals(trustedTmp.resolve("mazewall-portal-classpath-$uid"), resolved)

        // Pre-existing valid 0700 owner directory succeeds.
        Files.createDirectory(resolved, PosixPathTrust.privateDirectoryAttributes())
        assertEquals(
            resolved,
            PortalClasspath.resolveDefaultCacheDirectory(null, null, null, trustedTmp.toString(), uid),
        )

        // Pre-existing 0755 fallback dir fails closed.
        Files.setPosixFilePermissions(resolved, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.resolveDefaultCacheDirectory(null, null, null, trustedTmp.toString(), uid)
        }

        // Pre-existing symlink fallback fails closed.
        Files.delete(resolved)
        val decoy = Files.createDirectory(tempDir.resolve("decoy"), PosixPathTrust.privateDirectoryAttributes())
        Files.createSymbolicLink(resolved, decoy)
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.resolveDefaultCacheDirectory(null, null, null, trustedTmp.toString(), uid)
        }

        // Untrusted group-writable tmpDir ancestor fails closed.
        val untrustedTmp = Files.createDirectory(tempDir.resolve("untrusted-tmp"))
        Files.setPosixFilePermissions(untrustedTmp, PosixFilePermissions.fromString("rwxrwx---"))
        assertThrows(IllegalArgumentException::class.java) {
            PortalClasspath.resolveDefaultCacheDirectory(null, null, null, untrustedTmp.toString(), uid)
        }
    }

    private fun buildVersionedNamedModuleJarBytes(
        moduleName: String,
        release: Int,
    ): ByteArray {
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
            val manifest =
                Manifest().apply {
                    mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                    mainAttributes.putValue("Multi-Release", "true")
                }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            jar.putNextEntry(JarEntry("META-INF/versions/$release/module-info.class"))
            jar.write(moduleInfoBytes)
            jar.closeEntry()
        }
        return out.toByteArray()
    }

    private fun buildPaddedModuleJarBytes(
        moduleName: String,
        paddingBytes: Int,
    ): ByteArray {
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
            jar.putNextEntry(JarEntry("padding.bin"))
            jar.write(ByteArray(paddingBytes) { (it and 0x7F).toByte() })
            jar.closeEntry()
            jar.putNextEntry(JarEntry("module-info.class"))
            jar.write(moduleInfoBytes)
            jar.closeEntry()
        }
        return out.toByteArray()
    }

    private fun writeStoredZipWithDuplicates(
        zipPath: Path,
        entries: List<Pair<String, ByteArray>>,
    ) {
        val localOut = ByteArrayOutputStream()
        val centralOut = ByteArrayOutputStream()
        for ((name, data) in entries) {
            val nameBytes = name.toByteArray(Charsets.UTF_8)
            val crc = CRC32().apply { update(data) }.value.toInt()
            val localOffset = localOut.size()
            val lfh =
                ByteBuffer.allocate(30).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0x04034b50)
                    putShort(20)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(crc)
                    putInt(data.size)
                    putInt(data.size)
                    putShort(nameBytes.size.toShort())
                    putShort(0)
                }
            localOut.write(lfh.array())
            localOut.write(nameBytes)
            localOut.write(data)
            val cdh =
                ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putInt(0x02014b50)
                    putShort(20)
                    putShort(20)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(crc)
                    putInt(data.size)
                    putInt(data.size)
                    putShort(nameBytes.size.toShort())
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putShort(0)
                    putInt(0)
                    putInt(localOffset)
                }
            centralOut.write(cdh.array())
            centralOut.write(nameBytes)
        }
        val cdOffset = localOut.size()
        val cdBytes = centralOut.toByteArray()
        val eocd =
            ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN).apply {
                putInt(0x06054b50)
                putShort(0)
                putShort(0)
                putShort(entries.size.toShort())
                putShort(entries.size.toShort())
                putInt(cdBytes.size)
                putInt(cdOffset)
                putShort(0)
            }
        val full = ByteArrayOutputStream()
        full.write(localOut.toByteArray())
        full.write(cdBytes)
        full.write(eocd.array())
        Files.write(zipPath, full.toByteArray())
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

    private fun buildModuleInfoBytes(moduleName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName("module-info")) { cb ->
            cb.withFlags(ClassFile.ACC_MODULE)
            cb.with(
                ModuleAttribute.of(ModuleDesc.of(moduleName)) { mb ->
                    mb.requires(ModuleDesc.of("java.base"), ClassFile.ACC_MANDATED, null)
                },
            )
        }

    private fun buildNamedModuleJarBytes(moduleName: String): ByteArray {
        val moduleInfoBytes = buildModuleInfoBytes(moduleName)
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

    private companion object {
        val MAZEWALL_RUNTIME_MODULE_NAMES =
            listOf(
                "dev.mazewall.platform",
                "dev.mazewall.enforcer",
                "dev.mazewall.portal.runtime",
                "dev.mazewall.portal.worker",
            )
    }
}
