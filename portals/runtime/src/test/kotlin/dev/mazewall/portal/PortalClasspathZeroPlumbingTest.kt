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
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.classfile.attribute.ModuleAttribute
import java.lang.constant.ClassDesc
import java.lang.constant.ModuleDesc
import java.net.URLClassLoader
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
import javax.tools.ToolProvider

internal class PortalClasspathZeroPlumbingTest {
    @Test
    fun `allowlist supports version-resilient artifact prefixes and rejects unsafe patterns`() {
        val text =
            """
            # Version-resilient prefixes and exact JARs
            pdfbox-
            fontbox-3.0-
            exact-impl-1.2.3.jar # comment
            """.trimIndent()
        val parsed = PortalClasspath.parseWorkerDepsAllowlist(text.byteInputStream())
        assertEquals(setOf("pdfbox-", "fontbox-3.0-", "exact-impl-1.2.3.jar"), parsed)

        assertTrue(PortalClasspathSnapshots.matchesAllowlist("pdfbox-3.0.4.jar", parsed))
        assertTrue(PortalClasspathSnapshots.matchesAllowlist("pdfbox-3.0.4-SNAPSHOT.jar", parsed))
        assertTrue(PortalClasspathSnapshots.matchesAllowlist("fontbox-3.0-rc1.jar", parsed))
        assertTrue(PortalClasspathSnapshots.matchesAllowlist("exact-impl-1.2.3.jar", parsed))
        assertFalse(PortalClasspathSnapshots.matchesAllowlist("pdfbox.jar", parsed))
        assertFalse(PortalClasspathSnapshots.matchesAllowlist("pdfbox-.jar", parsed))
        assertFalse(PortalClasspathSnapshots.matchesAllowlist("other-pdfbox-3.0.4.jar", parsed))
        assertFalse(PortalClasspathSnapshots.matchesAllowlist("exact-impl-1.2.4.jar", parsed))

        val invalidEntries =
            listOf(
                "*",
                "*.jar",
                "pdfbox-*",
                "-",
                "--",
                ".jar",
                "../pdfbox-",
                "sub/pdfbox-",
                "a\\pdfbox-",
                "pdfbox-:foo",
                "pdfbox- bar",
                "not-a-jar.txt",
            )
        for (bad in invalidEntries) {
            assertThrows(IllegalArgumentException::class.java, {
                PortalClasspath.parseWorkerDepsAllowlist(bad.byteInputStream())
            }, "expected rejection for allowlist entry: $bad")
        }
    }

    @Test
    fun `Spring Boot extractor snapshots BOOT-INF classes into deterministic 0400 JAR and matches prefix allowlist`(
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
        ZipOutputStream(Files.newOutputStream(fatJar)).use { out ->
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            out.write("Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/classes/META-INF/mazewall/worker-deps.txt"))
            out.write("pdfbox-\n".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/classes/com/example/AppMarker.txt"))
            out.write("from-boot-inf-classes".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            for (moduleName in moduleNames) {
                out.putNextEntry(ZipEntry("BOOT-INF/lib/$moduleName-1.0.0.jar"))
                out.write(buildNamedModuleJarBytes(moduleName))
                out.closeEntry()
            }
            out.putNextEntry(ZipEntry("BOOT-INF/lib/pdfbox-3.0.4.jar"))
            out.write(buildPlainJarBytes("org/apache/pdfbox/PdfBox.txt", "pdfbox-3.0.4"))
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/secret-host-1.0.jar"))
            out.write(buildPlainJarBytes("com/example/HostOnly.txt", "secret"))
            out.closeEntry()
        }

        val resolved =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(fatJar),
                cacheDirectory = cache,
            )
        assertEquals(5, resolved.modulePath.size)
        val classesDir = cache.resolve("boot-inf-classes")
        val classesJars = Files.list(classesDir).use { it.toList() }
        assertEquals(1, classesJars.size)
        val classesJar = classesJars.single()
        assertEquals(0x100, PosixPathTrust.unixMode(classesJar) and PosixPathTrust.FULL_MODE_MASK)
        assertTrue(classesJar in resolved.guestClasspath)
        assertTrue(classesJar in resolved.pinnedReadOnlyPaths)
        ZipFile(classesJar.toFile()).use { zip ->
            val marker = zip.getEntry("com/example/AppMarker.txt")
            assertNotNull(marker)
            assertEquals("from-boot-inf-classes", zip.getInputStream(marker).readAllBytes().toString(Charsets.UTF_8))
        }

        val bootInfJars = Files.list(cache.resolve("boot-inf")).use { it.toList() }
        assertEquals(6, bootInfJars.size, "expected 5 trusted modules + pdfbox-3.0.4.jar")
        val pdfboxPresent =
            resolved.guestClasspath.any { jar ->
                ZipFile(jar.toFile()).use { it.getEntry("org/apache/pdfbox/PdfBox.txt") != null }
            }
        val secretPresent =
            resolved.guestClasspath.any { jar ->
                ZipFile(jar.toFile()).use { it.getEntry("com/example/HostOnly.txt") != null }
            }
        assertTrue(pdfboxPresent, "expected pdfbox-3.0.4.jar matched via 'pdfbox-' prefix")
        assertFalse(secretPresent, "unlisted secret-host-1.0.jar must not be extracted")

        // Second resolve reuses exact pinned inode for BOOT-INF/classes snapshot.
        val resolvedAgain =
            PortalClasspath.resolve(
                contract = SamplePortalContract::class.java,
                configured = listOf(fatJar),
                cacheDirectory = cache,
            )
        assertEquals(FileIdentity.read(classesJar), resolvedAgain.pinnedReadOnlyPaths[classesJar])
    }

    @Test
    fun `Spring Boot extractor rejects BOOT-INF classes zip-slip, duplicates, and shared extraction cap overflow`(
        @TempDir tempDir: Path,
    ) {
        val traversalJar = tempDir.resolve("classes-traversal.jar")
        ZipOutputStream(Files.newOutputStream(traversalJar)).use { out ->
            out.putNextEntry(ZipEntry("BOOT-INF/classes/../escape.class"))
            out.write("evil".toByteArray(Charsets.UTF_8))
            out.closeEntry()
        }
        assertThrows(IllegalArgumentException::class.java) {
            SpringBootArchiveExtractor.extract(traversalJar, newState(tempDir.resolve("c1")), includeGuests = true)
        }

        val dupClassesJar = tempDir.resolve("classes-dup.jar")
        writeStoredZipWithDuplicates(
            dupClassesJar,
            listOf(
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8),
                "BOOT-INF/classes/com/example/Dup.txt" to "v1".toByteArray(Charsets.UTF_8),
                "BOOT-INF/classes/com/example/Dup.txt" to "v2".toByteArray(Charsets.UTF_8),
            ),
        )
        val dupErr =
            assertThrows(IllegalArgumentException::class.java) {
                SpringBootArchiveExtractor.extract(dupClassesJar, newState(tempDir.resolve("c2")), includeGuests = true)
            }
        assertTrue(dupErr.message.orEmpty().contains("duplicate", ignoreCase = true), dupErr.message)

        // Cumulative extraction cap applies across BOOT-INF/lib + BOOT-INF/classes combined.
        val capJar = tempDir.resolve("shared-cap.jar")
        val libBytes = buildPlainJarBytes("lib.bin", "x".repeat(3_000))
        ZipOutputStream(Files.newOutputStream(capJar)).use { out ->
            out.putNextEntry(ZipEntry("BOOT-INF/lib/dep-1.0.jar"))
            out.write(libBytes)
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/classes/big.bin"))
            out.write("y".repeat(3_000).toByteArray(Charsets.UTF_8))
            out.closeEntry()
        }
        assertThrows(IllegalArgumentException::class.java) {
            SpringBootArchiveExtractor.extract(
                archivePath = capJar,
                state = newState(tempDir.resolve("c3"), allowlist = setOf("dep-")),
                includeGuests = true,
                maxTotalExtractedBytes = (libBytes.size + 1_000).toLong(),
            )
        }
    }

    @Test
    fun `ensureContractCodeSource snapshots sibling Gradle kotlin, java, and resources dirs when present and trusted`(
        @TempDir tempDir: Path,
    ) {
        val buildRoot = Files.createDirectories(tempDir.resolve("project/build"))
        val javaMain = Files.createDirectories(buildRoot.resolve("classes/java/main"))
        val kotlinMain = Files.createDirectories(buildRoot.resolve("classes/kotlin/main"))
        val resourcesMain = Files.createDirectories(buildRoot.resolve("resources/main"))
        val cache = tempDir.resolve("cache")

        // Compile a contract class directly into build/classes/java/main.
        val srcFile = tempDir.resolve("SiblingContract.java")
        Files.writeString(
            srcFile,
            """
            package sibling.demo;
            public interface SiblingContract {
                String ping(String value);
            }
            """.trimIndent(),
        )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, compiler.run(null, null, null, "-d", javaMain.toString(), srcFile.toString()))

        Files.createDirectories(kotlinMain.resolve("sibling/demo"))
        Files.writeString(kotlinMain.resolve("sibling/demo/KotlinSibling.txt"), "kotlin-side")
        Files.writeString(resourcesMain.resolve("app-resource.properties"), "mode=strict")

        val runtimeModules = discoverOrSynthesizeRuntimeModules(tempDir.resolve("synthetic-modules"))
        URLClassLoader(arrayOf(javaMain.toUri().toURL()), PortalClasspathZeroPlumbingTest::class.java.classLoader).use { loader ->
            val contractClass = loader.loadClass("sibling.demo.SiblingContract")
            val resolved =
                PortalClasspath.resolve(
                    contract = contractClass,
                    configured = runtimeModules,
                    cacheDirectory = cache,
                )
            val entryNames =
                resolved.guestClasspath.flatMap { jar ->
                    ZipFile(jar.toFile()).use { zf ->
                        zf
                        .entries()
                        .asSequence()
                        .map(ZipEntry::getName)
                        .toList()
                    }
                }
            assertTrue("sibling/demo/SiblingContract.class" in entryNames, "missing java main snapshot: $entryNames")
            assertTrue("sibling/demo/KotlinSibling.txt" in entryNames, "missing kotlin sibling snapshot: $entryNames")
            assertTrue("app-resource.properties" in entryNames, "missing resources sibling snapshot: $entryNames")
            assertTrue(resolved.guestClasspath.none { Files.isDirectory(it, NOFOLLOW_LINKS) })
        }

        // Untrusted world-writable sibling directory must be skipped, not snapshotted.
        Files.setPosixFilePermissions(resourcesMain, PosixFilePermissions.fromString("rwxrwxrwx"))
        try {
            URLClassLoader(arrayOf(javaMain.toUri().toURL()), PortalClasspathZeroPlumbingTest::class.java.classLoader).use { loader ->
                val contractClass = loader.loadClass("sibling.demo.SiblingContract")
                val resolved =
                    PortalClasspath.resolve(
                        contract = contractClass,
                        configured = runtimeModules,
                        cacheDirectory = tempDir.resolve("cache-untrusted"),
                    )
                val entryNames =
                    resolved.guestClasspath.flatMap { jar ->
                        ZipFile(jar.toFile()).use { zf ->
                            zf
                            .entries()
                            .asSequence()
                            .map(ZipEntry::getName)
                            .toList()
                        }
                    }
                assertTrue("sibling/demo/KotlinSibling.txt" in entryNames)
                assertFalse("app-resource.properties" in entryNames, "world-writable sibling resources dir must not be snapshotted")
            }
        } finally {
            Files.setPosixFilePermissions(resourcesMain, PosixFilePermissions.fromString("rwxr-xr-x"))
        }
    }

    private fun newState(
        cacheDir: Path,
        allowlist: Set<String> = emptySet(),
    ): PortalClasspathResolutionState =
        PortalClasspathResolutionState(
            strictMode = true,
            trust = ClasspathTrustContext.currentProcess(),
            currentUid = PosixPathTrust.currentUid(),
            cache = LazyPortalCacheRoot(cacheDir),
            explicitAllowlist = allowlist,
            contractClassLoader = SamplePortalContract::class.java.classLoader,
        )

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
}
