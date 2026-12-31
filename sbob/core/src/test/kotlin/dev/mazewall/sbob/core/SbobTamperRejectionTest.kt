package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class SbobTamperRejectionTest {
    @Test
    fun `sealed Fat JAR and EXTRACTED_LAUNCHER share canonical SHA-256 and reject every tampering vector with 21`(
        @TempDir tmp: Path,
    ) {
        val inputJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("tamper-base.jar")) {}
        val sealedJar = tmp.resolve("sealed.jar")
        val adapter =
            SyntheticSpringJarBuilder.testAdapter(
                preSealFn = { entries, _ ->
                    entries["BOOT-INF/classes/framework.properties"] = "framework.aot.enabled=true\n".toByteArray(StandardCharsets.UTF_8)
                },
                extractFn = { _, _ ->
                    FrameworkContribution(
                        entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                        requiredRuntimeProperties = mapOf("framework.aot.enabled" to "true"),
                        runtimePropertiesResourcePaths = listOf("BOOT-INF/classes/framework.properties"),
                    )
                },
            )
        val genResult = JarSealer.sealFatJar(inputJar, sealedJar, GeneratorOptions(frameworkAdapters = listOf(adapter)))

        val verifiedBundle = SealVerifier.loadVerifiedFatJar(sealedJar)
        assertEquals(genResult.canonicalContentSha256, verifiedBundle.sealManifest.subject.canonicalContentSha256)
        assertEquals(dev.mazewall.sbob.schema.PackagingLayout.FAT_JAR, verifiedBundle.layout)
        assertTrue(verifiedBundle.allowedClasses.contains("com/acme/orders/OrderApplication"))
        assertTrue(verifiedBundle.loaderClassDigests.containsKey("org/springframework/boot/loader/launch/JarLauncher"))
        assertEquals("true", verifiedBundle.archiveRuntimeProperties["framework.aot.enabled"])

        val extractedDir = tmp.resolve("extracted")
        extractZip(sealedJar, extractedDir)
        assertTrue(Files.isRegularFile(extractedDir.resolve("BOOT-INF/classes/framework.properties")))
        val verifiedExtracted = SealVerifier.loadVerifiedExtractedLauncher(extractedDir, requireReadOnlyMount = false)
        assertEquals(dev.mazewall.sbob.schema.PackagingLayout.EXTRACTED_LAUNCHER, verifiedExtracted.layout)
        assertEquals(verifiedBundle.sealManifest.subject.canonicalContentSha256, verifiedExtracted.sealManifest.subject.canonicalContentSha256)

        val explodedUniverse = ExplodedAotUniverse.openExtractedLauncher(extractedDir)
        assertEquals(genResult.canonicalContentSha256, explodedUniverse.canonicalContentSha256)

        assertTamperFails21 {
            val mutated = tmp.resolve("tamper-proxies.jar")
            rewriteZipReplacing(sealedJar, mutated, mapOf(SbobSealManifest.PATH_PROXIES_ALLOW to "com/evil/Proxy\n".toByteArray()))
            SealVerifier.verifyFatJar(mutated)
        }
        assertTamperFails21 {
            val mutated = tmp.resolve("tamper-loader.jar")
            rewriteZipReplacing(
                sealedJar,
                mutated,
                mapOf(SbobSealManifest.PATH_LOADER_SHA256 to ("0".repeat(64) + "  x\n").toByteArray()),
            )
            SealVerifier.verifyFatJar(mutated)
        }
        assertTamperFails21 {
            val extraFile = tmp.resolve("tamper-extra-sbob.jar")
            rewriteZipReplacing(sealedJar, extraFile, mapOf("META-INF/sbob/smuggled.txt" to "hi".toByteArray()))
            SealVerifier.verifyFatJar(extraFile)
        }
        assertTamperFails21 {
            val dupEntry = tmp.resolve("tamper-dup.jar")
            writeDuplicateEntryZip(sealedJar, dupEntry, SbobSealManifest.PATH_PROXIES_ALLOW)
            SealVerifier.verifyFatJar(dupEntry)
        }
        assertTamperFails21 {
            val symlinkedDir = tmp.resolve("extracted-symlink")
            extractZip(sealedJar, symlinkedDir)
            Files.createSymbolicLink(symlinkedDir.resolve("BOOT-INF/evil-link"), extractedDir.resolve("META-INF/MANIFEST.MF"))
            SealVerifier.verifyExtractedLauncher(symlinkedDir, requireReadOnlyMount = false)
        }
    }

    @Test
    fun `JarSealer rejects unsupported layouts, applies adapter deletions, rejects forbidden keys, and strips ZIP comments`(
        @TempDir tmp: Path,
    ) {
        val inputJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("sealer-base.jar")) {
            resource("BOOT-INF/classes/drop-me.txt", "stale")
        }

        val nativeEx =
            assertThrows(SbobFailureException::class.java) {
                JarSealer.sealFatJar(
                    inputJar,
                    tmp.resolve("never-native.jar"),
                    GeneratorOptions(packagingLayout = dev.mazewall.sbob.schema.PackagingLayout.NATIVE_BINARY),
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, nativeEx.exitCode)

        val cpEx =
            assertThrows(SbobFailureException::class.java) {
                JarSealer.sealFatJar(
                    inputJar,
                    tmp.resolve("never-cp.jar"),
                    GeneratorOptions(packagingLayout = dev.mazewall.sbob.schema.PackagingLayout.CLASSPATH_DIR),
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, cpEx.exitCode)

        // Append an archive comment and verify JarSealer strips it and honors adapter deletions
        val commentedInput = tmp.resolve("commented-input.jar")
        val raw = Files.readAllBytes(inputJar)
        val comment = "legacy-comment".toByteArray(StandardCharsets.UTF_8)
        val withComment = raw.copyOf(raw.size + comment.size)
        comment.copyInto(withComment, raw.size)
        java.nio.ByteBuffer
            .wrap(withComment)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN)
            .putShort(raw.size - 22 + 20, comment.size.toShort())
        Files.write(commentedInput, withComment)

        val deletingAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "delete-stale",
                preSealFn = { entries, _ ->
                    entries.remove("BOOT-INF/classes/drop-me.txt")
                    entries["BOOT-INF/classes/added.txt"] = "fresh".toByteArray(StandardCharsets.UTF_8)
                },
            )
        val sealedOut = tmp.resolve("cleaned-sealed.jar")
        JarSealer.sealFatJar(commentedInput, sealedOut, GeneratorOptions(frameworkAdapters = listOf(deletingAdapter)))
        ZipFile(sealedOut.toFile()).use { zf ->
            assertEquals(null, zf.getEntry("BOOT-INF/classes/drop-me.txt"))
            assertEquals(
                "fresh",
                zf
                    .getInputStream(zf.getEntry("BOOT-INF/classes/added.txt"))
                    .readAllBytes()
                    .toString(StandardCharsets.UTF_8),
            )
        }
        assertEquals(dev.mazewall.sbob.schema.PackagingLayout.FAT_JAR, SealVerifier.loadVerifiedFatJar(sealedOut).layout)

        val badKeyAdapter =
            SyntheticSpringJarBuilder.testAdapter(
                id = "bad-key",
                preSealFn = { entries, _ -> entries["META-INF/sbob/evil.txt"] = "x".toByteArray(StandardCharsets.UTF_8) },
            )
        assertTamperFails21 {
            JarSealer.sealFatJar(inputJar, tmp.resolve("never-bad-key.jar"), GeneratorOptions(frameworkAdapters = listOf(badKeyAdapter)))
        }
    }

    private fun assertTamperFails21(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, ex.exitCode)
    }

    private fun extractZip(
        zipPath: Path,
        dest: Path,
    ) {
        Files.createDirectories(dest)
        ZipFile(zipPath.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                if (!entry.isDirectory) {
                    val out = dest.resolve(entry.name)
                    Files.createDirectories(out.parent)
                    zf.getInputStream(entry).use { Files.copy(it, out) }
                }
            }
        }
    }

    private fun rewriteZipReplacing(
        source: Path,
        dest: Path,
        overrides: Map<String, ByteArray>,
    ) {
        val remaining = overrides.toMutableMap()
        ZipOutputStream(Files.newOutputStream(dest)).use { zos ->
            ZipFile(source.toFile()).use { zf ->
                val enum = zf.entries()
                while (enum.hasMoreElements()) {
                    val entry = enum.nextElement()
                    if (!entry.isDirectory) {
                        val content = remaining.remove(entry.name) ?: zf.getInputStream(entry).use { it.readAllBytes() }
                        zos.putNextEntry(ZipEntry(entry.name))
                        zos.write(content)
                        zos.closeEntry()
                    }
                }
            }
            for ((path, content) in remaining) {
                zos.putNextEntry(ZipEntry(path))
                zos.write(content)
                zos.closeEntry()
            }
        }
    }

    private fun writeDuplicateEntryZip(
        source: Path,
        dest: Path,
        duplicatedPath: String,
    ) {
        val placeholderPath = duplicatedPath.dropLast(1) + "~"
        val baos = java.io.ByteArrayOutputStream()
        var dupContent = ByteArray(0)
        ZipOutputStream(baos).use { zos ->
            ZipFile(source.toFile()).use { zf ->
                val enum = zf.entries()
                while (enum.hasMoreElements()) {
                    val entry = enum.nextElement()
                    if (!entry.isDirectory) {
                        val bytes = zf.getInputStream(entry).use { it.readAllBytes() }
                        if (entry.name == duplicatedPath) {
                            dupContent = bytes
                        }
                        zos.putNextEntry(ZipEntry(entry.name))
                        zos.write(bytes)
                        zos.closeEntry()
                    }
                }
            }
            zos.putNextEntry(ZipEntry(placeholderPath))
            val extraBytes = if (dupContent.isEmpty()) "extra".toByteArray(StandardCharsets.UTF_8) else dupContent
            zos.write(extraBytes)
            zos.closeEntry()
        }
        val raw = baos.toByteArray()
        val needle = placeholderPath.toByteArray(StandardCharsets.UTF_8)
        val replacement = duplicatedPath.toByteArray(StandardCharsets.UTF_8)
        for (i in 0..(raw.size - needle.size)) {
            if (raw.sliceArray(i until i + needle.size).contentEquals(needle)) {
                replacement.copyInto(raw, destinationOffset = i)
            }
        }
        Files.write(dest, raw)
    }
}
