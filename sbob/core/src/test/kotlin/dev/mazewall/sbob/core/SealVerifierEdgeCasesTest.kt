package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.Elf64Support
import dev.mazewall.sbob.core.internal.UniverseScanner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SealVerifierEdgeCasesTest {
    private fun sealSampleFatJar(
        tmp: Path,
        name: String = "sample.jar",
    ): Path {
        val raw = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("raw-$name")) {}
        val sealed = tmp.resolve(name)
        JarSealer.sealFatJar(raw, sealed)
        return sealed
    }

    private fun readZipMap(zipPath: Path): TreeMap<String, ByteArray> {
        val map = TreeMap<String, ByteArray>()
        java.util.zip.ZipFile(zipPath.toFile()).use { zf ->
            val en = zf.entries()
            while (en.hasMoreElements()) {
                val entry = en.nextElement()
                if (!entry.isDirectory) {
                    map[entry.name] = zf.getInputStream(entry).readAllBytes()
                }
            }
        }
        return map
    }

    private fun writeZip(
        path: Path,
        entries: Map<String, ByteArray>,
    ) {
        ZipOutputStream(Files.newOutputStream(path)).use { zos ->
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    private fun writeExtracted(
        dir: Path,
        entries: Map<String, ByteArray>,
    ) {
        for ((name, bytes) in entries) {
            val target = dir.resolve(name)
            target.parent?.let { Files.createDirectories(it) }
            Files.write(target, bytes)
        }
    }

    private fun rebindHashes(
        entries: TreeMap<String, ByteArray>,
        overrideSeal: (SbobSealManifest) -> SbobSealManifest = { it },
        overrideJvm: (SbobJvmProfile) -> SbobJvmProfile = { it },
        canonicalOverride: String? = null,
    ) {
        val canonical = canonicalOverride ?: UniverseScanner.computeCanonicalHash(entries)
        val classesBytes = entries.getValue(SbobSealManifest.PATH_CLASSES_ALLOW)
        val proxiesBytes = entries.getValue(SbobSealManifest.PATH_PROXIES_ALLOW)
        val loaderBytes = entries.getValue(SbobSealManifest.PATH_LOADER_SHA256)
        val origJvm = SbobJvmProfile.fromYaml(String(entries.getValue(SbobSealManifest.PATH_JVM_YAML), StandardCharsets.UTF_8))
        val updatedJvm =
            overrideJvm(
                origJvm.copy(
                    subject = origJvm.subject.copy(canonicalContentSha256 = canonical),
                    classUniverse =
                        origJvm.classUniverse.copy(
                            allowlistSha256 = Sha256.hex(classesBytes),
                            proxyAllowlistSha256 = Sha256.hex(proxiesBytes),
                            loaderDigestSha256 = Sha256.hex(loaderBytes),
                        ),
                ),
            )
        val jvmBytes = updatedJvm.toYaml().toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_JVM_YAML] = jvmBytes

        val origBase = RuntimeProfileCodec.fromYaml(String(entries.getValue(SbobSealManifest.PATH_BASE_YAML), StandardCharsets.UTF_8))
        val updatedAnnotations = LinkedHashMap(origBase.metadata.annotations)
        updatedAnnotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = canonical
        updatedAnnotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = Sha256.hex(jvmBytes)
        val updatedBase = origBase.copy(metadata = origBase.metadata.copy(annotations = updatedAnnotations))
        val baseBytes = RuntimeProfileCodec.toYaml(updatedBase).toByteArray(StandardCharsets.UTF_8)
        entries[SbobSealManifest.PATH_BASE_YAML] = baseBytes

        val payloads =
            linkedMapOf(
                SbobSealManifest.PATH_BASE_YAML to baseBytes,
                SbobSealManifest.PATH_JVM_YAML to jvmBytes,
                SbobSealManifest.PATH_CLASSES_ALLOW to classesBytes,
                SbobSealManifest.PATH_PROXIES_ALLOW to proxiesBytes,
                SbobSealManifest.PATH_LOADER_SHA256 to loaderBytes,
            )
        val artifacts =
            payloads.map { (path, bytes) ->
                SbobSealManifest.ArtifactEntry(
                    path = path,
                    role = SbobSealManifest.ROLE_BY_PATH.getValue(path),
                    sizeBytes = bytes.size.toLong(),
                    sha256 = Sha256.hex(bytes),
                )
            }
        val manifest =
            overrideSeal(
                SbobSealManifest(
                    subject = SbobSealManifest.Subject(jarName = "sample.jar", canonicalContentSha256 = canonical),
                    artifacts = artifacts,
                ),
            )
        entries[SbobSealManifest.PATH_SEAL_YAML] = manifest.toYaml().toByteArray(StandardCharsets.UTF_8)
    }

    private fun buildMinimalElf64(path: Path): Path {
        val elf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        elf.put(0, 0x7F)
        elf.put(1, 'E'.code.toByte())
        elf.put(2, 'L'.code.toByte())
        elf.put(3, 'F'.code.toByte())
        elf.put(4, 2) // ELFCLASS64
        elf.put(5, 1) // ELFDATA2LSB
        elf.put(6, 1) // EV_CURRENT
        elf.putShort(16, 2) // ET_EXEC
        elf.putShort(18, 62) // EM_X86_64
        elf.putInt(20, 1)
        elf.putLong(32, 64) // e_phoff
        elf.putShort(52, 64) // e_ehsize
        elf.putShort(54, 56) // e_phentsize
        elf.putShort(56, 1) // e_phnum
        // PT_LOAD program header at offset 64
        elf.putInt(64, 1) // p_type = PT_LOAD
        elf.putInt(68, 5) // p_flags = PF_R | PF_X
        elf.putLong(72, 0) // p_offset
        elf.putLong(80, 0x400000) // p_vaddr
        elf.putLong(88, 0x400000) // p_paddr
        elf.putLong(96, 128) // p_filesz
        elf.putLong(104, 128) // p_memsz
        elf.putLong(112, 0x1000) // p_align
        Files.write(path, elf.array())
        return path
    }

    private fun assertIntegrityFailure(block: () -> Unit): SbobFailureException {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, ex.exitCode)
        return ex
    }

    @Test
    fun `verifyFatJar rejects non-regular file outer signed jar and corrupt zip`(
        @TempDir tmp: Path,
    ) {
        val notFile = tmp.resolve("missing.jar")
        val missingEx = assertThrows(SbobFailureException::class.java) { SealVerifier.verifyFatJar(notFile) }
        assertEquals(ExitCode.ERR_INVALID_INPUT, missingEx.exitCode)
        val dirEx = assertThrows(SbobFailureException::class.java) { SealVerifier.verifyFatJar(tmp) }
        assertEquals(ExitCode.ERR_INVALID_INPUT, dirEx.exitCode)

        val sealed = sealSampleFatJar(tmp)
        val entries = readZipMap(sealed)
        entries["META-INF/SIG.SF"] = "Signature-Version: 1.0\n".toByteArray(StandardCharsets.UTF_8)
        val signedJar = tmp.resolve("signed.jar")
        writeZip(signedJar, entries)
        val signEx = assertThrows(SbobFailureException::class.java) { SealVerifier.verifyFatJar(signedJar) }
        assertEquals(ExitCode.ERR_SIGNED_JAR_UNSUPPORTED, signEx.exitCode)

        val corruptJar = tmp.resolve("corrupt.jar")
        val validBytes = Files.readAllBytes(sealed)
        // Corrupt the EOCD signature at the tail so ZipFile rejects the archive.
        validBytes[validBytes.size - 10] = (validBytes[validBytes.size - 10].toInt() xor 0xFF).toByte()
        Files.write(corruptJar, validBytes)
        assertIntegrityFailure { SealVerifier.verifyFatJar(corruptJar) }
    }

    @Test
    fun `verifyFatJar parses non-empty proxy tuples and verifyExtractedLauncher checks read-only mount`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)
        val entries = readZipMap(sealed)
        entries[SbobSealManifest.PATH_PROXIES_ALLOW] =
            "com/acme/Zeta,com/acme/Alpha\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(entries)

        val withProxiesJar = tmp.resolve("with-proxies.jar")
        writeZip(withProxiesJar, entries)
        val bundle = SealVerifier.loadVerifiedFatJar(withProxiesJar)
        assertEquals(setOf(listOf("com/acme/Alpha", "com/acme/Zeta")), bundle.allowedProxyTuples)
        assertEquals(bundle.sealManifest, SealVerifier.verifyFatJar(withProxiesJar))

        val appRoot = tmp.resolve("extracted")
        writeExtracted(appRoot, entries)
        val manifest = SealVerifier.verifyExtractedLauncher(appRoot, requireReadOnlyMount = false)
        assertEquals(bundle.sealManifest.subject.canonicalContentSha256, manifest.subject.canonicalContentSha256)

        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(appRoot, requireReadOnlyMount = true) }
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(tmp.resolve("absent-dir")) }
    }

    @Test
    fun `verifyFatJar detects missing required entry and CD vs local mismatch`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)
        val entries = readZipMap(sealed)
        entries.remove(SbobSealManifest.PATH_CLASSES_ALLOW)
        val missingEntryJar = tmp.resolve("missing-entry.jar")
        writeZip(missingEntryJar, entries)
        assertIntegrityFailure { SealVerifier.verifyFatJar(missingEntryJar) }

        val fullEntries = readZipMap(sealed)
        val mismatchJar = tmp.resolve("cd-mismatch.jar")
        writeZip(mismatchJar, fullEntries)
        val raw = Files.readAllBytes(mismatchJar)
        val target = "META-INF/MANIFEST.MF".toByteArray(StandardCharsets.UTF_8)
        val replacement = "META-INF/XANIFEST.MF".toByteArray(StandardCharsets.UTF_8)
        val firstIdx = findSubsequence(raw, target, 0)
        assertTrue(firstIdx >= 0)
        replacement.copyInto(raw, firstIdx)
        Files.write(mismatchJar, raw)
        assertIntegrityFailure { SealVerifier.verifyFatJar(mismatchJar) }
    }

    @Test
    fun `verifySealArtifacts rejects duplicate artifact set mismatch and size mismatch`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)

        val dupEntries = readZipMap(sealed)
        rebindHashes(dupEntries, overrideSeal = { seal -> seal.copy(artifacts = seal.artifacts + seal.artifacts.first()) })
        val dupRoot = tmp.resolve("dup-artifact")
        writeExtracted(dupRoot, dupEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(dupRoot) }

        val setMismatchEntries = readZipMap(sealed)
        rebindHashes(setMismatchEntries, overrideSeal = { seal -> seal.copy(artifacts = seal.artifacts.drop(1)) })
        val setRoot = tmp.resolve("set-mismatch")
        writeExtracted(setRoot, setMismatchEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(setRoot) }

        val sizeMismatchEntries = readZipMap(sealed)
        rebindHashes(
            sizeMismatchEntries,
            overrideSeal = { seal ->
                val patched = seal.artifacts.mapIndexed { i, entry -> if (i == 0) entry.copy(sizeBytes = entry.sizeBytes + 1) else entry }
                seal.copy(artifacts = patched)
            },
        )
        val sizeRoot = tmp.resolve("size-mismatch")
        writeExtracted(sizeRoot, sizeMismatchEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(sizeRoot) }
    }

    @Test
    fun `verifyAndParseLoaderDigests handles path=sha format malformed duplicate missing and extra loader classes`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)
        val baseEntries = readZipMap(sealed)
        val loaderPaths =
            baseEntries.keys
                .filter { it.startsWith("org/springframework/boot/loader/") && it.endsWith(".class") }
                .sorted()
        assertTrue(loaderPaths.isNotEmpty())
        val firstPath = loaderPaths.first()
        val firstSha = Sha256.hex(baseEntries.getValue(firstPath))

        val eqEntries = TreeMap(baseEntries)
        eqEntries[SbobSealManifest.PATH_LOADER_SHA256] = "$firstPath=$firstSha\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(eqEntries)
        val eqRoot = tmp.resolve("eq-loader")
        writeExtracted(eqRoot, eqEntries)
        val eqBundle = SealVerifier.loadVerifiedExtractedLauncher(eqRoot)
        assertEquals(firstSha, eqBundle.loaderClassDigests[firstPath.removeSuffix(".class")])

        val malformedEntries = TreeMap(baseEntries)
        malformedEntries[SbobSealManifest.PATH_LOADER_SHA256] = "not-a-valid-line\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(malformedEntries)
        val malformedRoot = tmp.resolve("malformed-loader")
        writeExtracted(malformedRoot, malformedEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(malformedRoot) }

        val dupEntries = TreeMap(baseEntries)
        dupEntries[SbobSealManifest.PATH_LOADER_SHA256] =
            "$firstSha  $firstPath\n$firstSha  $firstPath\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(dupEntries)
        val dupRoot = tmp.resolve("dup-loader")
        writeExtracted(dupRoot, dupEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(dupRoot) }

        val missingEntries = TreeMap(baseEntries)
        missingEntries[SbobSealManifest.PATH_LOADER_SHA256] =
            "$firstSha  org/springframework/boot/loader/Missing.class\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(missingEntries)
        val missingRoot = tmp.resolve("missing-loader")
        writeExtracted(missingRoot, missingEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(missingRoot) }

        val extraEntries = TreeMap(baseEntries)
        extraEntries["org/springframework/boot/loader/Extra.class"] = byteArrayOf(1, 2, 3)
        rebindHashes(extraEntries)
        val extraRoot = tmp.resolve("extra-loader")
        writeExtracted(extraRoot, extraEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(extraRoot) }

        val smuggledBytes = byteArrayOf(4, 5, 6)
        val smuggledPath = "com/acme/orders/SmuggledRoot.class"
        val smuggledEntries = TreeMap(baseEntries)
        smuggledEntries[smuggledPath] = smuggledBytes
        rebindHashes(smuggledEntries)
        val smuggledRoot = tmp.resolve("smuggled-root-ignored")
        writeExtracted(smuggledRoot, smuggledEntries)
        val smuggledBundle = SealVerifier.loadVerifiedExtractedLauncher(smuggledRoot)
        assertTrue(smuggledBundle.loaderClassDigests.keys.none { it == "com/acme/orders/SmuggledRoot" })

        val smuggledListedEntries = TreeMap(smuggledEntries)
        val smuggledSha = Sha256.hex(smuggledBytes)
        val baseLoaderText = String(baseEntries.getValue(SbobSealManifest.PATH_LOADER_SHA256), StandardCharsets.UTF_8)
        smuggledListedEntries[SbobSealManifest.PATH_LOADER_SHA256] =
            "$baseLoaderText$smuggledSha  $smuggledPath\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(smuggledListedEntries)
        val smuggledListedRoot = tmp.resolve("smuggled-root-listed")
        writeExtracted(smuggledListedRoot, smuggledListedEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(smuggledListedRoot) }
    }

    @Test
    fun `verifyNativeBinary rejects wrong runtimeKind layout and non-blank loader digests`(
        @TempDir tmp: Path,
    ) {
        val elf = buildMinimalElf64(tmp.resolve("app.elf"))
        val canonical = Elf64Support.inspect(elf, sectionName = null).canonicalBinarySha256
        val sealed = sealSampleFatJar(tmp)
        val jarEntries = readZipMap(sealed)

        val wrongKindEntries = TreeMap<String, ByteArray>()
        for (path in listOf(
            SbobSealManifest.PATH_BASE_YAML,
            SbobSealManifest.PATH_JVM_YAML,
            SbobSealManifest.PATH_CLASSES_ALLOW,
            SbobSealManifest.PATH_PROXIES_ALLOW,
            SbobSealManifest.PATH_LOADER_SHA256,
        )) {
            wrongKindEntries[path] = jarEntries.getValue(path)
        }
        wrongKindEntries[SbobSealManifest.PATH_LOADER_SHA256] = ByteArray(0)
        rebindHashes(wrongKindEntries, canonicalOverride = canonical)
        val wrongKindSeal = tmp.resolve("wrong-kind.sbob-seal")
        writeZip(wrongKindSeal, wrongKindEntries)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(elf, wrongKindSeal) }

        val nonBlankLoaderEntries = TreeMap(wrongKindEntries)
        nonBlankLoaderEntries[SbobSealManifest.PATH_LOADER_SHA256] = "abc  foo.class\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(
            nonBlankLoaderEntries,
            overrideJvm = { jvm ->
                jvm.copy(
                    runtimeKind = RuntimeKind.GRAALVM_NATIVE,
                    runtimeInvariants = jvm.runtimeInvariants.copy(allowedPackagingLayouts = listOf(PackagingLayout.NATIVE_BINARY)),
                )
            },
            canonicalOverride = canonical,
        )
        val nonBlankSeal = tmp.resolve("non-blank.sbob-seal")
        writeZip(nonBlankSeal, nonBlankLoaderEntries)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(elf, nonBlankSeal) }
    }

    @Test
    fun `verifyFatJar rejects non-empty EOCD comment and smuggled META-INF sbob directory`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)
        val raw = Files.readAllBytes(sealed)
        val comment = "comment".toByteArray(StandardCharsets.UTF_8)
        val withComment = raw.copyOf(raw.size + comment.size)
        comment.copyInto(withComment, raw.size)
        val eocdOffset = raw.size - 22
        ByteBuffer
            .wrap(withComment)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putShort(eocdOffset + 20, comment.size.toShort())
        val commentedJar = tmp.resolve("commented-sealed.jar")
        Files.write(commentedJar, withComment)
        assertIntegrityFailure { SealVerifier.verifyFatJar(commentedJar) }

        val entries = readZipMap(sealed)
        val smuggledDirJar = tmp.resolve("smuggled-sbob-dir.jar")
        ZipOutputStream(Files.newOutputStream(smuggledDirJar)).use { zos ->
            val dirEntry = ZipEntry("META-INF/sbob/evil/").apply {
                method = ZipEntry.STORED
                size = 0L
                compressedSize = 0L
                crc = 0L
            }
            zos.putNextEntry(dirEntry)
            zos.closeEntry()
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        assertIntegrityFailure { SealVerifier.verifyFatJar(smuggledDirJar) }

        val extractedDir = tmp.resolve("extracted-sbob-subdir")
        writeExtracted(extractedDir, entries)
        Files.createDirectories(extractedDir.resolve("META-INF/sbob/evil"))
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(extractedDir) }

        val signedDir = tmp.resolve("extracted-signed")
        writeExtracted(signedDir, entries)
        Files.writeString(signedDir.resolve("META-INF/CERT.SF"), "Signature-Version: 1.0\n", StandardCharsets.UTF_8)
        val signedEx = assertThrows(SbobFailureException::class.java) { SealVerifier.verifyExtractedLauncher(signedDir) }
        assertEquals(ExitCode.ERR_SIGNED_JAR_UNSUPPORTED, signedEx.exitCode)
    }

    @Test
    fun `verifyExtractedLauncher rejects allowlist injection, tampered YAML, malformed properties, and wrong runtimeKind`(
        @TempDir tmp: Path,
    ) {
        val sealed = sealSampleFatJar(tmp)
        val baseEntries = readZipMap(sealed)

        val badClassPayloads =
            listOf(
                "com/acme/A\r\ncom/evil/B\n",
                "com/acme/A\u0000com/evil/B\n",
                "com/acme/A com/evil/B\n",
                "com/acme/A,com/evil/B\n",
                "com/acme/A\n\ncom/evil/B\n",
                "\n",
            )
        for ((idx, payload) in badClassPayloads.withIndex()) {
            val mutated = TreeMap(baseEntries)
            mutated[SbobSealManifest.PATH_CLASSES_ALLOW] = payload.toByteArray(StandardCharsets.UTF_8)
            rebindHashes(mutated)
            val root = tmp.resolve("bad-classes-$idx")
            writeExtracted(root, mutated)
            assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(root) }
        }

        val badProxyPayloads =
            listOf(
                "com/acme/A, com/acme/B\n",
                "com/acme/A,,com/acme/B\n",
                ",com/acme/A\n",
                "com/acme/A,\n",
                "com/acme/A\r\n",
                "com/acme/A\u0000B\n",
                "com/acme/A\n\ncom/acme/B\n",
            )
        for ((idx, payload) in badProxyPayloads.withIndex()) {
            val mutated = TreeMap(baseEntries)
            mutated[SbobSealManifest.PATH_PROXIES_ALLOW] = payload.toByteArray(StandardCharsets.UTF_8)
            rebindHashes(mutated)
            val root = tmp.resolve("bad-proxies-$idx")
            writeExtracted(root, mutated)
            assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(root) }
        }

        val badYamlEntries = TreeMap(baseEntries)
        badYamlEntries[SbobSealManifest.PATH_SEAL_YAML] = "schemaVersion: [unterminated\n".toByteArray(StandardCharsets.UTF_8)
        val badYamlRoot = tmp.resolve("bad-yaml")
        writeExtracted(badYamlRoot, badYamlEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(badYamlRoot) }

        val badFieldYamlEntries = TreeMap(baseEntries)
        badFieldYamlEntries[SbobSealManifest.PATH_SEAL_YAML] =
            (
                "schemaVersion: 1\nsbobSpecVersion: 1\n" +
                    "subject:\n  jarName: a\n  canonicalContentSha256: nothex\n"
            ).toByteArray(StandardCharsets.UTF_8)
        val badFieldRoot = tmp.resolve("bad-field-yaml")
        writeExtracted(badFieldRoot, badFieldYamlEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(badFieldRoot) }

        val wrongKindEntries = TreeMap(baseEntries)
        rebindHashes(
            wrongKindEntries,
            overrideJvm = { jvm -> jvm.copy(runtimeKind = RuntimeKind.GRAALVM_NATIVE) },
        )
        val wrongKindRoot = tmp.resolve("wrong-hotspot-kind")
        writeExtracted(wrongKindRoot, wrongKindEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(wrongKindRoot) }

        val wrongLayoutEntries = TreeMap(baseEntries)
        rebindHashes(
            wrongLayoutEntries,
            overrideJvm = { jvm ->
                jvm.copy(runtimeInvariants = jvm.runtimeInvariants.copy(allowedPackagingLayouts = listOf(PackagingLayout.CLASSPATH_DIR)))
            },
        )
        val wrongLayoutRoot = tmp.resolve("wrong-layout")
        writeExtracted(wrongLayoutRoot, wrongLayoutEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(wrongLayoutRoot) }

        val malformedPropsEntries = TreeMap(baseEntries)
        malformedPropsEntries["BOOT-INF/classes/bad.properties"] = "k=\\uZZZZ\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(
            malformedPropsEntries,
            overrideJvm = { jvm ->
                jvm.copy(
                    runtimeInvariants =
                        jvm.runtimeInvariants.copy(runtimePropertiesResourcePaths = listOf("BOOT-INF/classes/bad.properties")),
                )
            },
        )
        val malformedPropsRoot = tmp.resolve("bad-props")
        writeExtracted(malformedPropsRoot, malformedPropsEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(malformedPropsRoot) }

        val utf8PropsEntries = TreeMap(baseEntries)
        utf8PropsEntries[SbobSealManifest.PATH_LOADER_SHA256] = ByteArray(0)
        utf8PropsEntries["classes/app.properties"] = "greeting=café\n".toByteArray(StandardCharsets.UTF_8)
        utf8PropsEntries["resources/res.properties"] = "note=ok\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(
            utf8PropsEntries,
            overrideJvm = { jvm ->
                jvm.copy(
                    runtimeInvariants =
                        jvm.runtimeInvariants.copy(
                            allowedPackagingLayouts = listOf(PackagingLayout.CLASSPATH_DIR),
                            runtimePropertiesResourcePaths = listOf("app.properties", "res.properties"),
                        ),
                )
            },
        )
        val cpRoot = tmp.resolve("cp-props")
        writeExtracted(cpRoot, utf8PropsEntries)
        val cpBundle = SealVerifier.loadVerifiedClasspathDir(cpRoot)
        assertEquals("café", cpBundle.archiveRuntimeProperties["greeting"])
        assertEquals("ok", cpBundle.archiveRuntimeProperties["note"])

        val badManifestEntries = TreeMap(baseEntries)
        badManifestEntries["META-INF/MANIFEST.MF"] = "Broken Line Without Colon\n".toByteArray(StandardCharsets.UTF_8)
        rebindHashes(badManifestEntries)
        val badManifestRoot = tmp.resolve("bad-manifest")
        writeExtracted(badManifestRoot, badManifestEntries)
        assertIntegrityFailure { SealVerifier.verifyExtractedLauncher(badManifestRoot) }
    }

    private fun findSubsequence(
        haystack: ByteArray,
        needle: ByteArray,
        start: Int,
    ): Int {
        for (i in start..(haystack.size - needle.size)) {
            var ok = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    ok = false
                    break
                }
            }
            if (ok) return i
        }
        return -1
    }
}
