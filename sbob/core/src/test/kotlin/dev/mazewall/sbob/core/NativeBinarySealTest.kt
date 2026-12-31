package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.Elf64Support
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class NativeBinarySealTest {
    @Test
    fun `embedded note section preserves canonical ELF64 digest, executes cleanly, supports resealing, and rejects text tamper`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("orders-service"))
        val genResult = analyzePreNativeApp(tmp.resolve("classes"))
        val artifactsDir = tmp.resolve("sbob-out")
        writeArtifactsDir(genResult, artifactsDir)

        val digestBefore = NativeBinarySealer.computeCanonicalBinarySha256(rawBin)
        val sealedFromGen = tmp.resolve("orders-sealed-gen")
        val sealRes = NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, sealedFromGen)
        assertEquals(NativeSealMode.EMBEDDED_ELF_SECTION, sealRes.mode)
        assertEquals(digestBefore, sealRes.canonicalBinarySha256)
        assertEquals(digestBefore, NativeBinarySealer.computeCanonicalBinarySha256(sealedFromGen))
        assertTrue(ProcessBuilder(sealedFromGen.toString()).start().waitFor() == 0)

        val verified = SealVerifier.loadVerifiedNativeBinary(sealedFromGen)
        assertEquals(PackagingLayout.NATIVE_BINARY, verified.layout)
        assertEquals(RuntimeKind.GRAALVM_NATIVE, verified.jvmProfile.runtimeKind)
        assertEquals(digestBefore, verified.sealManifest.subject.canonicalContentSha256)
        assertEquals("orders-service", verified.sealManifest.subject.jarName)
        assertEquals(
            digestBefore,
            verified.baseProfile.metadata.annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256],
        )
        assertTrue(verified.allowedClasses.contains("com/acme/orders/NativeApp"))
        assertTrue(verified.loaderClassDigests.isEmpty())
        assertTrue(verified.archiveRuntimeProperties.isEmpty())

        val sealedFromDir = tmp.resolve("orders-sealed-dir")
        val dirRes = NativeBinarySealer.sealFromArtifactsDir(rawBin, artifactsDir, sealedFromDir)
        assertEquals(digestBefore, dirRes.canonicalBinarySha256)
        assertEquals(digestBefore, SealVerifier.verifyNativeBinary(sealedFromDir).subject.canonicalContentSha256)

        val resealed = tmp.resolve("orders-resealed")
        val resealRes = NativeBinarySealer.sealFromArtifactsDir(sealedFromDir, artifactsDir, resealed)
        assertEquals(digestBefore, resealRes.canonicalBinarySha256)
        assertTrue(ProcessBuilder(resealed.toString()).start().waitFor() == 0)

        val textOffset = Elf64Support.findSectionOffset(sealedFromGen, ".text")
        assertTrue(textOffset != null && textOffset > 0L)
        val tampered = tmp.resolve("orders-tampered-text")
        val rawBytes = Files.readAllBytes(sealedFromGen)
        rawBytes[textOffset!!.toInt()] = (rawBytes[textOffset.toInt()].toInt() xor 0x01).toByte()
        Files.write(tampered, rawBytes)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(tampered) }
    }

    @Test
    fun `detached sidecar sealing supports explicit and auto-discovered lookup and rejects every tamper vector`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("svc-bin"))
        val genResult = analyzePreNativeApp(tmp.resolve("classes"))
        val autoSidecar = NativeBinarySealer.defaultDetachedSealPath(rawBin)
        val explicitSidecar = tmp.resolve("custom.sbob-seal")

        val autoRes =
            NativeBinarySealer.sealFromGeneratorResult(
                rawBin,
                genResult,
                autoSidecar,
                mode = NativeSealMode.DETACHED_SIDECAR,
            )
        assertEquals(NativeSealMode.DETACHED_SIDECAR, autoRes.mode)
        assertEquals(autoRes.canonicalBinarySha256, SealVerifier.verifyNativeBinary(rawBin).subject.canonicalContentSha256)

        NativeBinarySealer.sealFromGeneratorResult(
            rawBin,
            genResult,
            explicitSidecar,
            mode = NativeSealMode.DETACHED_SIDECAR,
        )
        assertEquals(
            autoRes.canonicalBinarySha256,
            SealVerifier.verifyNativeBinary(rawBin, detachedSealPath = explicitSidecar).subject.canonicalContentSha256,
        )

        val textOff = checkNotNull(Elf64Support.findSectionOffset(rawBin, ".text")).toInt()
        val mutatedBin = tmp.resolve("svc-bin-mutated")
        val bytes = Files.readAllBytes(rawBin)
        bytes[textOff] = (bytes[textOff].toInt() xor 0x80).toByte()
        Files.write(mutatedBin, bytes)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(mutatedBin, explicitSidecar) }

        val tamperedSidecar = tmp.resolve("tampered.sbob-seal")
        rewriteZipReplacing(autoSidecar, tamperedSidecar, mapOf(SbobSealManifest.PATH_PROXIES_ALLOW to "com/evil/Proxy\n".toByteArray()))
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, tamperedSidecar) }

        val smuggledSidecar = tmp.resolve("smuggled.sbob-seal")
        rewriteZipReplacing(autoSidecar, smuggledSidecar, mapOf("com/evil/Payload.class" to "bad".toByteArray()))
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, smuggledSidecar) }

        val sigSidecar = tmp.resolve("signed.sbob-seal")
        rewriteZipReplacing(autoSidecar, sigSidecar, mapOf("META-INF/EVIL.SF" to "sig".toByteArray()))
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, sigSidecar) }

        val corruptSidecar = tmp.resolve("corrupt.sbob-seal")
        Files.writeString(corruptSidecar, "not a zip")
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, corruptSidecar) }

        val dupSidecar = tmp.resolve("dup.sbob-seal")
        writeDuplicateZipEntry(autoSidecar, dupSidecar, SbobSealManifest.PATH_PROXIES_ALLOW)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, dupSidecar) }

        val symlinkSidecar = tmp.resolve("link.sbob-seal")
        Files.createSymbolicLink(symlinkSidecar, explicitSidecar)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(rawBin, symlinkSidecar) }

        val unsealedBin = copySystemElf(tmp.resolve("unsealed-bin"))
        val danglingAuto = NativeBinarySealer.defaultDetachedSealPath(unsealedBin)
        Files.createSymbolicLink(danglingAuto, explicitSidecar)
        assertIntegrityFailure { SealVerifier.verifyNativeBinary(unsealedBin) }
    }

    @Test
    fun `symlinked executable path resolves embedded note and real binary detached sidecar while rejecting symlinked sidecar`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("self-exe-target"))
        val genResult = analyzePreNativeApp(tmp.resolve("classes"))
        val embeddedBin = tmp.resolve("self-exe-embedded")
        val embeddedRes = NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, embeddedBin)

        val selfLinkEmbedded = tmp.resolve("proc-self-exe-embedded")
        Files.createSymbolicLink(selfLinkEmbedded, embeddedBin)
        val verifiedEmbedded = SealVerifier.loadVerifiedNativeBinary(selfLinkEmbedded)
        assertEquals(embeddedRes.canonicalBinarySha256, verifiedEmbedded.sealManifest.subject.canonicalContentSha256)

        val sidecar = NativeBinarySealer.defaultDetachedSealPath(rawBin)
        val sidecarRes =
            NativeBinarySealer.sealFromGeneratorResult(
                rawBin,
                genResult,
                sidecar,
                mode = NativeSealMode.DETACHED_SIDECAR,
            )
        val selfLinkSidecar = tmp.resolve("proc-self-exe-detached")
        Files.createSymbolicLink(selfLinkSidecar, rawBin)
        val verifiedDetached = SealVerifier.loadVerifiedNativeBinary(selfLinkSidecar)
        assertEquals(sidecarRes.canonicalBinarySha256, verifiedDetached.sealManifest.subject.canonicalContentSha256)

        val targetLinkBin = copySystemElf(tmp.resolve("bin-with-symlink-sidecar"))
        Files.createSymbolicLink(NativeBinarySealer.defaultDetachedSealPath(targetLinkBin), sidecar)
        val procLink = tmp.resolve("proc-self-exe-bad-sidecar")
        Files.createSymbolicLink(procLink, targetLinkBin)
        assertIntegrityFailure { SealVerifier.loadVerifiedNativeBinary(procLink) }
    }

    @Test
    fun `missing objcopy, mismatched layouts, and malformed or adversarial ELF64 binaries fail closed`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("svc"))
        val genResult = analyzePreNativeApp(tmp.resolve("classes"))
        val missingObjcopyEx = assertThrows(SbobFailureException::class.java) {
            NativeBinarySealer.sealFromGeneratorResult(
                rawBin,
                genResult,
                tmp.resolve("svc.out"),
                objcopyExecutable = tmp.resolve("no-such-objcopy").toString(),
            )
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missingObjcopyEx.exitCode)
        assertTrue(missingObjcopyEx.message.orEmpty().contains("detached-seal"))

        val fatJar = SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("fat.jar")) {}
        val fatResult = SbobGenerator.analyze(FatJarUniverse.open(fatJar))
        val wrongRuntimeEx = assertThrows(SbobFailureException::class.java) {
            NativeBinarySealer.sealFromGeneratorResult(rawBin, fatResult, tmp.resolve("bad-mode"), NativeSealMode.DETACHED_SIDECAR)
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, wrongRuntimeEx.exitCode)

        val tamperedDir = tmp.resolve("tampered-artifacts")
        writeArtifactsDir(genResult, tamperedDir)
        Files.writeString(
            tamperedDir.resolve(SbobSealManifest.PATH_CLASSES_ALLOW),
            "com/acme/Extra\n",
            StandardCharsets.UTF_8,
        )
        assertIntegrityFailure {
            NativeBinarySealer.sealFromArtifactsDir(rawBin, tamperedDir, tmp.resolve("never.sbob-seal"), NativeSealMode.DETACHED_SIDECAR)
        }
        Files.deleteIfExists(tamperedDir.resolve(SbobSealManifest.PATH_SEAL_YAML))
        assertIntegrityFailure {
            NativeBinarySealer.sealFromArtifactsDir(rawBin, tamperedDir, tmp.resolve("never2.sbob-seal"), NativeSealMode.DETACHED_SIDECAR)
        }

        val validElf = buildSyntheticElf64()
        assertIntegrityFailure { sealAndVerifyWrongDigest(tmp, "unsealed.elf", validElf) }
        assertIntegrityFailure { inspectElfBytes(tmp.resolve("trunc.elf"), validElf.copyOf(32)) }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("badmagic.elf"), validElf.copyOf().also { it[0] = 0 })
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("elf32.elf"), validElf.copyOf().also { it[4] = 1 })
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("bigendian.elf"), validElf.copyOf().also { it[5] = 2 })
        }
        assertIntegrityFailure {
            val zeroPtLoad = validElf.copyOf()
            ByteBuffer.wrap(zeroPtLoad).order(ByteOrder.LITTLE_ENDIAN).putInt(64, 4) // PT_NOTE instead of PT_LOAD
            inspectElfBytes(tmp.resolve("no-ptload.elf"), zeroPtLoad)
        }
        assertIntegrityFailure {
            val oob = validElf.copyOf()
            ByteBuffer.wrap(oob).order(ByteOrder.LITTLE_ENDIAN).putLong(64 + 32, 999_999L)
            inspectElfBytes(tmp.resolve("oob-ptload.elf"), oob)
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("alloc-note.elf"), buildSyntheticElfWithSections(flags = 0x2L))
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("nobits-note.elf"), buildSyntheticElfWithSections(type = 8))
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("overlap-note.elf"), buildSyntheticElfWithSections(sectionOffset = 0L, sectionSize = 32L))
        }
        assertIntegrityFailure {
            inspectElfBytes(tmp.resolve("dup-note.elf"), buildSyntheticElfWithSections(duplicateNote = true))
        }

        val missingEx = assertThrows(SbobFailureException::class.java) {
            SealVerifier.verifyNativeBinary(tmp.resolve("does-not-exist"))
        }
        assertEquals(ExitCode.ERR_INVALID_INPUT, missingEx.exitCode)
        assertNotEquals("", digestOf(validElf, tmp.resolve("valid.elf")))
        assertFalse(Files.exists(tmp.resolve("does-not-exist")))
    }

    @Test
    fun `NativeBinarySealer enforces linkage without seal yaml, sets 0644 sidecar perms, and rejects unsafe objcopy or root paths`(
        @TempDir tmp: Path,
    ) {
        val rawBin = copySystemElf(tmp.resolve("svc-hardened"))
        val genResult = analyzePreNativeApp(tmp.resolve("classes-hardened"))

        // Remove both sbob-seal.yaml and ANNOTATION_JVM_PROFILE_SHA256 -> must fail closed with 21
        val unlinkedDir = tmp.resolve("unlinked-artifacts")
        val strippedAnnotations = LinkedHashMap(genResult.baseProfile.metadata.annotations)
        strippedAnnotations.remove(RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256)
        val unlinkedResult =
            genResult.copy(
                baseProfile =
                    genResult.baseProfile.copy(
                        metadata = genResult.baseProfile.metadata.copy(annotations = strippedAnnotations),
                    ),
            )
        writeArtifactsDir(unlinkedResult, unlinkedDir)
        Files.deleteIfExists(unlinkedDir.resolve(SbobSealManifest.PATH_SEAL_YAML))
        assertIntegrityFailure {
            NativeBinarySealer.sealFromArtifactsDir(
                rawBin,
                unlinkedDir,
                tmp.resolve("never-unlinked.sbob-seal"),
                NativeSealMode.DETACHED_SIDECAR,
            )
        }

        // Detached sidecar must have 0644 POSIX permissions
        val sidecar = tmp.resolve("perms.sbob-seal")
        NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, sidecar, mode = NativeSealMode.DETACHED_SIDECAR)
        val posixView = Files.getFileAttributeView(sidecar, java.nio.file.attribute.PosixFileAttributeView::class.java)
        if (posixView != null) {
            assertEquals(
                java.nio.file.attribute.PosixFilePermissions
                    .fromString("rw-r--r--"),
                posixView.readAttributes().permissions(),
            )
        }

        // Reject root output path without parent NPE in both detached and embedded modes
        val rootErr =
            assertThrows(SbobFailureException::class.java) {
                NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, Path.of("/"), mode = NativeSealMode.DETACHED_SIDECAR)
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, rootErr.exitCode)
        val rootEmbedErr =
            assertThrows(SbobFailureException::class.java) {
                NativeBinarySealer.sealFromGeneratorResult(rawBin, genResult, Path.of("/"), mode = NativeSealMode.EMBEDDED_ELF_SECTION)
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT, rootEmbedErr.exitCode)
    }

    private fun sealAndVerifyWrongDigest(
        tmp: Path,
        name: String,
        bytes: ByteArray,
    ) {
        val p = tmp.resolve(name)
        Files.write(p, bytes)
        SealVerifier.verifyNativeBinary(p)
    }

    private fun digestOf(
        bytes: ByteArray,
        path: Path,
    ): String {
        Files.write(path, bytes)
        return NativeBinarySealer.computeCanonicalBinarySha256(path)
    }

    private fun inspectElfBytes(
        path: Path,
        bytes: ByteArray,
    ) {
        Files.write(path, bytes)
        Elf64Support.inspect(path, NativeBinarySealer.ELF_SECTION_NAME)
    }

    private fun assertIntegrityFailure(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, ex.exitCode)
    }

    private fun copySystemElf(dest: Path): Path {
        val candidates = listOf(Path.of("/usr/bin/gnutrue"), Path.of("/usr/bin/true"), Path.of("/bin/true"))
        for (candidate in candidates) {
            if (!Files.isRegularFile(candidate)) continue
            Files.copy(candidate, dest, StandardCopyOption.REPLACE_EXISTING)
            dest.toFile().setExecutable(true)
            if (executesCleanly(dest)) {
                return dest
            }
        }
        check(compileMinimalElf(dest)) {
            "No standalone ELF64 binary runnable under renamed argv[0] found among $candidates and 'cc' fallback failed"
        }
        return dest
    }

    private fun executesCleanly(binary: Path): Boolean =
        ProcessBuilder(binary.toString())
            .redirectErrorStream(true)
            .start()
            .let { proc ->
                proc.inputStream.use { it.readAllBytes() }
                proc.waitFor() == 0
            }

    private fun compileMinimalElf(dest: Path): Boolean {
        val process =
            runCatching {
                ProcessBuilder("cc", "-x", "c", "-", "-o", dest.toString())
                    .redirectErrorStream(true)
                    .start()
            }.getOrNull() ?: return false
        process.outputStream.use { out ->
            out.write("int main(void) { return 0; }\n".toByteArray(StandardCharsets.US_ASCII))
        }
        process.inputStream.use { it.readAllBytes() }
        return process.waitFor() == 0 && Files.isRegularFile(dest) && executesCleanly(dest)
    }

    private fun analyzePreNativeApp(classesDir: Path): GeneratorResult {
        val cf = ClassFile.of()
        writeSimpleClass(cf, classesDir, "com/acme/orders/NativeApp", withMain = true)
        writeSimpleClass(cf, classesDir, "com/acme/orders/NativeApp__ApplicationContextInitializer", withMain = false)
        val universe =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir),
                dependencyJars = emptyList(),
                entryClass = "com.acme.orders.NativeApp",
            )
        return SbobGenerator.analyze(universe, GeneratorOptions(packagingLayout = PackagingLayout.NATIVE_BINARY))
    }

    private fun writeSimpleClass(
        cf: ClassFile,
        classesDir: Path,
        internalName: String,
        withMain: Boolean,
    ) {
        val bytes =
            cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
                cb.withVersion(CLASSFILE_MAJOR_25, 0)
                cb.withFlags(ClassFile.ACC_PUBLIC)
                cb.withSuperclass(ConstantDescs.CD_Object)
                cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                    code.aload(0)
                    code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                    code.return_()
                }
                if (withMain) {
                    cb.withMethodBody(
                        "main",
                        MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                        ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                    ) { code ->
                        code.return_()
                    }
                }
            }
        val dest = classesDir.resolve("$internalName.class")
        Files.createDirectories(dest.parent)
        Files.write(dest, bytes)
    }

    private fun writeArtifactsDir(
        result: GeneratorResult,
        dir: Path,
    ) {
        val files =
            mapOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(result.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to result.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to result.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to result.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to result.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to result.sealManifest.toYaml(),
            )
        for ((rel, text) in files) {
            val out = dir.resolve(rel)
            Files.createDirectories(out.parent)
            Files.writeString(out, text, StandardCharsets.UTF_8)
        }
    }

    private fun buildSyntheticElf64(): ByteArray {
        val total = 128
        val raw = ByteArray(total)
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        raw[0] = 0x7F
        raw[1] = 'E'.code.toByte()
        raw[2] = 'L'.code.toByte()
        raw[3] = 'F'.code.toByte()
        raw[4] = 2 // ELFCLASS64
        raw[5] = 1 // ELFDATA2LSB
        buf.putLong(32, 64L) // e_phoff
        buf.putShort(54, 56) // e_phentsize
        buf.putShort(56, 1) // e_phnum
        buf.putInt(64, 1) // PT_LOAD
        buf.putLong(64 + 8, 0L) // p_offset
        buf.putLong(64 + 32, total.toLong()) // p_filesz
        return raw
    }

    private fun buildSyntheticElfWithSections(
        type: Int = 1,
        flags: Long = 0L,
        sectionOffset: Long? = null,
        sectionSize: Long = 8L,
        duplicateNote: Boolean = false,
    ): ByteArray {
        val shstr = "\u0000.shstrtab\u0000.note.sbob\u0000".toByteArray(StandardCharsets.US_ASCII)
        val shstrOff = 128
        val noteOff = sectionOffset ?: 192L
        val shdrCount = if (duplicateNote) 4 else 3
        val shoff = 256
        val total = shoff + shdrCount * 64
        val raw = ByteArray(total)
        val base = buildSyntheticElf64()
        base.copyInto(raw, destinationOffset = 0)
        shstr.copyInto(raw, destinationOffset = shstrOff)

        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        buf.putLong(40, shoff.toLong()) // e_shoff
        buf.putShort(58, 64) // e_shentsize
        buf.putShort(60, shdrCount.toShort()) // e_shnum
        buf.putShort(62, 1) // e_shstrndx

        writeShdr(buf, shoff + 64, nameOff = 1, type = 3, flags = 0L, offset = shstrOff.toLong(), size = shstr.size.toLong())
        writeShdr(buf, shoff + 128, nameOff = 11, type = type, flags = flags, offset = noteOff, size = sectionSize)
        if (duplicateNote) {
            writeShdr(buf, shoff + 192, nameOff = 11, type = type, flags = flags, offset = 208L, size = 8L)
        }
        return raw
    }

    private fun writeShdr(
        buf: ByteBuffer,
        base: Int,
        nameOff: Int,
        type: Int,
        flags: Long,
        offset: Long,
        size: Long,
    ) {
        buf.putInt(base, nameOff)
        buf.putInt(base + 4, type)
        buf.putLong(base + 8, flags)
        buf.putLong(base + 24, offset)
        buf.putLong(base + 32, size)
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

    private fun writeDuplicateZipEntry(
        source: Path,
        dest: Path,
        duplicatedPath: String,
    ) {
        val placeholder = duplicatedPath.dropLast(1) + "~"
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
            zos.putNextEntry(ZipEntry(placeholder))
            zos.write(if (dupContent.isEmpty()) "extra".toByteArray(StandardCharsets.UTF_8) else dupContent)
            zos.closeEntry()
        }
        val raw = baos.toByteArray()
        val needle = placeholder.toByteArray(StandardCharsets.UTF_8)
        val replacement = duplicatedPath.toByteArray(StandardCharsets.UTF_8)
        for (i in 0..(raw.size - needle.size)) {
            if (raw.sliceArray(i until i + needle.size).contentEquals(needle)) {
                replacement.copyInto(raw, destinationOffset = i)
            }
        }
        Files.write(dest, raw)
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
