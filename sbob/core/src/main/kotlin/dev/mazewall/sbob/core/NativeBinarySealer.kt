package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.Elf64Support
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.time.LocalDateTime
import java.util.TreeMap
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/** Output mode for sealing an ELF64 GraalVM native executable. */
public enum class NativeSealMode {
    /** Embeds the verified `META-INF/sbob/` archive inside non-ALLOC ELF section `.note.sbob`. */
    EMBEDDED_ELF_SECTION,

    /** Writes the verified `META-INF/sbob/` archive to a standalone `*.sbob-seal` sidecar file. */
    DETACHED_SIDECAR,
}

/** Result returned after sealing and immediately self-verifying a native ELF64 executable. */
public data class NativeSealResult(
    public val mode: NativeSealMode,
    public val outputPath: Path,
    public val canonicalBinarySha256: String,
    public val unsealedBinarySha256: String,
    public val sealManifest: SbobSealManifest,
    public val baseProfile: RuntimeProfileDocument,
    public val jvmProfile: SbobJvmProfile,
)

/**
 * Deterministic ELF64 native binary sealer binding pre-native GraalVM SBoB profiles to the binary's
 * invariant `PT_LOAD`/`PT_DYNAMIC`/`PT_INTERP` digest via a non-ALLOC `.note.sbob` ELF section or
 * detached `*.sbob-seal` sidecar.
 */
public object NativeBinarySealer {
    public const val ELF_SECTION_NAME: String = ".note.sbob"
    public const val DETACHED_EXTENSION: String = ".sbob-seal"

    private const val FIXED_ZIP_YEAR = 2020
    private val fixedLocalTime: LocalDateTime = LocalDateTime.of(FIXED_ZIP_YEAR, 1, 1, 0, 0, 0)
    private const val STREAM_BUFFER_BYTES = 65_536
    private const val OBJCOPY_TIMEOUT_SECONDS = 60L
    private val sidecarPermissions = PosixFilePermissions.fromString("rw-r--r--")

    private class SealInputs(
        val baseProfile: RuntimeProfileDocument,
        val jvmProfile: SbobJvmProfile,
        val classesAllow: String,
        val proxiesAllow: String,
        val loaderSha256: String,
    )

    private class ReboundPayload(
        val canonicalBinarySha256: String,
        val unsealedBinarySha256: String,
        val baseProfile: RuntimeProfileDocument,
        val jvmProfile: SbobJvmProfile,
        val sealManifest: SbobSealManifest,
        val zipBytes: ByteArray,
    )

    /** Returns the default detached sidecar path `<binary>.sbob-seal` alongside [binaryPath]. */
    public fun defaultDetachedSealPath(binaryPath: Path): Path = binaryPath.resolveSibling("${binaryPath.fileName}$DETACHED_EXTENSION")

    /**
     * Computes the invariant ELF64 `SBOB-ELF64-V1` SHA-256 over the header (with section-table metadata zeroed),
     * program headers, and `PT_LOAD`/`PT_DYNAMIC`/`PT_INTERP` segments of [binaryPath].
     */
    public fun computeCanonicalBinarySha256(binaryPath: Path): String = Elf64Support.inspect(binaryPath, sectionName = null).canonicalBinarySha256

    /**
     * Validates SBoB artifacts in [sbobArtifactsDir], rebinds them to [inputBinary]'s canonical ELF64 digest,
     * writes the embedded section or detached sidecar to [outputPath], and self-verifies the result.
     */
    public fun sealFromArtifactsDir(
        inputBinary: Path,
        sbobArtifactsDir: Path,
        outputPath: Path,
        mode: NativeSealMode = NativeSealMode.EMBEDDED_ELF_SECTION,
        objcopyExecutable: String = "objcopy",
    ): NativeSealResult {
        val inputs = loadAndValidateArtifactsDir(sbobArtifactsDir)
        return sealWithInputs(inputBinary, inputs, outputPath, mode, objcopyExecutable)
    }

    /**
     * Rebinds [result] from pre-native analysis to [inputBinary]'s canonical ELF64 digest,
     * writes the embedded section or detached sidecar to [outputPath], and self-verifies the result.
     */
    public fun sealFromGeneratorResult(
        inputBinary: Path,
        result: GeneratorResult,
        outputPath: Path,
        mode: NativeSealMode = NativeSealMode.EMBEDDED_ELF_SECTION,
        objcopyExecutable: String = "objcopy",
    ): NativeSealResult {
        val inputs =
            SealInputs(
                baseProfile = result.baseProfile,
                jvmProfile = result.jvmProfile,
                classesAllow = result.classesAllow,
                proxiesAllow = result.proxiesAllow,
                loaderSha256 = result.loaderSha256,
            )
        validateInputsConfiguration(inputs)
        return sealWithInputs(inputBinary, inputs, outputPath, mode, objcopyExecutable)
    }

    private fun loadAndValidateArtifactsDir(dir: Path): SealInputs {
        if (!Files.isDirectory(dir)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Missing SBoB artifacts directory: $dir")
        }
        val baseBytes = readRequiredArtifact(dir, SbobSealManifest.PATH_BASE_YAML)
        val jvmBytes = readRequiredArtifact(dir, SbobSealManifest.PATH_JVM_YAML)
        val classesBytes = readRequiredArtifact(dir, SbobSealManifest.PATH_CLASSES_ALLOW)
        val proxiesBytes = readRequiredArtifact(dir, SbobSealManifest.PATH_PROXIES_ALLOW)
        val loaderBytes = readRequiredArtifact(dir, SbobSealManifest.PATH_LOADER_SHA256)

        val actualHashes =
            mapOf(
                SbobSealManifest.PATH_BASE_YAML to baseBytes,
                SbobSealManifest.PATH_JVM_YAML to jvmBytes,
                SbobSealManifest.PATH_CLASSES_ALLOW to classesBytes,
                SbobSealManifest.PATH_PROXIES_ALLOW to proxiesBytes,
                SbobSealManifest.PATH_LOADER_SHA256 to loaderBytes,
            )
        val hasSealManifest = verifyInputSealManifestIfPresent(dir, actualHashes)

        val baseProfile = RuntimeProfileCodec.fromYaml(String(baseBytes, StandardCharsets.UTF_8))
        val jvmProfile = SbobJvmProfile.fromYaml(String(jvmBytes, StandardCharsets.UTF_8))
        val classesAllow = String(classesBytes, StandardCharsets.UTF_8)
        val proxiesAllow = String(proxiesBytes, StandardCharsets.UTF_8)
        val loaderSha256 = String(loaderBytes, StandardCharsets.UTF_8)
        val inputs = SealInputs(baseProfile, jvmProfile, classesAllow, proxiesAllow, loaderSha256)
        validateInputsConfiguration(inputs)
        verifyInternalArtifactHashes(inputs, jvmBytes, requireJvmProfileAnnotation = !hasSealManifest)
        return inputs
    }

    private fun readRequiredArtifact(
        dir: Path,
        relPath: String,
    ): ByteArray {
        val file = dir.resolve(relPath)
        if (!Files.isRegularFile(file)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Missing required SBoB artifact: $file")
        }
        return Files.readAllBytes(file)
    }

    private fun verifyInputSealManifestIfPresent(
        dir: Path,
        actualFiles: Map<String, ByteArray>,
    ): Boolean {
        val sealFile = dir.resolve(SbobSealManifest.PATH_SEAL_YAML)
        if (!Files.exists(sealFile, LinkOption.NOFOLLOW_LINKS)) {
            return false
        }
        requireIntegrity(!Files.isSymbolicLink(sealFile) && Files.isRegularFile(sealFile, LinkOption.NOFOLLOW_LINKS)) {
            "Invalid seal manifest file: $sealFile"
        }
        val manifest = SbobSealManifest.fromYaml(Files.readString(sealFile, StandardCharsets.UTF_8))
        val byPath = manifest.artifacts.associateBy { it.path }
        for ((path, content) in actualFiles) {
            val recorded = byPath[path]
            requireIntegrity(recorded != null) { "Artifact missing from input sbob-seal.yaml: $path" }
            val expected = requireNotNull(recorded)
            requireIntegrity(expected.sizeBytes == content.size.toLong() && expected.sha256 == Sha256.hex(content)) {
                "Input artifact digest mismatch in sbob-seal.yaml for $path"
            }
        }
        return true
    }

    private fun verifyInternalArtifactHashes(
        inputs: SealInputs,
        rawJvmBytes: ByteArray,
        requireJvmProfileAnnotation: Boolean,
    ) {
        val cu = inputs.jvmProfile.classUniverse
        checkArtifactDigest(cu.allowlistSha256, Sha256.hexUtf8(inputs.classesAllow), "sbob-classes.allow")
        checkArtifactDigest(cu.proxyAllowlistSha256, Sha256.hexUtf8(inputs.proxiesAllow), "sbob-proxies.allow")
        checkArtifactDigest(cu.loaderDigestSha256, Sha256.hexUtf8(inputs.loaderSha256), "sbob-loader.sha256")
        val recordedJvmSha = inputs.baseProfile.metadata.annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256]
        if (recordedJvmSha != null) {
            checkArtifactDigest(recordedJvmSha, Sha256.hex(rawJvmBytes), "sbob-jvm.yaml")
        } else if (requireJvmProfileAnnotation) {
            requireIntegrity(false) {
                "Input artifacts lack both sbob-seal.yaml and ${RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256}"
            }
        }
    }

    private fun checkArtifactDigest(
        expected: String,
        actual: String,
        label: String,
    ) {
        requireIntegrity(expected == actual) { "Input $label digest mismatch: expected=$expected actual=$actual" }
    }

    private fun validateInputsConfiguration(inputs: SealInputs) {
        requireConfig(inputs.jvmProfile.runtimeKind == RuntimeKind.GRAALVM_NATIVE) {
            "Native ELF sealing requires runtimeKind=GRAALVM_NATIVE, found ${inputs.jvmProfile.runtimeKind}"
        }
        requireConfig(PackagingLayout.NATIVE_BINARY in inputs.jvmProfile.runtimeInvariants.allowedPackagingLayouts) {
            "Native ELF sealing requires PackagingLayout.NATIVE_BINARY in allowedPackagingLayouts"
        }
        requireConfig(inputs.loaderSha256.isBlank()) {
            "Native ELF seals must have empty sbob-loader.sha256 (found Boot Fat JAR loader digests)"
        }
    }

    private fun sealWithInputs(
        inputBinary: Path,
        inputs: SealInputs,
        outputPath: Path,
        mode: NativeSealMode,
        objcopyExecutable: String,
    ): NativeSealResult {
        val inspected = Elf64Support.inspect(inputBinary, ELF_SECTION_NAME)
        val unsealedSha = streamFileSha256(inputBinary)
        val inputFileName =
            inputBinary.fileName?.toString()
                ?: throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Native binary path has no file name: $inputBinary")
        val payload = rebindPayload(inputFileName, inspected.canonicalBinarySha256, unsealedSha, inputs)

        when (mode) {
            NativeSealMode.DETACHED_SIDECAR ->
                writeDetachedSidecarAtomically(inputBinary, outputPath, payload.zipBytes)
            NativeSealMode.EMBEDDED_ELF_SECTION -> {
                embedSectionWithObjcopy(
                    inputBinary = inputBinary,
                    outputBinary = outputPath,
                    payloadZip = payload.zipBytes,
                    replaceExisting = inspected.sectionBytes != null,
                    objcopyExecutable = objcopyExecutable,
                )
            }
        }
        return NativeSealResult(
            mode = mode,
            outputPath = outputPath,
            canonicalBinarySha256 = payload.canonicalBinarySha256,
            unsealedBinarySha256 = payload.unsealedBinarySha256,
            sealManifest = payload.sealManifest,
            baseProfile = payload.baseProfile,
            jvmProfile = payload.jvmProfile,
        )
    }

    private fun writeDetachedSidecarAtomically(
        inputBinary: Path,
        outputPath: Path,
        zipBytes: ByteArray,
    ) {
        val outAbs = outputPath.toAbsolutePath().normalize()
        val parent = requireOutputParent(outAbs, outputPath)
        Files.createDirectories(parent)
        val temp = Files.createTempFile(parent, ".sbob-seal-", ".tmp")
        var primary: Throwable? = null
        var cleanupError: Throwable? = null
        try {
            Files.write(temp, zipBytes)
            Files.getFileAttributeView(temp, PosixFileAttributeView::class.java)?.setPermissions(sidecarPermissions)
            val _ = SealVerifier.loadVerifiedNativeBinary(inputBinary, detachedSealPath = temp)
            try {
                Files.move(temp, outAbs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temp, outAbs, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so temp-file deletion failures attach as suppressed instead of masking it.
            @Suppress("TooGenericExceptionCaught")
            failure: Throwable,
        ) {
            primary = failure
            throw failure
        } finally {
            cleanupError = deleteTempPreservingPrimary(temp, primary)
        }
        if (cleanupError != null) {
            throw cleanupError
        }
    }

    private fun deleteTempPreservingPrimary(
        temp: Path,
        primary: Throwable?,
    ): Throwable? =
        try {
            Files.deleteIfExists(temp)
            null
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Attach cleanup failure to primary failure when present so the root error is preserved.
            @Suppress("TooGenericExceptionCaught")
            cleanupFailure: Error,
        ) {
            if (primary != null) {
                primary.addSuppressed(cleanupFailure)
            }
            throw if (primary is Error) primary else cleanupFailure
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Attach cleanup failure to primary failure when present so the root error is preserved.
            @Suppress("TooGenericExceptionCaught")
            cleanupFailure: Exception,
        ) {
            if (primary != null) {
                primary.addSuppressed(cleanupFailure)
                null
            } else {
                cleanupFailure
            }
        }

    private fun rebindPayload(
        binaryName: String,
        canonicalSha: String,
        unsealedSha: String,
        inputs: SealInputs,
    ): ReboundPayload {
        val reboundJvm =
            inputs.jvmProfile.copy(
                subject =
                    inputs.jvmProfile.subject.copy(
                        jarName = binaryName,
                        unsealedArchiveSha256 = unsealedSha,
                        canonicalContentSha256 = canonicalSha,
                    ),
            )
        val jvmBytes = reboundJvm.toYaml().toByteArray(StandardCharsets.UTF_8)
        val jvmSha = Sha256.hex(jvmBytes)

        val annotations = LinkedHashMap(inputs.baseProfile.metadata.annotations)
        annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = canonicalSha
        annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = jvmSha
        val reboundBase =
            inputs.baseProfile.copy(
                metadata = inputs.baseProfile.metadata.copy(annotations = annotations),
            )
        val baseBytes = RuntimeProfileCodec.toYaml(reboundBase).toByteArray(StandardCharsets.UTF_8)

        val classesBytes = inputs.classesAllow.toByteArray(StandardCharsets.UTF_8)
        val proxiesBytes = inputs.proxiesAllow.toByteArray(StandardCharsets.UTF_8)
        val loaderBytes = inputs.loaderSha256.toByteArray(StandardCharsets.UTF_8)
        val sealManifest =
            SbobSealManifest(
                subject = SbobSealManifest.Subject(jarName = binaryName, canonicalContentSha256 = canonicalSha),
                artifacts =
                    listOf(
                        artifactEntry(SbobSealManifest.PATH_BASE_YAML, baseBytes),
                        artifactEntry(SbobSealManifest.PATH_JVM_YAML, jvmBytes),
                        artifactEntry(SbobSealManifest.PATH_CLASSES_ALLOW, classesBytes),
                        artifactEntry(SbobSealManifest.PATH_PROXIES_ALLOW, proxiesBytes),
                        artifactEntry(SbobSealManifest.PATH_LOADER_SHA256, loaderBytes),
                    ),
            )
        val sealBytes = sealManifest.toYaml().toByteArray(StandardCharsets.UTF_8)
        val zipBytes =
            buildDeterministicZipBytes(
                mapOf(
                    SbobSealManifest.PATH_BASE_YAML to baseBytes,
                    SbobSealManifest.PATH_JVM_YAML to jvmBytes,
                    SbobSealManifest.PATH_CLASSES_ALLOW to classesBytes,
                    SbobSealManifest.PATH_PROXIES_ALLOW to proxiesBytes,
                    SbobSealManifest.PATH_LOADER_SHA256 to loaderBytes,
                    SbobSealManifest.PATH_SEAL_YAML to sealBytes,
                ),
            )
        return ReboundPayload(
            canonicalBinarySha256 = canonicalSha,
            unsealedBinarySha256 = unsealedSha,
            baseProfile = reboundBase,
            jvmProfile = reboundJvm,
            sealManifest = sealManifest,
            zipBytes = zipBytes,
        )
    }

    private fun artifactEntry(
        path: String,
        bytes: ByteArray,
    ): SbobSealManifest.ArtifactEntry =
        SbobSealManifest.ArtifactEntry(
            path = path,
            role = SbobSealManifest.ROLE_BY_PATH.getValue(path),
            sizeBytes = bytes.size.toLong(),
            sha256 = Sha256.hex(bytes),
        )

    private fun buildDeterministicZipBytes(entries: Map<String, ByteArray>): ByteArray {
        val sorted = TreeMap(entries)
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, bytes) in sorted) {
                val entry = ZipEntry(name).apply { timeLocal = fixedLocalTime }
                zos.putNextEntry(entry)
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun embedSectionWithObjcopy(
        inputBinary: Path,
        outputBinary: Path,
        payloadZip: ByteArray,
        replaceExisting: Boolean,
        objcopyExecutable: String,
    ) {
        val outAbs = outputBinary.toAbsolutePath().normalize()
        val parent = requireOutputParent(outAbs, outputBinary)
        Files.createDirectories(parent)
        var payloadFile: Path? = null
        var tempOut: Path? = null
        var logFile: Path? = null
        var bodyFailure: Throwable? = null
        var deleteFailure: IOException? = null
        try {
            val payload = Files.createTempFile("sbob-elf-payload-", ".zip").also { payloadFile = it }
            val temp = Files.createTempFile(parent, ".sbob-elf-", ".tmp").also { tempOut = it }
            val log = Files.createTempFile("sbob-objcopy-", ".log").also { logFile = it }
            Files.write(payload, payloadZip)
            val command = buildObjcopyCommand(objcopyExecutable, inputBinary, temp, payload, replaceExisting)
            runObjcopy(command, objcopyExecutable, log)
            copyPosixPermissions(inputBinary, temp)
            val _ = SealVerifier.loadVerifiedNativeBinary(temp)
            try {
                Files.move(temp, outAbs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temp, outAbs, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain primary Error while running finally temp-file cleanup.
            @Suppress("TooGenericExceptionCaught")
            failure: Error,
        ) {
            bodyFailure = failure
            throw failure
        } catch (
            // SUPPRESSION-RATIONALE: [cleanup-boundary] Capture primary failure so temp-file deletion failures attach as suppressed instead of masking it.
            @Suppress("TooGenericExceptionCaught")
            failure: Exception,
        ) {
            bodyFailure = failure
        } finally {
            for (path in listOfNotNull(payloadFile, tempOut, logFile)) {
                try {
                    Files.deleteIfExists(path)
                } catch (ex: IOException) {
                    if (deleteFailure == null) deleteFailure = ex else deleteFailure.addSuppressed(ex)
                }
            }
        }
        throwObjcopyOutcome(bodyFailure, deleteFailure)
    }

    private fun throwObjcopyOutcome(
        primary: Throwable?,
        deleteFailure: IOException?,
    ) {
        if (primary != null) {
            deleteFailure?.let(primary::addSuppressed)
            throw primary
        }
        deleteFailure?.let { throw it }
    }

    private fun requireOutputParent(
        outAbs: Path,
        rawOutput: Path,
    ): Path =
        outAbs.parent
            ?: throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Output path has no parent directory: $rawOutput")

    private fun safeObjcopyPath(
        path: Path,
        label: String,
    ): String {
        val raw = path.toString()
        requireConfig(raw.isNotEmpty() && !raw.startsWith('-') && !raw.startsWith('@') && !raw.contains('\u0000')) {
            "Unsafe $label path for objcopy (must not start with '-' or '@' or contain NUL): $raw"
        }
        val abs = path.toAbsolutePath().normalize().toString()
        requireConfig(!abs.startsWith('-') && !abs.startsWith('@') && !abs.contains('\u0000')) {
            "Unsafe absolute $label path for objcopy: $abs"
        }
        return abs
    }

    private fun buildObjcopyCommand(
        objcopyExecutable: String,
        inputBinary: Path,
        outputBinary: Path,
        payloadFile: Path,
        replaceExisting: Boolean,
    ): List<String> {
        val safeInput = safeObjcopyPath(inputBinary, "input binary")
        val safeOutput = safeObjcopyPath(outputBinary, "output binary")
        val safePayload = safeObjcopyPath(payloadFile, "payload")
        return buildList {
            add(objcopyExecutable)
            if (replaceExisting) {
                add("--remove-section")
                add(ELF_SECTION_NAME)
            }
            add("--add-section")
            add("$ELF_SECTION_NAME=$safePayload")
            add("--set-section-flags")
            add("$ELF_SECTION_NAME=readonly,noload")
            add("--")
            add(safeInput)
            add(safeOutput)
        }
    }

    private fun runObjcopy(
        command: List<String>,
        objcopyExecutable: String,
        logFile: Path,
    ) {
        val process =
            try {
                ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .redirectOutput(logFile.toFile())
                    .start()
            } catch (ex: IOException) {
                val detail = ex.message.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Cannot run '$objcopyExecutable' to embed $ELF_SECTION_NAME (use --detached-seal as fallback): $detail",
                    cause = ex,
                )
            }
        val completed =
            try {
                try {
                    process.outputStream.close()
                } catch (_: IOException) {
                    // Best-effort close of unused stdin pipe before waiting.
                }
                try {
                    process.waitFor(OBJCOPY_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                } catch (interrupted: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Interrupted while running '$objcopyExecutable' to embed $ELF_SECTION_NAME",
                        cause = interrupted,
                    )
                }
            } finally {
                if (process.isAlive) {
                    process.destroyForcibly()
                    try {
                        process.waitFor(2L, TimeUnit.SECONDS)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }
                for (stream in listOf(process.outputStream, process.inputStream, process.errorStream)) {
                    try {
                        stream.close()
                    } catch (_: IOException) {
                        // Best-effort close after process exit/kill.
                    }
                }
            }
        requireConfig(completed) {
            "'$objcopyExecutable' timed out after ${OBJCOPY_TIMEOUT_SECONDS}s embedding $ELF_SECTION_NAME"
        }
        val exitCode = process.exitValue()
        requireConfig(exitCode == 0) {
            val stderr = readBoundedUtf8(logFile, maxBytes = 64 * 1024).trim()
            "'$objcopyExecutable' exited with $exitCode embedding $ELF_SECTION_NAME: $stderr"
        }
    }

    private fun readBoundedUtf8(
        path: Path,
        maxBytes: Int,
    ): String =
        Files.newInputStream(path).use { input ->
            val bytes = input.readNBytes(maxBytes)
            String(bytes, StandardCharsets.UTF_8)
        }

    private fun copyPosixPermissions(
        source: Path,
        target: Path,
    ) {
        val view = Files.getFileAttributeView(target, PosixFileAttributeView::class.java) ?: return
        val perms = Files.getPosixFilePermissions(source)
        view.setPermissions(perms)
    }

    private fun streamFileSha256(path: Path): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        Files.newInputStream(path).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) {
                    break
                }
                md.update(buf, 0, n)
            }
        }
        return Sha256.encodeHex(md.digest())
    }

    private fun requireConfig(
        condition: Boolean,
        message: () -> String,
    ) {
        if (!condition) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message())
        }
    }

    private fun requireIntegrity(
        condition: Boolean,
        message: () -> String,
    ) {
        if (!condition) {
            throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message())
        }
    }
}
