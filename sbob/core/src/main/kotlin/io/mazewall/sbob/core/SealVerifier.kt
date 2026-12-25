package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.Elf64Support
import io.mazewall.sbob.core.internal.UniverseScanner
import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Properties
import java.util.TreeMap
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * In-memory, cryptographically verified SBoB artifact bundle parsed in a single pass
 * from a sealed Fat JAR, an `EXTRACTED_LAUNCHER` directory, or a sealed `NATIVE_BINARY` ELF.
 */
public data class VerifiedSealBundle(
    public val layout: PackagingLayout,
    public val sealManifest: SbobSealManifest,
    public val baseProfile: RuntimeProfileDocument,
    public val jvmProfile: SbobJvmProfile,
    public val allowedClasses: Set<String>,
    public val allowedProxyTuples: Set<List<String>>,
    public val loaderClassDigests: Map<String, String>,
    public val archiveRuntimeProperties: Map<String, String> = emptyMap(),
)

/**
 * TOCTOU-safe fail-closed cryptographic verifier for sealed Fat JARs, `EXTRACTED_LAUNCHER` roots,
 * and sealed ELF64 `NATIVE_BINARY` executables.
 */
public object SealVerifier {
    private val requiredCorePaths = listOf(
        SbobSealManifest.PATH_SEAL_YAML,
        SbobSealManifest.PATH_BASE_YAML,
        SbobSealManifest.PATH_JVM_YAML,
        SbobSealManifest.PATH_CLASSES_ALLOW,
        SbobSealManifest.PATH_PROXIES_ALLOW,
        SbobSealManifest.PATH_LOADER_SHA256,
    )

    /** Verifies ZIP hygiene, closed-set `META-INF/sbob/` membership, and full SHA-256 chain on [jarPath]. */
    public fun verifyFatJar(jarPath: Path): SbobSealManifest = loadVerifiedFatJar(jarPath).sealManifest

    /** Single-pass verified bundle loader for a sealed Fat JAR at [jarPath]. */
    public fun loadVerifiedFatJar(jarPath: Path): VerifiedSealBundle {
        if (!Files.isRegularFile(jarPath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is not a regular file: $jarPath")
        }
        val rawBytes = Files.readAllBytes(jarPath)
        val (scan, entries) = ZipHygieneScanner.readVerifiedEntries(rawBytes, jarPath.toString())
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Outer signed Fat JARs are rejected during SBoB verification: $jarPath",
            )
        }
        return verifyAndParseEntries(PackagingLayout.FAT_JAR, entries)
    }

    /** Verifies an extracted `--launcher` directory [appRoot], rejecting symlinks and tampered entries. */
    public fun verifyExtractedLauncher(
        appRoot: Path,
        requireReadOnlyMount: Boolean = false,
    ): SbobSealManifest = loadVerifiedExtractedLauncher(appRoot, requireReadOnlyMount).sealManifest

    /** Single-pass verified bundle loader for an `EXTRACTED_LAUNCHER` root at [appRoot]. */
    public fun loadVerifiedExtractedLauncher(
        appRoot: Path,
        requireReadOnlyMount: Boolean = false,
    ): VerifiedSealBundle {
        if (Files.isSymbolicLink(appRoot) || !Files.isDirectory(appRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "App root is missing, a symbolic link, or not a directory: $appRoot",
            )
        }
        if (requireReadOnlyMount && !Files.getFileStore(appRoot).isReadOnly) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "EXTRACTED_LAUNCHER requires a read-only mount under ST_RDONLY: $appRoot",
            )
        }
        val entries = collectSafeExtractedEntries(appRoot)
        return verifyAndParseEntries(PackagingLayout.EXTRACTED_LAUNCHER, entries)
    }

    /** Verifies a sealed `CLASSPATH_DIR` multi-JAR directory [appRoot], rejecting symlinks and tampered entries. */
    public fun verifyClasspathDir(
        appRoot: Path,
        requireReadOnlyMount: Boolean = false,
    ): SbobSealManifest = loadVerifiedClasspathDir(appRoot, requireReadOnlyMount).sealManifest

    /** Single-pass verified bundle loader for a `CLASSPATH_DIR` distribution root at [appRoot]. */
    public fun loadVerifiedClasspathDir(
        appRoot: Path,
        requireReadOnlyMount: Boolean = false,
    ): VerifiedSealBundle {
        if (Files.isSymbolicLink(appRoot) || !Files.isDirectory(appRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "CLASSPATH_DIR root is missing, a symbolic link, or not a directory: $appRoot",
            )
        }
        if (requireReadOnlyMount && !Files.getFileStore(appRoot).isReadOnly) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "CLASSPATH_DIR requires a read-only mount under ST_RDONLY: $appRoot",
            )
        }
        val entries = collectSafeExtractedEntries(appRoot)
        return verifyAndParseEntries(PackagingLayout.CLASSPATH_DIR, entries)
    }

    /**
     * Verifies a sealed ELF64 executable at [binaryPath] against its embedded `.note.sbob` section or
     * detached [detachedSealPath] sidecar (falling back to `<binaryPath>.sbob-seal` when unembedded).
     */
    public fun verifyNativeBinary(
        binaryPath: Path,
        detachedSealPath: Path? = null,
    ): SbobSealManifest = loadVerifiedNativeBinary(binaryPath, detachedSealPath).sealManifest

    /** Single-pass verified bundle loader for a sealed ELF64 `NATIVE_BINARY` executable at [binaryPath]. */
    public fun loadVerifiedNativeBinary(
        binaryPath: Path,
        detachedSealPath: Path? = null,
    ): VerifiedSealBundle {
        val inspected = Elf64Support.inspect(binaryPath, NativeBinarySealer.ELF_SECTION_NAME)
        val (sourceLabel, payloadBytes) = resolveNativePayload(binaryPath, detachedSealPath, inspected.sectionBytes)
        val entries = readVerifiedNativeSealEntries(payloadBytes, sourceLabel)
        val bundle =
            verifyBundleWithCanonical(
                layout = PackagingLayout.NATIVE_BINARY,
                entries = entries,
                canonicalActual = inspected.canonicalBinarySha256,
            ) { jvm, loaderBytes ->
                if (jvm.runtimeKind != RuntimeKind.GRAALVM_NATIVE ||
                    PackagingLayout.NATIVE_BINARY !in jvm.runtimeInvariants.allowedPackagingLayouts
                ) {
                    failIntegrity("Native binary seal must declare GRAALVM_NATIVE and NATIVE_BINARY layout: $binaryPath")
                }
                if (String(loaderBytes, StandardCharsets.UTF_8).isNotBlank()) {
                    failIntegrity("Native binary seal must have empty sbob-loader.sha256: $binaryPath")
                }
                emptyMap<String, String>() to emptyMap()
            }
        return bundle
    }

    private fun resolveNativePayload(
        binaryPath: Path,
        detachedSealPath: Path?,
        embeddedSection: ByteArray?,
    ): Pair<String, ByteArray> {
        if (detachedSealPath != null) {
            requireRegularNonSymlink(detachedSealPath, "detached native seal file")
            return detachedSealPath.toString() to Files.readAllBytes(detachedSealPath)
        }
        if (embeddedSection != null) {
            return "$binaryPath(${NativeBinarySealer.ELF_SECTION_NAME})" to embeddedSection
        }
        val realBinaryPath =
            try {
                binaryPath.toRealPath()
            } catch (_: java.io.IOException) {
                binaryPath
            }
        val sidecar = NativeBinarySealer.defaultDetachedSealPath(realBinaryPath)
        if (Files.isSymbolicLink(sidecar) || Files.exists(sidecar, LinkOption.NOFOLLOW_LINKS)) {
            requireRegularNonSymlink(sidecar, "detached native seal sidecar")
            return sidecar.toString() to Files.readAllBytes(sidecar)
        }
        failIntegrity(
            "Native binary has no embedded ${NativeBinarySealer.ELF_SECTION_NAME} section and no sidecar $sidecar: $binaryPath",
        )
    }

    private fun requireRegularNonSymlink(
        path: Path,
        label: String,
    ) {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            failIntegrity("Missing or unsafe (symlink/non-regular) $label: $path")
        }
    }

    private fun readVerifiedNativeSealEntries(
        payloadBytes: ByteArray,
        sourceLabel: String,
    ): TreeMap<String, ByteArray> {
        val (scan, entries) =
            try {
                ZipHygieneScanner.readVerifiedEntries(payloadBytes, sourceLabel)
            } catch (ex: SbobFailureException) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Malformed native SBoB seal archive $sourceLabel: ${ex.message.orEmpty()}",
                    cause = ex,
                )
            }
        if (scan.hasOuterSignature) {
            failIntegrity("Unexpected JAR signature entry inside native seal archive: $sourceLabel")
        }
        verifyStrictClosedSet(entries.keys)
        return entries
    }

    private fun collectSafeExtractedEntries(appRoot: Path): Map<String, ByteArray> {
        val entries = TreeMap<String, ByteArray>()
        Files.walk(appRoot).use { stream ->
            for (path in stream) {
                if (Files.isSymbolicLink(path)) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Symbolic link prohibited in SBoB extracted root: $path",
                    )
                }
                if (Files.isRegularFile(path)) {
                    val rel = appRoot.relativize(path).invariantSeparatorsPathString
                    entries[rel] = Files.readAllBytes(path)
                }
            }
        }
        return entries
    }

    private fun verifyAndParseEntries(
        layout: PackagingLayout,
        entries: Map<String, ByteArray>,
    ): VerifiedSealBundle {
        verifyClosedSet(entries.keys)
        return verifyBundleWithCanonical(
            layout = layout,
            entries = entries,
            canonicalActual = UniverseScanner.computeCanonicalHash(entries),
        ) { jvm, loaderBytes ->
            val loaderDigests = verifyAndParseLoaderDigests(layout, loaderBytes, entries)
            val archiveProps = readArchiveRuntimeProperties(jvm, entries)
            loaderDigests to archiveProps
        }
    }

    private fun readArchiveRuntimeProperties(
        jvm: SbobJvmProfile,
        entries: Map<String, ByteArray>,
    ): Map<String, String> {
        val paths = jvm.runtimeInvariants.runtimePropertiesResourcePaths
        if (paths.isEmpty()) {
            return emptyMap()
        }
        val merged = linkedMapOf<String, String>()
        for (path in paths) {
            val raw = entries[path] ?: continue
            val props = Properties()
            props.load(ByteArrayInputStream(raw))
            for (name in props.stringPropertyNames().sorted()) {
                merged.putIfAbsent(name, props.getProperty(name).orEmpty())
            }
        }
        return merged
    }

    private fun verifyBundleWithCanonical(
        layout: PackagingLayout,
        entries: Map<String, ByteArray>,
        canonicalActual: String,
        extraVerifier: (SbobJvmProfile, ByteArray) -> Pair<Map<String, String>, Map<String, String>>,
    ): VerifiedSealBundle {
        verifyRequiredEntriesPresent(entries)

        val sealBytes = entries.getValue(SbobSealManifest.PATH_SEAL_YAML)
        val baseBytes = entries.getValue(SbobSealManifest.PATH_BASE_YAML)
        val jvmBytes = entries.getValue(SbobSealManifest.PATH_JVM_YAML)
        val classesBytes = entries.getValue(SbobSealManifest.PATH_CLASSES_ALLOW)
        val proxiesBytes = entries.getValue(SbobSealManifest.PATH_PROXIES_ALLOW)
        val loaderBytes = entries.getValue(SbobSealManifest.PATH_LOADER_SHA256)

        val seal = SbobSealManifest.fromYaml(String(sealBytes, StandardCharsets.UTF_8))
        val base = RuntimeProfileCodec.fromYaml(String(baseBytes, StandardCharsets.UTF_8))
        val jvm = SbobJvmProfile.fromYaml(String(jvmBytes, StandardCharsets.UTF_8))

        val jvmActualSha = Sha256.hex(jvmBytes)
        val actualHashes = mapOf(
            SbobSealManifest.PATH_BASE_YAML to Sha256.hex(baseBytes),
            SbobSealManifest.PATH_JVM_YAML to jvmActualSha,
            SbobSealManifest.PATH_CLASSES_ALLOW to Sha256.hex(classesBytes),
            SbobSealManifest.PATH_PROXIES_ALLOW to Sha256.hex(proxiesBytes),
            SbobSealManifest.PATH_LOADER_SHA256 to Sha256.hex(loaderBytes),
        )
        val actualSizes = mapOf(
            SbobSealManifest.PATH_BASE_YAML to baseBytes.size.toLong(),
            SbobSealManifest.PATH_JVM_YAML to jvmBytes.size.toLong(),
            SbobSealManifest.PATH_CLASSES_ALLOW to classesBytes.size.toLong(),
            SbobSealManifest.PATH_PROXIES_ALLOW to proxiesBytes.size.toLong(),
            SbobSealManifest.PATH_LOADER_SHA256 to loaderBytes.size.toLong(),
        )

        verifySealArtifacts(seal, actualHashes, actualSizes)
        verifyHashLinks(seal, base, jvm, canonicalActual, actualHashes)
        val (loaderDigests, archiveProps) = extraVerifier(jvm, loaderBytes)
        val allowedClasses = parseAllowedClasses(classesBytes)
        val allowedProxies = parseAllowedProxies(proxiesBytes)
        return VerifiedSealBundle(
            layout = layout,
            sealManifest = seal,
            baseProfile = base,
            jvmProfile = jvm,
            allowedClasses = allowedClasses,
            allowedProxyTuples = allowedProxies,
            loaderClassDigests = loaderDigests,
            archiveRuntimeProperties = archiveProps,
        )
    }

    private fun verifyStrictClosedSet(entryNames: Set<String>) {
        for (name in entryNames) {
            if (name !in SbobSealManifest.CLOSED_ENTRY_SET) {
                failIntegrity("Unexpected non-SBoB entry inside native SBoB seal archive: $name")
            }
        }
    }

    private fun parseAllowedClasses(bytes: ByteArray): Set<String> =
        String(bytes, StandardCharsets.UTF_8)
            .lineSequence()
            .map(String::trim)
            .filter(String::isNotEmpty)
            .toCollection(linkedSetOf())

    private fun parseAllowedProxies(bytes: ByteArray): Set<List<String>> =
        String(bytes, StandardCharsets.UTF_8)
            .lineSequence()
            .map(String::trim)
            .filter(String::isNotEmpty)
            .map { line ->
                line
                .split(',')
                .map(String::trim)
                .filter(String::isNotEmpty)
                .sorted()
            }.filter(List<String>::isNotEmpty)
            .toCollection(linkedSetOf())

    private fun verifyClosedSet(entryNames: Set<String>) {
        for (name in entryNames) {
            if (name.startsWith(SbobSealManifest.SBOB_PREFIX) && name !in SbobSealManifest.CLOSED_ENTRY_SET) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Unexpected entry inside closed META-INF/sbob/ namespace: $name",
                )
            }
        }
    }

    private fun verifyRequiredEntriesPresent(entries: Map<String, ByteArray>) {
        for (path in requiredCorePaths) {
            if (path !in entries) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Missing required SBoB seal artifact: $path",
                )
            }
        }
    }

    private fun verifySealArtifacts(
        seal: SbobSealManifest,
        actualHashes: Map<String, String>,
        actualSizes: Map<String, Long>,
    ) {
        val byPath = LinkedHashMap<String, SbobSealManifest.ArtifactEntry>()
        for (artifact in seal.artifacts) {
            if (byPath.putIfAbsent(artifact.path, artifact) != null) {
                failIntegrity("Duplicate artifact entry in sbob-seal.yaml: ${artifact.path}")
            }
        }
        if (byPath.keys != actualHashes.keys) {
            failIntegrity(
                "sbob-seal.yaml artifact set mismatch: recorded=${byPath.keys.sorted()} expected=${actualHashes.keys.sorted()}",
            )
        }
        for ((path, expectedActual) in actualHashes) {
            val recorded = byPath.getValue(path)
            if (recorded.sha256 != expectedActual) {
                failIntegrity("Digest mismatch for $path: expected ${recorded.sha256}, actual $expectedActual")
            }
            val expectedSize = actualSizes.getValue(path)
            if (recorded.sizeBytes != expectedSize) {
                failIntegrity("Size mismatch for $path: expected ${recorded.sizeBytes}, actual $expectedSize")
            }
        }
    }

    private fun verifyHashLinks(
        seal: SbobSealManifest,
        base: RuntimeProfileDocument,
        jvm: SbobJvmProfile,
        canonicalActual: String,
        actualHashes: Map<String, String>,
    ) {
        requireEq(seal.subject.canonicalContentSha256, canonicalActual, "sbob-seal.yaml canonicalContentSha256")
        requireEq(jvm.subject.canonicalContentSha256, canonicalActual, "sbob-jvm.yaml canonicalContentSha256")
        val baseCanonical = base.metadata.annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256].orEmpty()
        requireEq(baseCanonical, canonicalActual, "sbob.base.yaml canonical-jar-sha256 annotation")

        val baseJvmSha = base.metadata.annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256].orEmpty()
        requireEq(baseJvmSha, actualHashes.getValue(SbobSealManifest.PATH_JVM_YAML), "sbob.base.yaml jvm-profile-sha256 annotation")
        requireEq(jvm.classUniverse.allowlistSha256, actualHashes.getValue(SbobSealManifest.PATH_CLASSES_ALLOW), "sbob-jvm.yaml allowlistSha256")
        requireEq(jvm.classUniverse.proxyAllowlistSha256, actualHashes.getValue(SbobSealManifest.PATH_PROXIES_ALLOW), "sbob-jvm.yaml proxyAllowlistSha256")
        requireEq(jvm.classUniverse.loaderDigestSha256, actualHashes.getValue(SbobSealManifest.PATH_LOADER_SHA256), "sbob-jvm.yaml loaderDigestSha256")
    }

    private fun verifyAndParseLoaderDigests(
        layout: PackagingLayout,
        loaderManifestBytes: ByteArray,
        entries: Map<String, ByteArray>,
    ): Map<String, String> {
        val text = String(loaderManifestBytes, StandardCharsets.UTF_8)
        val digestsByInternalName = linkedMapOf<String, String>()
        val listedPaths = HashSet<String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) {
                continue
            }
            val (expectedSha, entryPath) = parseLoaderManifestLine(line)
            if (!listedPaths.add(entryPath)) {
                failIntegrity("Duplicate entry in sbob-loader.sha256: $entryPath")
            }
            val actualBytes =
                entries[entryPath] ?: failIntegrity("Missing loader class listed in sbob-loader.sha256: $entryPath")
            requireEq(expectedSha, Sha256.hex(actualBytes), "loader digest for $entryPath")
            digestsByInternalName[entryPath.removeSuffix(".class")] = expectedSha
        }
        val expectedLoaderPaths =
            if (layout == PackagingLayout.CLASSPATH_DIR || !UniverseScanner.hasNestedClassesRoot(entries.keys)) {
                emptySet()
            } else {
                val manifestMainClass = UniverseScanner.extractMainClass(entries["META-INF/MANIFEST.MF"])
                entries.keys.filter { UniverseScanner.isNestedLoaderClassPath(it, manifestMainClass) }.toSet()
            }
        if (listedPaths != expectedLoaderPaths) {
            failIntegrity(
                "sbob-loader.sha256 set mismatch against archive loader classes: " +
                    "listed=$listedPaths expected=$expectedLoaderPaths",
            )
        }
        return digestsByInternalName
    }

    private fun parseLoaderManifestLine(line: String): Pair<String, String> {
        val spaceParts = line.split("  ", limit = 2)
        if (spaceParts.size == 2) {
            return spaceParts[0].trim() to spaceParts[1].trim()
        }
        val eqIdx = line.indexOf('=')
        if (eqIdx > 0) {
            val path = line.substring(0, eqIdx).trim()
            val sha = line.substring(eqIdx + 1).trim()
            return sha to path
        }
        failIntegrity("Malformed line in sbob-loader.sha256: '$line'")
    }

    private fun failIntegrity(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message)

    private fun requireEq(
        expected: String,
        actual: String,
        label: String,
    ) {
        if (expected != actual) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Integrity verification mismatch for $label: expected '$expected', actual '$actual'",
            )
        }
    }
}
