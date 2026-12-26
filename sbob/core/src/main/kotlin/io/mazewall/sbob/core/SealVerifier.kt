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
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import java.io.IOException
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.FileStore
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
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
    private const val MAX_ASCII_CTRL = 0x20
    private const val ASCII_DEL = 0x7F
    private const val CLASSES_PREFIX = "classes/"
    private const val RESOURCES_PREFIX = "resources/"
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
        val (scan, entries) = ZipHygieneScanner.readVerifiedEntries(rawBytes, jarPath.toString(), requireZeroComment = true)
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Outer signed Fat JARs are rejected during SBoB verification: $jarPath",
            )
        }
        return verifyAndParseEntries(PackagingLayout.FAT_JAR, entries, scan.entryNames.toSet())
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
        val entries = collectSafeExtractedEntries(appRoot, PackagingLayout.EXTRACTED_LAUNCHER, requireReadOnlyMount)
        return verifyAndParseEntries(PackagingLayout.EXTRACTED_LAUNCHER, entries, entries.keys)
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
        val entries = collectSafeExtractedEntries(appRoot, PackagingLayout.CLASSPATH_DIR, requireReadOnlyMount)
        return verifyAndParseEntries(PackagingLayout.CLASSPATH_DIR, entries, entries.keys)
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
        return verifyBundleWithCanonical(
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
    }

    private fun resolveNativePayload(
        binaryPath: Path,
        detachedSealPath: Path?,
        embeddedSection: ByteArray?,
    ): Pair<String, ByteArray> {
        if (detachedSealPath != null) {
            requireRegularNonSymlink(detachedSealPath, "detached native seal file")
            return detachedSealPath.toString() to readNoFollowBytes(detachedSealPath)
        }
        if (embeddedSection != null) {
            return "$binaryPath(${NativeBinarySealer.ELF_SECTION_NAME})" to embeddedSection
        }
        val realBinaryPath =
            try {
                binaryPath.toRealPath()
            } catch (_: IOException) {
                binaryPath
            }
        val sidecar = NativeBinarySealer.defaultDetachedSealPath(realBinaryPath)
        if (Files.isSymbolicLink(sidecar) || Files.exists(sidecar, LinkOption.NOFOLLOW_LINKS)) {
            requireRegularNonSymlink(sidecar, "detached native seal sidecar")
            return sidecar.toString() to readNoFollowBytes(sidecar)
        }
        failIntegrity(
            "Native binary has no embedded ${NativeBinarySealer.ELF_SECTION_NAME} section and no sidecar $sidecar: $binaryPath",
        )
    }

    private fun requireRegularNonSymlink(
        path: Path,
        label: String,
    ) {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: IOException) {
                failIntegrity("Missing or unsafe (symlink/non-regular) $label: $path")
            }
        if (attrs.isSymbolicLink || attrs.isOther || !attrs.isRegularFile) {
            failIntegrity("Missing or unsafe (symlink/non-regular) $label: $path")
        }
    }

    private fun readNoFollowBytes(path: Path): ByteArray =
        try {
            Files.newInputStream(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.readAllBytes() }
        } catch (ex: IOException) {
            failIntegrity("Failed safe NOFOLLOW read for $path: ${ex.message.orEmpty()}", ex)
        }

    private fun readVerifiedNativeSealEntries(
        payloadBytes: ByteArray,
        sourceLabel: String,
    ): TreeMap<String, ByteArray> {
        val (scan, entries) =
            try {
                ZipHygieneScanner.readVerifiedEntries(payloadBytes, sourceLabel, requireZeroComment = true)
            } catch (ex: SbobFailureException) {
                failIntegrity("Malformed native SBoB seal archive $sourceLabel: ${ex.message.orEmpty()}", ex)
            }
        if (scan.hasOuterSignature) {
            failIntegrity("Unexpected JAR signature entry inside native seal archive: $sourceLabel")
        }
        for (name in scan.entryNames) {
            if (name !in SbobSealManifest.CLOSED_ENTRY_SET) {
                failIntegrity("Unexpected non-SBoB entry inside native SBoB seal archive: $name")
            }
        }
        return entries
    }

    private fun collectSafeExtractedEntries(
        appRoot: Path,
        layout: PackagingLayout,
        requireReadOnlyMount: Boolean,
    ): Map<String, ByteArray> {
        val rootAttrs =
            try {
                Files.readAttributes(appRoot, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: IOException) {
                failIntegrity("$layout root is missing, a symbolic link, or not a directory: $appRoot")
            }
        if (rootAttrs.isSymbolicLink || rootAttrs.isOther || !rootAttrs.isDirectory) {
            failIntegrity("$layout root is missing, a symbolic link, or not a directory: $appRoot")
        }
        val rootStore: FileStore? =
            if (requireReadOnlyMount) {
                Files.getFileStore(appRoot).also { store ->
                    if (!store.isReadOnly) {
                        failIntegrity("$layout requires a read-only mount under ST_RDONLY: $appRoot")
                    }
                }
            } else {
                null
            }
        val entries = TreeMap<String, ByteArray>()
        Files.walk(appRoot).use { stream ->
            for (path in stream) {
                processWalkedEntry(appRoot, path, layout, rootStore, entries)
            }
        }
        return entries
    }

    private fun processWalkedEntry(
        appRoot: Path,
        path: Path,
        layout: PackagingLayout,
        rootStore: FileStore?,
        entries: MutableMap<String, ByteArray>,
    ) {
        val attrs = validateWalkedAttrs(path, rootStore)
        if (path == appRoot) {
            return
        }
        val rel = appRoot.relativize(path).invariantSeparatorsPathString
        if (attrs.isDirectory) {
            val dirRel = "$rel/"
            if (dirRel.startsWith(SbobSealManifest.SBOB_PREFIX) && dirRel != SbobSealManifest.SBOB_PREFIX) {
                failIntegrity("Unexpected subdirectory inside closed META-INF/sbob/ namespace: $dirRel")
            }
            return
        }
        val sigCandidate =
            if (layout == PackagingLayout.CLASSPATH_DIR) {
                rel.removePrefix(CLASSES_PREFIX).removePrefix(RESOURCES_PREFIX)
            } else {
                rel
            }
        if (ZipHygieneScanner.isSignatureEntry(rel) || ZipHygieneScanner.isSignatureEntry(sigCandidate)) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Outer signed artifacts are rejected during SBoB verification: $appRoot ($rel)",
            )
        }
        entries[rel] = readNoFollowBytes(path)
    }

    private fun validateWalkedAttrs(
        path: Path,
        rootStore: FileStore?,
    ): BasicFileAttributes {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (ex: IOException) {
                failIntegrity("Unable to stat entry safely in SBoB extracted root: $path", ex)
            }
        if (attrs.isSymbolicLink) {
            failIntegrity("Symbolic link prohibited in SBoB extracted root: $path")
        }
        if (attrs.isOther || (!attrs.isDirectory && !attrs.isRegularFile)) {
            failIntegrity("Special or non-regular file prohibited in SBoB extracted root: $path")
        }
        if (rootStore != null) {
            val store = Files.getFileStore(path)
            if (!store.isReadOnly || store != rootStore) {
                failIntegrity("Nested writable or different-mount path prohibited under ST_RDONLY: $path")
            }
        }
        return attrs
    }

    private fun verifyAndParseEntries(
        layout: PackagingLayout,
        entries: Map<String, ByteArray>,
        allEntryNames: Set<String>,
    ): VerifiedSealBundle {
        verifyClosedSet(allEntryNames)
        return verifyBundleWithCanonical(
            layout = layout,
            entries = entries,
            canonicalActual = UniverseScanner.computeCanonicalHash(entries),
        ) { jvm, loaderBytes ->
            if (jvm.runtimeKind != RuntimeKind.HOTSPOT_AOT) {
                failIntegrity("$layout seal must declare runtimeKind=HOTSPOT_AOT, found ${jvm.runtimeKind}")
            }
            val allowedLayouts = jvm.runtimeInvariants.allowedPackagingLayouts
            val layoutOk =
                if (layout == PackagingLayout.CLASSPATH_DIR) {
                    PackagingLayout.CLASSPATH_DIR in allowedLayouts
                } else {
                    allowedLayouts.any { it == PackagingLayout.FAT_JAR || it == PackagingLayout.EXTRACTED_LAUNCHER }
                }
            if (!layoutOk) {
                failIntegrity("$layout seal has incompatible allowedPackagingLayouts: $allowedLayouts")
            }
            val loaderDigests = verifyAndParseLoaderDigests(layout, loaderBytes, entries)
            val archiveProps = readArchiveRuntimeProperties(layout, jvm, entries)
            loaderDigests to archiveProps
        }
    }

    private fun readArchiveRuntimeProperties(
        layout: PackagingLayout,
        jvm: SbobJvmProfile,
        entries: Map<String, ByteArray>,
    ): Map<String, String> {
        val paths = jvm.runtimeInvariants.runtimePropertiesResourcePaths
        if (paths.isEmpty()) {
            return emptyMap()
        }
        val merged = linkedMapOf<String, String>()
        for (path in paths) {
            val raw =
                entries[path]
                    ?: (
                        if (layout == PackagingLayout.CLASSPATH_DIR) {
                            entries["$CLASSES_PREFIX$path"] ?: entries["$RESOURCES_PREFIX$path"]
                        } else {
                            null
                        }
                    )
                    ?: continue
            val text =
                try {
                    StandardCharsets.UTF_8
                        .newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(raw))
                        .toString()
                } catch (_: CharacterCodingException) {
                    String(raw, StandardCharsets.ISO_8859_1)
                }
            val props = Properties()
            try {
                props.load(StringReader(text))
            } catch (ex: IllegalArgumentException) {
                failIntegrity("Malformed runtime properties resource '$path': ${ex.message.orEmpty()}", ex)
            } catch (ex: IOException) {
                failIntegrity("Failed reading runtime properties resource '$path': ${ex.message.orEmpty()}", ex)
            }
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
        for (path in requiredCorePaths) {
            if (path !in entries) {
                failIntegrity("Missing required SBoB seal artifact: $path")
            }
        }

        val sealBytes = entries.getValue(SbobSealManifest.PATH_SEAL_YAML)
        val baseBytes = entries.getValue(SbobSealManifest.PATH_BASE_YAML)
        val jvmBytes = entries.getValue(SbobSealManifest.PATH_JVM_YAML)
        val classesBytes = entries.getValue(SbobSealManifest.PATH_CLASSES_ALLOW)
        val proxiesBytes = entries.getValue(SbobSealManifest.PATH_PROXIES_ALLOW)
        val loaderBytes = entries.getValue(SbobSealManifest.PATH_LOADER_SHA256)

        val (seal, base, jvm) =
            try {
                Triple(
                    SbobSealManifest.fromYaml(decodeStrictUtf8(sealBytes, SbobSealManifest.PATH_SEAL_YAML)),
                    RuntimeProfileCodec.fromYaml(decodeStrictUtf8(baseBytes, SbobSealManifest.PATH_BASE_YAML)),
                    SbobJvmProfile.fromYaml(decodeStrictUtf8(jvmBytes, SbobSealManifest.PATH_JVM_YAML)),
                )
            } catch (ex: SbobFailureException) {
                failIntegrity("Invalid SBoB YAML metadata: ${ex.message.orEmpty()}", ex)
            } catch (ex: YamlEngineException) {
                failIntegrity("Malformed SBoB YAML metadata: ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failIntegrity("Malformed SBoB YAML field value: ${ex.message.orEmpty()}", ex)
            }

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

    private fun decodeStrictUtf8(
        bytes: ByteArray,
        label: String,
    ): String =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (ex: CharacterCodingException) {
            failIntegrity("Invalid UTF-8 encoding in $label", ex)
        }

    private fun validateAllowlistToken(
        token: String,
        label: String,
    ) {
        if (token.isEmpty()) {
            failIntegrity("Blank entry prohibited in $label")
        }
        if (token.any { ch -> ch == ',' || ch.isWhitespace() || ch == '\\' || ch.code < MAX_ASCII_CTRL || ch.code == ASCII_DEL }) {
            failIntegrity("Invalid character in $label entry: '$token'")
        }
    }

    private fun parseAllowedClasses(bytes: ByteArray): Set<String> {
        val text = decodeStrictUtf8(bytes, SbobSealManifest.PATH_CLASSES_ALLOW)
        if (text.isEmpty()) {
            return emptySet()
        }
        if (text.contains('\r') || text.contains('\u0000')) {
            failIntegrity("Control character prohibited in ${SbobSealManifest.PATH_CLASSES_ALLOW}")
        }
        val lines = text.removeSuffix("\n").split('\n')
        val result = linkedSetOf<String>()
        for (line in lines) {
            validateAllowlistToken(line, SbobSealManifest.PATH_CLASSES_ALLOW)
            result.add(line)
        }
        return result
    }

    private fun parseAllowedProxies(bytes: ByteArray): Set<List<String>> {
        val text = decodeStrictUtf8(bytes, SbobSealManifest.PATH_PROXIES_ALLOW)
        if (text.isEmpty()) {
            return emptySet()
        }
        if (text.contains('\r') || text.contains('\u0000')) {
            failIntegrity("Control character prohibited in ${SbobSealManifest.PATH_PROXIES_ALLOW}")
        }
        val lines = text.removeSuffix("\n").split('\n')
        val result = linkedSetOf<List<String>>()
        for (line in lines) {
            if (line.isEmpty()) {
                failIntegrity("Blank line prohibited in ${SbobSealManifest.PATH_PROXIES_ALLOW}")
            }
            val tuple = line.split(',')
            for (iface in tuple) {
                validateAllowlistToken(iface, SbobSealManifest.PATH_PROXIES_ALLOW)
            }
            result.add(tuple.sorted())
        }
        return result
    }

    private fun verifyClosedSet(entryNames: Set<String>) {
        for (name in entryNames) {
            if (name.startsWith(SbobSealManifest.SBOB_PREFIX) &&
                name != SbobSealManifest.SBOB_PREFIX &&
                name !in SbobSealManifest.CLOSED_ENTRY_SET
            ) {
                failIntegrity("Unexpected entry inside closed META-INF/sbob/ namespace: $name")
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
        val text = decodeStrictUtf8(loaderManifestBytes, SbobSealManifest.PATH_LOADER_SHA256)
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
                val manifestMainClass =
                    try {
                        UniverseScanner.extractMainClass(entries["META-INF/MANIFEST.MF"])
                    } catch (ex: IOException) {
                        failIntegrity("Malformed META-INF/MANIFEST.MF: ${ex.message.orEmpty()}", ex)
                    }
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

    private fun failIntegrity(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, message, cause = cause)

    private fun requireEq(
        expected: String,
        actual: String,
        label: String,
    ) {
        if (expected != actual) {
            failIntegrity("Integrity verification mismatch for $label: expected '$expected', actual '$actual'")
        }
    }
}
