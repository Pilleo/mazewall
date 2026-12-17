package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.UniverseScanner
import io.mazewall.sbob.core.internal.ZipHygieneScanner
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import java.util.zip.ZipFile
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * TOCTOU-safe fail-closed cryptographic verifier for sealed Fat JARs and `EXTRACTED_LAUNCHER` roots.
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
    public fun verifyFatJar(jarPath: Path): SbobSealManifest {
        val scan = ZipHygieneScanner.scanJar(jarPath)
        if (scan.hasOuterSignature) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Outer signed Fat JARs are rejected during SBoB verification: $jarPath",
            )
        }
        val entries = TreeMap<String, ByteArray>()
        ZipFile(jarPath.toFile()).use { zip ->
            val enum = zip.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                if (!entry.isDirectory) {
                    zip.getInputStream(entry).use { input ->
                        entries[entry.name] = input.readAllBytes()
                    }
                }
            }
        }
        return verifyInMemoryEntries(entries)
    }

    /** Verifies an extracted `--launcher` directory [appRoot], rejecting symlinks and tampered entries. */
    public fun verifyExtractedLauncher(
        appRoot: Path,
        requireReadOnlyMount: Boolean = false,
    ): SbobSealManifest {
        if (!Files.isDirectory(appRoot)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "App root is not a directory: $appRoot",
            )
        }
        if (requireReadOnlyMount && !Files.getFileStore(appRoot).isReadOnly) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "EXTRACTED_LAUNCHER requires a read-only mount under ST_RDONLY: $appRoot",
            )
        }
        val entries = collectSafeExtractedEntries(appRoot)
        return verifyInMemoryEntries(entries)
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

    private fun verifyInMemoryEntries(entries: Map<String, ByteArray>): SbobSealManifest {
        verifyClosedSet(entries.keys)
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

        val canonicalActual = UniverseScanner.computeCanonicalHash(entries)
        val jvmActualSha = Sha256.hex(jvmBytes)
        val actualHashes = mapOf(
            SbobSealManifest.PATH_BASE_YAML to Sha256.hex(baseBytes),
            SbobSealManifest.PATH_JVM_YAML to jvmActualSha,
            SbobSealManifest.PATH_CLASSES_ALLOW to Sha256.hex(classesBytes),
            SbobSealManifest.PATH_PROXIES_ALLOW to Sha256.hex(proxiesBytes),
            SbobSealManifest.PATH_LOADER_SHA256 to Sha256.hex(loaderBytes),
        )

        verifySealArtifacts(seal, actualHashes)
        verifyHashLinks(seal, base, jvm, canonicalActual, actualHashes)
        verifyLoaderClassDigests(loaderBytes, entries)
        return seal
    }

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
    ) {
        val byPath = seal.artifacts.associateBy { it.path }
        for ((path, expectedActual) in actualHashes) {
            val recorded = byPath[path] ?: throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Artifact missing from sbob-seal.yaml: $path",
            )
            if (recorded.sha256 != expectedActual) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Digest mismatch for $path: expected ${recorded.sha256}, actual $expectedActual",
                )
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

    private fun verifyLoaderClassDigests(
        loaderManifestBytes: ByteArray,
        entries: Map<String, ByteArray>,
    ) {
        val text = String(loaderManifestBytes, StandardCharsets.UTF_8)
        val listedPaths = HashSet<String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) {
                continue
            }
            val parts = line.split("  ", limit = 2)
            if (parts.size != 2) {
                failIntegrity("Malformed line in sbob-loader.sha256: '$line'")
            }
            val (expectedSha, entryPath) = parts
            if (!listedPaths.add(entryPath)) {
                failIntegrity("Duplicate entry in sbob-loader.sha256: $entryPath")
            }
            val actualBytes =
                entries[entryPath] ?: failIntegrity("Missing loader class listed in sbob-loader.sha256: $entryPath")
            requireEq(expectedSha, Sha256.hex(actualBytes), "loader digest for $entryPath")
        }
        val expectedLoaderPaths =
            entries.keys
                .filter { it.startsWith("org/springframework/boot/loader/") && it.endsWith(".class") }
                .toSet()
        if (listedPaths != expectedLoaderPaths) {
            failIntegrity(
                "sbob-loader.sha256 set mismatch against archive loader classes: " +
                    "listed=$listedPaths expected=$expectedLoaderPaths",
            )
        }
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
