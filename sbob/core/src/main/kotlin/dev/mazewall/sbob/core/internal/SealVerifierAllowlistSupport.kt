package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object SealVerifierAllowlistSupport {
    fun decodeStrictUtf8(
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
            SealVerifier.failIntegrity("Invalid UTF-8 encoding in $label", ex)
        }

    private fun validateAllowlistToken(
        token: String,
        label: String,
    ) {
        if (token.isEmpty()) {
            SealVerifier.failIntegrity("Blank entry prohibited in $label")
        }
        if (token.any { ch -> ch == ',' || ch.isWhitespace() || ch == '\\' || ch.code < SealVerifier.MAX_ASCII_CTRL || ch.code == SealVerifier.ASCII_DEL }) {
            SealVerifier.failIntegrity("Invalid character in $label entry: '$token'")
        }
    }

    fun parseAllowedClasses(bytes: ByteArray): Set<String> {
        val text = decodeStrictUtf8(bytes, SbobSealManifest.PATH_CLASSES_ALLOW)
        if (text.isEmpty()) {
            return emptySet()
        }
        if (text.contains('\r') || text.contains('\u0000')) {
            SealVerifier.failIntegrity("Control character prohibited in ${SbobSealManifest.PATH_CLASSES_ALLOW}")
        }
        val lines = text.removeSuffix("\n").split('\n')
        val result = linkedSetOf<String>()
        for (line in lines) {
            validateAllowlistToken(line, SbobSealManifest.PATH_CLASSES_ALLOW)
            result.add(line)
        }
        return result
    }

    fun parseAllowedProxies(bytes: ByteArray): Set<List<String>> {
        val text = decodeStrictUtf8(bytes, SbobSealManifest.PATH_PROXIES_ALLOW)
        if (text.isEmpty()) {
            return emptySet()
        }
        if (text.contains('\r') || text.contains('\u0000')) {
            SealVerifier.failIntegrity("Control character prohibited in ${SbobSealManifest.PATH_PROXIES_ALLOW}")
        }
        val lines = text.removeSuffix("\n").split('\n')
        val result = linkedSetOf<List<String>>()
        for (line in lines) {
            if (line.isEmpty()) {
                SealVerifier.failIntegrity("Blank line prohibited in ${SbobSealManifest.PATH_PROXIES_ALLOW}")
            }
            val tuple = line.split(',')
            for (iface in tuple) {
                validateAllowlistToken(iface, SbobSealManifest.PATH_PROXIES_ALLOW)
            }
            result.add(tuple.sorted())
        }
        return result
    }

    fun verifyClosedSet(entryNames: Set<String>) {
        for (name in entryNames) {
            if (name.startsWith(SbobSealManifest.SBOB_PREFIX) &&
                name != SbobSealManifest.SBOB_PREFIX &&
                name !in SbobSealManifest.CLOSED_ENTRY_SET
            ) {
                SealVerifier.failIntegrity("Unexpected entry inside closed META-INF/sbob/ namespace: $name")
            }
        }
    }

    fun verifySealArtifacts(
        seal: SbobSealManifest,
        actualHashes: Map<String, String>,
        actualSizes: Map<String, Long>,
    ) {
        val byPath = LinkedHashMap<String, SbobSealManifest.ArtifactEntry>()
        for (artifact in seal.artifacts) {
            if (byPath.putIfAbsent(artifact.path, artifact) != null) {
                SealVerifier.failIntegrity("Duplicate artifact entry in sbob-seal.yaml: ${artifact.path}")
            }
        }
        if (byPath.keys != actualHashes.keys) {
            SealVerifier.failIntegrity(
                "sbob-seal.yaml artifact set mismatch: recorded=${byPath.keys.sorted()} expected=${actualHashes.keys.sorted()}",
            )
        }
        for ((path, expectedActual) in actualHashes) {
            val recorded = byPath.getValue(path)
            if (recorded.sha256 != expectedActual) {
                SealVerifier.failIntegrity("Digest mismatch for $path: expected ${recorded.sha256}, actual $expectedActual")
            }
            val expectedSize = actualSizes.getValue(path)
            if (recorded.sizeBytes != expectedSize) {
                SealVerifier.failIntegrity("Size mismatch for $path: expected ${recorded.sizeBytes}, actual $expectedSize")
            }
        }
    }

    fun verifyHashLinks(
        seal: SbobSealManifest,
        base: RuntimeProfileDocument,
        jvm: SbobJvmProfile,
        canonicalActual: String,
        actualHashes: Map<String, String>,
    ) {
        SealVerifier.requireEq(seal.subject.canonicalContentSha256, canonicalActual, "sbob-seal.yaml canonicalContentSha256")
        SealVerifier.requireEq(jvm.subject.canonicalContentSha256, canonicalActual, "sbob-jvm.yaml canonicalContentSha256")
        val baseCanonical = base.metadata.annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256].orEmpty()
        SealVerifier.requireEq(baseCanonical, canonicalActual, "sbob.base.yaml canonical-jar-sha256 annotation")

        val baseJvmSha = base.metadata.annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256].orEmpty()
        SealVerifier.requireEq(baseJvmSha, actualHashes.getValue(SbobSealManifest.PATH_JVM_YAML), "sbob.base.yaml jvm-profile-sha256 annotation")
        SealVerifier.requireEq(jvm.classUniverse.allowlistSha256, actualHashes.getValue(SbobSealManifest.PATH_CLASSES_ALLOW), "sbob-jvm.yaml allowlistSha256")
        SealVerifier.requireEq(jvm.classUniverse.proxyAllowlistSha256, actualHashes.getValue(SbobSealManifest.PATH_PROXIES_ALLOW), "sbob-jvm.yaml proxyAllowlistSha256")
        SealVerifier.requireEq(jvm.classUniverse.loaderDigestSha256, actualHashes.getValue(SbobSealManifest.PATH_LOADER_SHA256), "sbob-jvm.yaml loaderDigestSha256")
    }

    fun verifyAndParseLoaderDigests(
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
                SealVerifier.failIntegrity("Duplicate entry in sbob-loader.sha256: $entryPath")
            }
            val actualBytes =
                entries[entryPath] ?: SealVerifier.failIntegrity("Missing loader class listed in sbob-loader.sha256: $entryPath")
            SealVerifier.requireEq(expectedSha, Sha256.hex(actualBytes), "loader digest for $entryPath")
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
                        SealVerifier.failIntegrity("Malformed META-INF/MANIFEST.MF: ${ex.message.orEmpty()}", ex)
                    }
                entries.keys.filter { UniverseScanner.isNestedLoaderClassPath(it, manifestMainClass) }.toSet()
            }
        if (listedPaths != expectedLoaderPaths) {
            SealVerifier.failIntegrity(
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
        SealVerifier.failIntegrity("Malformed line in sbob-loader.sha256: '$line'")
    }
}
