package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Selects and parses OCI Image Layout or Docker archive manifests from an [ArchiveBlobSource]. */
internal object OciManifestSelector {
    private const val DEFAULT_PLATFORM = "linux/amd64"
    private const val MAX_INDEX_DEPTH = 4
    private const val STREAM_BUFFER_BYTES = 8192
    private val ociDigestRegex = Regex("""^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-fA-F0-9]+$""")
    private val ociIndexMediaTypes =
        setOf(
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        )
    private val supportedLayerSuffixes = listOf(".tar", ".tar+gzip", ".tar.gzip", ".tar+zstd", ".tar.zstd")
    private val supportedPlainTarMediaTypes = setOf("application/tar", "application/x-tar")

    internal interface ArchiveBlobSource {
        fun exists(normalizedPath: String): Boolean

        fun readText(
            normalizedPath: String,
            maxBytes: Long,
        ): String?

        fun openStream(normalizedPath: String): InputStream

        fun deleteIfStaged(normalizedPath: String)
    }

    internal data class SelectedManifest(
        val imageFormat: String,
        val platform: String?,
        val digest: String?,
        val configJson: String,
        val layerPaths: List<String>,
        val layerDigests: List<String?> = emptyList(),
        val layerMediaTypes: List<String?> = emptyList(),
    )

    fun selectManifest(
        source: ArchiveBlobSource,
        platform: String?,
        imageTag: String?,
        maxMetadataBytes: Long,
        label: String,
    ): SelectedManifest {
        val hasOci = source.exists("oci-layout") && source.exists("index.json")
        val hasDocker = source.exists("manifest.json")
        if (hasOci) {
            trySelectOciManifest(source, platform, imageTag, maxMetadataBytes, allowMissingTag = hasDocker)?.let { return it }
        }
        if (hasDocker) {
            return selectDockerManifest(source, platform, imageTag, maxMetadataBytes, label)
        }
        throw failPackaging("Image '$label' contains neither OCI layout (oci-layout + index.json) nor Docker manifest.json")
    }

    private fun trySelectOciManifest(
        source: ArchiveBlobSource,
        requestedPlatform: String?,
        imageTag: String?,
        maxMetadataBytes: Long,
        allowMissingTag: Boolean,
    ): SelectedManifest? {
        val indexText = source.readText("index.json", maxMetadataBytes) ?: return null
        val descriptors =
            parseJsonObject(indexText)["manifests"] as? JsonArray
                ?: throw failPackaging("Invalid OCI index.json: missing 'manifests'")
        if (descriptors.isEmpty()) throw failPackaging("Invalid OCI index.json: empty 'manifests'")
        val picked = pickOciDescriptor(descriptors.mapNotNull { it as? JsonObject }, requestedPlatform, imageTag, allowMissingTag) ?: return null
        return resolveOciDescriptor(source, picked, requestedPlatform, maxMetadataBytes, visitedDigests = emptySet(), depth = 0)
    }

    private fun pickOciDescriptor(
        descriptors: List<JsonObject>,
        requestedPlatform: String?,
        imageTag: String?,
        allowMissingTag: Boolean,
    ): JsonObject? {
        val tagMatches = filterByImageTag(descriptors, imageTag)
        if (tagMatches.isEmpty()) {
            return if (allowMissingTag) {
                null
            } else {
                val tags = descriptors.mapNotNull(::refNameAnnotation).sorted()
                throw failPackaging("Requested --image-tag '${imageTag.orEmpty()}' not found in OCI index.json (available: $tags)")
            }
        }
        if (tagMatches.size == 1) {
            val single = tagMatches.first()
            if (requestedPlatform == null || strField(single, "mediaType") in ociIndexMediaTypes || descriptorPlatform(single) == null) {
                return single
            }
        }
        val targetPlat = requestedPlatform ?: DEFAULT_PLATFORM
        val platMatches = tagMatches.filter { descriptorPlatform(it) == targetPlat }
        if (platMatches.size == 1) return platMatches.first()
        val available = tagMatches.mapNotNull(::descriptorPlatform).ifEmpty { listOf("<unspecified>") }.sorted()
        throw failPackaging("Ambiguous or missing platform '$targetPlat' in OCI index.json (available: $available)")
    }

    private fun filterByImageTag(
        descriptors: List<JsonObject>,
        imageTag: String?,
    ): List<JsonObject> =
        if (imageTag == null) {
            descriptors
        } else {
            descriptors.filter { refNameAnnotation(it) == imageTag }
        }

    private fun refNameAnnotation(desc: JsonObject): String? = ((desc["annotations"] as? JsonObject)?.get("org.opencontainers.image.ref.name") as? JsonPrimitive)?.contentOrNull

    private fun resolveOciDescriptor(
        source: ArchiveBlobSource,
        descriptor: JsonObject,
        requestedPlatform: String?,
        maxMetadataBytes: Long,
        visitedDigests: Set<String>,
        depth: Int,
    ): SelectedManifest {
        val digest = strField(descriptor, "digest") ?: abortPackaging("OCI descriptor missing digest")
        if (depth > MAX_INDEX_DEPTH || digest in visitedDigests) {
            abortPackaging("Cyclic or overly nested OCI index detected at '$digest'")
        }
        val blobPath = digestToBlobPath(digest)
        val raw = readVerifiedBlobText(source, blobPath, digest, maxMetadataBytes)
        val mediaType = strField(descriptor, "mediaType").orEmpty()
        return if (mediaType in ociIndexMediaTypes) {
            val nested = parseJsonObject(raw)["manifests"] as? JsonArray ?: abortPackaging("Nested OCI index missing 'manifests'")
            val picked = pickOciDescriptor(nested.mapNotNull { it as? JsonObject }, requestedPlatform, imageTag = null, allowMissingTag = false)
            resolveOciDescriptor(source, requireNotNull(picked), requestedPlatform, maxMetadataBytes, visitedDigests + digest, depth + 1)
        } else {
            buildOciSelectedManifest(source, descriptor, digest, raw, requestedPlatform, maxMetadataBytes)
        }
    }

    private fun buildOciSelectedManifest(
        source: ArchiveBlobSource,
        descriptor: JsonObject,
        digest: String,
        rawManifest: String,
        requestedPlatform: String?,
        maxMetadataBytes: Long,
    ): SelectedManifest {
        val manifestObj = parseJsonObject(rawManifest)
        val configDigest = strField(manifestObj["config"] as? JsonObject, "digest") ?: abortPackaging("OCI manifest missing config.digest")
        val configJson = readVerifiedBlobText(source, digestToBlobPath(configDigest), configDigest, maxMetadataBytes)
        // Always parse config.json so corrupt config blobs fail closed even when descriptor specifies platform.
        val configPlatform = extractConfigPlatform(configJson)
        val descPlatform = descriptorPlatform(descriptor)
        if (requestedPlatform != null && descPlatform == null && configPlatform != requestedPlatform) {
            abortPackaging("Requested --platform '$requestedPlatform' does not match OCI config platform '${configPlatform ?: "<unspecified>"}'")
        }
        val layersArr = manifestObj["layers"] as? JsonArray ?: abortPackaging("OCI manifest missing 'layers'")
        val layerDigests = ArrayList<String>(layersArr.size)
        val layerMediaTypes = ArrayList<String?>(layersArr.size)
        for (layer in layersArr) {
            val layerObj = layer as? JsonObject ?: abortPackaging("Invalid OCI manifest layer entry missing digest")
            layerDigests.add(strField(layerObj, "digest") ?: abortPackaging("Invalid OCI manifest layer entry missing digest"))
            val layerMediaType = strField(layerObj, "mediaType")
            validateLayerMediaType(layerMediaType, digest)
            layerMediaTypes.add(layerMediaType)
        }
        val layerPaths = layerDigests.map(::digestToBlobPath)
        return SelectedManifest(
            imageFormat = "oci-layout",
            platform = descPlatform ?: configPlatform,
            digest = digest,
            configJson = configJson,
            layerPaths = layerPaths,
            layerDigests = layerDigests,
            layerMediaTypes = layerMediaTypes,
        )
    }

    private fun validateLayerMediaType(
        mediaType: String?,
        manifestDigest: String,
    ) {
        if (mediaType.isNullOrBlank()) return
        val normalized = mediaType.substringBefore(';').trim().lowercase(Locale.ROOT)
        val supported = normalized in supportedPlainTarMediaTypes || supportedLayerSuffixes.any { normalized.endsWith(it) }
        if (!supported) {
            abortPackaging("Unsupported OCI layer mediaType '$mediaType' in manifest '$manifestDigest'")
        }
    }

    private fun readVerifiedBlobText(
        source: ArchiveBlobSource,
        blobPath: String,
        expectedDigest: String,
        maxMetadataBytes: Long,
    ): String {
        if (!source.exists(blobPath)) abortPackaging("Missing OCI blob '$blobPath'")
        val bytes = source.openStream(blobPath).use { readBoundedBytes(it, maxMetadataBytes, blobPath) }
        verifyDigest(bytes, expectedDigest, blobPath)
        return String(bytes, StandardCharsets.UTF_8)
    }

    private fun readBoundedBytes(
        input: InputStream,
        maxBytes: Long,
        label: String,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                abortPackaging("Image metadata entry '$label' exceeds $maxBytes bytes")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun resolveDigestSpec(
        expectedDigest: String,
        label: String,
    ): Triple<String, String, String> {
        val algorithm = expectedDigest.substringBefore(':', "").lowercase(Locale.ROOT)
        val expectedHex = expectedDigest.substringAfter(':', "").lowercase(Locale.ROOT)
        val jcaAlg =
            when (algorithm) {
                "sha256" -> "SHA-256"
                "sha512" -> "SHA-512"
                else -> abortPackaging("Unsupported OCI digest algorithm '$algorithm' for '$label'")
            }
        return Triple(algorithm, jcaAlg, expectedHex)
    }

    private fun verifyDigest(
        bytes: ByteArray,
        expectedDigest: String,
        label: String,
    ) {
        val (algorithm, jcaAlg, expectedHex) = resolveDigestSpec(expectedDigest, label)
        val actualHex = MessageDigest.getInstance(jcaAlg).digest(bytes).joinToString("") { "%02x".format(it) }
        if (actualHex != expectedHex) {
            abortPackaging("OCI blob digest mismatch for '$label': expected $algorithm:$expectedHex, got $algorithm:$actualHex")
        }
    }

    internal fun verifyStreamBlobDigest(
        source: ArchiveBlobSource,
        blobPath: String,
        expectedDigest: String,
        maxBytes: Long,
        imageLabel: String,
    ) {
        val (algorithm, jcaAlg, expectedHex) = resolveDigestSpec(expectedDigest, "$blobPath in $imageLabel")
        val md = MessageDigest.getInstance(jcaAlg)
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        var total = 0L
        source.openStream(blobPath).use { stream ->
            while (true) {
                val n = stream.read(buf)
                if (n < 0) break
                if (n.toLong() > maxBytes - total) {
                    abortPackaging("Layer blob '$blobPath' exceeds limit ($maxBytes bytes) in $imageLabel")
                }
                total += n
                md.update(buf, 0, n)
            }
        }
        val actualHex = md.digest().joinToString("") { "%02x".format(it) }
        if (actualHex != expectedHex) {
            abortPackaging(
                "OCI layer digest mismatch for '$blobPath' in $imageLabel: expected $algorithm:$expectedHex, got $algorithm:$actualHex",
            )
        }
    }

    private fun selectDockerManifest(
        source: ArchiveBlobSource,
        requestedPlatform: String?,
        imageTag: String?,
        maxMetadataBytes: Long,
        label: String,
    ): SelectedManifest {
        val raw = source.readText("manifest.json", maxMetadataBytes) ?: abortPackaging("Missing Docker manifest.json in $label")
        val entries = parseJsonArray(raw, label).mapNotNull { it as? JsonObject }
        if (entries.isEmpty()) abortPackaging("Empty Docker manifest.json in $label")
        val picked = pickDockerEntry(entries, imageTag, label)
        val configPath = strField(picked, "Config")?.let { PosixTarReader.normalizeVirtualPath(it, label) } ?: abortPackaging("Docker manifest missing Config")
        val configJson = source.readText(configPath, maxMetadataBytes) ?: abortPackaging("Missing Docker config '$configPath'")
        val actualPlatform = extractConfigPlatform(configJson)
        if (requestedPlatform != null && actualPlatform != requestedPlatform) {
            abortPackaging("Requested --platform '$requestedPlatform' does not match Docker archive platform '${actualPlatform ?: "<unspecified>"}' in $label")
        }
        val layersArr = picked["Layers"] as? JsonArray ?: abortPackaging("Docker manifest missing Layers")
        val layers =
            layersArr.map { item ->
                (item as? JsonPrimitive)
                    ?.contentOrNull
                    ?.takeIf { it.isNotEmpty() }
                    ?.let { PosixTarReader.normalizeVirtualPath(it, label) }
                    ?: abortPackaging("Invalid Docker manifest layer entry in $label")
            }
        return SelectedManifest(
            imageFormat = "docker-archive",
            platform = actualPlatform,
            digest = null,
            configJson = configJson,
            layerPaths = layers,
            layerDigests = List(layers.size) { null },
            layerMediaTypes = List(layers.size) { null },
        )
    }

    private fun pickDockerEntry(
        entries: List<JsonObject>,
        imageTag: String?,
        label: String,
    ): JsonObject {
        val allTags = entries.flatMap(::repoTags).sorted()
        return when {
            imageTag != null ->
                entries.firstOrNull { imageTag in repoTags(it) }
                    ?: throw failPackaging("Requested --image-tag '$imageTag' not found in Docker manifest.json in $label (available: $allTags)")
            entries.size == 1 -> entries.first()
            else -> throw failPackaging("Multiple images in Docker manifest.json in $label; specify --image-tag (available: $allTags)")
        }
    }

    private fun repoTags(entry: JsonObject): List<String> = (entry["RepoTags"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()

    private fun digestToBlobPath(digest: String): String {
        if (!ociDigestRegex.matches(digest)) {
            abortPackaging("Invalid OCI digest '$digest'")
        }
        val colon = digest.indexOf(':')
        return "blobs/${digest.substring(0, colon)}/${digest.substring(colon + 1)}"
    }

    private fun descriptorPlatform(desc: JsonObject): String? = formatPlatform(desc["platform"] as? JsonObject)

    private fun extractConfigPlatform(configJson: String): String? = formatPlatform(parseJsonObject(configJson))

    private fun formatPlatform(obj: JsonObject?): String? {
        val os = strField(obj, "os") ?: return null
        val arch = strField(obj, "architecture") ?: return null
        val variant = strField(obj, "variant")
        return if (variant != null) "$os/$arch/$variant" else "$os/$arch"
    }

    private fun parseJsonObject(text: String): JsonObject =
        try {
            Json.parseToJsonElement(text).jsonObject
        } catch (_: SerializationException) {
            throw failPackaging("Invalid JSON metadata inside container image")
        } catch (_: IllegalArgumentException) {
            throw failPackaging("Invalid JSON metadata inside container image")
        }

    private fun parseJsonArray(
        text: String,
        label: String,
    ): JsonArray =
        try {
            Json.parseToJsonElement(text).jsonArray
        } catch (_: SerializationException) {
            throw failPackaging("Invalid Docker manifest.json in $label")
        } catch (_: IllegalArgumentException) {
            throw failPackaging("Invalid Docker manifest.json in $label")
        }

    private fun strField(
        obj: JsonObject?,
        key: String,
    ): String? = (obj?.get(key) as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotEmpty() }

    private fun failPackaging(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, message)

    private fun abortPackaging(message: String): Nothing = throw failPackaging(message)
}
