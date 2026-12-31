package dev.mazewall.portal.codegen

import java.nio.file.Files
import java.nio.file.Path

private const val MAX_DIGEST_SIDECAR_BYTES = 4096
private val sha256Hex = Regex("[0-9a-fA-F]{64}")

internal fun readWorkerBundleDigest(path: Path): String {
    val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_DIGEST_SIDECAR_BYTES + 1) }
    require(bytes.size <= MAX_DIGEST_SIDECAR_BYTES) {
        "portal worker digest sidecar exceeds $MAX_DIGEST_SIDECAR_BYTES bytes: $path"
    }
    val digest = String(bytes, Charsets.US_ASCII).trim { it in " \t\r\n\u000B\u000C" }
    require(digest.matches(sha256Hex)) {
        "portal worker digest sidecar must contain 64 hexadecimal characters: $path"
    }
    return digest
}
