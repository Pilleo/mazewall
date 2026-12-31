package dev.mazewall.portal

import java.nio.file.Path

/** Immutable worker-bundle input, addressed by a SHA-256 digest. */
public data class PortalWorkerArtifact(
    val path: Path,
    val sha256: String,
) {
    init {
        require(sha256.matches(Regex("[0-9a-fA-F]{64}"))) { "worker artifact SHA-256 must be 64 hexadecimal characters" }
    }
}
