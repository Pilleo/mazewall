@file:OptIn(MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.internal.artifact.PinnedArtifactsManifestJson
import org.jetbrains.annotations.ApiStatus
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Single SHA-256-pinned module-path or classpath JAR entry in a [PinnedArtifactsManifest]. */
@MazewallExperimental
@ApiStatus.Experimental
public class PinnedManifestEntry(
    public val role: String,
    public val path: Path,
    public val sha256: String,
) {
    init {
        require(isValidRole(role)) { "Invalid manifest entry role: $role" }
        val pathString = path.toString()
        require(
            pathString.length in MIN_PATH_LENGTH..MAX_PATH_LENGTH &&
                !hasControlChars(pathString) &&
                path.isAbsolute &&
                path.normalize().toString() == pathString,
        ) {
            "Manifest entry path must be absolute, normalized, 2..4000 chars, without NUL/CR/LF: $pathString"
        }
        require(isLowercaseSha256Hex(sha256)) { "Invalid manifest entry sha256 for role $role" }
    }

    override fun equals(other: Any?): Boolean =
        other is PinnedManifestEntry &&
            role == other.role &&
            path == other.path &&
            sha256 == other.sha256

    override fun hashCode(): Int = 31 * (31 * role.hashCode() + path.hashCode()) + sha256.hashCode()

    override fun toString(): String = "PinnedManifestEntry(role=$role, path=$path, sha256=$sha256)"

    private companion object {
        const val MIN_ROLE_LENGTH = 1
        const val MAX_ROLE_LENGTH = 48
        const val MIN_PATH_LENGTH = 2
        const val MAX_PATH_LENGTH = 4000
        val RESERVED_ROLES = setOf("agent", "release", "modules", "corridor_plan")

        fun isValidRole(value: String): Boolean =
            value.length in MIN_ROLE_LENGTH..MAX_ROLE_LENGTH &&
                value !in RESERVED_ROLES &&
                value.all { ch ->
                    ch in 'a'..'z' ||
                        ch in '0'..'9' ||
                        ch == '.' ||
                        ch == '_' ||
                        ch == '-' ||
                        ch == '+'
                }
    }
}

/**
 * Unified `mazewall-artifacts/v1` manifest binding an entry frame, optional read/write roots and live dir,
 * and SHA-256-pinned module-path / classpath JARs across profiling, plan export, and probe generation.
 */
@MazewallExperimental
@ApiStatus.Experimental
public class PinnedArtifactsManifest(
    public val schema: String = SCHEMA_V1,
    public val entry: LiveCorridorFrame,
    public val readRoot: Path? = null,
    modulePath: List<PinnedManifestEntry> = emptyList(),
    classPath: List<PinnedManifestEntry>,
    public val liveDir: Path? = null,
    public val writeRoot: Path? = null,
    nativeAgents: List<PinnedManifestEntry> = emptyList(),
) {
    public val modulePath: List<PinnedManifestEntry> = java.util.List.copyOf(modulePath)
    public val classPath: List<PinnedManifestEntry> = java.util.List.copyOf(classPath)
    public val nativeAgents: List<PinnedManifestEntry> = java.util.List.copyOf(nativeAgents)

    init {
        require(schema == SCHEMA_V1) { "Unsupported pinned artifacts manifest schema: $schema (expected $SCHEMA_V1)" }
        require(this.classPath.size in 1..MAX_ENTRIES) { "Manifest classPath must contain 1..$MAX_ENTRIES entries" }
        require(this.modulePath.size <= MAX_ENTRIES) { "Manifest modulePath must contain at most $MAX_ENTRIES entries" }
        require(this.nativeAgents.size <= MAX_ENTRIES) { "Manifest nativeAgents must contain at most $MAX_ENTRIES entries" }
        val allEntries = this.modulePath + this.classPath + this.nativeAgents
        require(this.modulePath.size + this.classPath.size <= MAX_ENTRIES) {
            "Manifest total modulePath + classPath entries must not exceed $MAX_ENTRIES"
        }
        val seenRoles = HashSet<String>(allEntries.size)
        val seenPaths = HashSet<Path>(allEntries.size)
        for (item in allEntries) {
            require(seenRoles.add(item.role)) { "Duplicate manifest entry role: ${item.role}" }
            require(seenPaths.add(item.path)) { "Duplicate manifest entry path: ${item.path}" }
        }
        if (readRoot != null) {
            val rootString = readRoot.toString()
            require(
                !hasControlChars(rootString) &&
                    readRoot.isAbsolute &&
                    readRoot.normalize().toString() == rootString,
            ) {
                "Manifest readRoot must be absolute and normalized without NUL/CR/LF: $rootString"
            }
        }
        if (liveDir != null) {
            require(isValidLiveDirPath(liveDir.toString())) {
                "Manifest liveDir does not satisfy live_manifest_probe path rules: $liveDir"
            }
        }
        if (writeRoot != null) {
            val writeRootString = writeRoot.toString()
            require(
                !hasControlChars(writeRootString) &&
                    writeRoot.isAbsolute &&
                    writeRoot.normalize().toString() == writeRootString,
            ) {
                "Manifest writeRoot must be absolute and normalized without NUL/control chars: $writeRootString"
            }
            val namedRoots =
                buildList {
                    if (readRoot != null) add("readRoot" to readRoot)
                    add("writeRoot" to writeRoot)
                    if (liveDir != null) add("liveDir" to liveDir)
                }
            for (i in namedRoots.indices) {
                for (j in i + 1 until namedRoots.size) {
                    val (nameA, pathA) = namedRoots[i]
                    val (nameB, pathB) = namedRoots[j]
                    require(!pathA.startsWith(pathB) && !pathB.startsWith(pathA)) {
                        "Manifest roots must be strictly non-overlapping: $nameA=$pathA overlaps $nameB=$pathB"
                    }
                }
            }
        }
    }

    public fun toJson(): String = PinnedArtifactsManifestJson.encode(this)

    public fun verifyFilesOnDisk() {
        for (item in modulePath + classPath + nativeAgents) {
            require(Files.isRegularFile(item.path)) {
                "Pinned artifact missing or not a regular file for role '${item.role}': ${item.path}"
            }
            val actualSha = sha256File(item.path)
            require(actualSha == item.sha256) {
                "Pinned artifact SHA-256 mismatch for role '${item.role}' at ${item.path}: expected ${item.sha256}, actual $actualSha"
            }
        }
    }

    /**
     * If [nativeAgents] pins [role], verifies that [candidatePath] resolves to the exact pinned
     * real path and matches the pinned SHA-256 digest. No-op when [role] is not pinned (backward
     * compatibility with legacy manifests lacking `native_agents`).
     */
    public fun verifyPinnedNativeAgent(
        role: String,
        candidatePath: Path,
    ) {
        val entry = nativeAgents.firstOrNull { it.role == role } ?: return
        val candidateReal =
            try {
                candidatePath.toRealPath()
            } catch (ex: IOException) {
                throw IllegalArgumentException(
                    "Pinned native agent candidate missing or unreadable for role '$role': $candidatePath",
                    ex,
                )
            }
        val pinnedReal =
            try {
                entry.path.toRealPath()
            } catch (ex: IOException) {
                throw IllegalArgumentException(
                    "Pinned native agent missing or unreadable for role '$role': ${entry.path}",
                    ex,
                )
            }
        require(candidateReal == pinnedReal) {
            "Pinned native agent path mismatch for role '$role': expected $pinnedReal, actual $candidateReal"
        }
        require(Files.isRegularFile(candidateReal)) {
            "Pinned native agent is not a regular file for role '$role': $candidateReal"
        }
        val actualSha = sha256File(candidateReal)
        require(actualSha == entry.sha256) {
            "Pinned native agent SHA-256 mismatch for role '$role' at $candidateReal: expected ${entry.sha256}, actual $actualSha"
        }
    }

    override fun equals(other: Any?): Boolean =
        other is PinnedArtifactsManifest &&
            schema == other.schema &&
            entry == other.entry &&
            readRoot == other.readRoot &&
            writeRoot == other.writeRoot &&
            modulePath == other.modulePath &&
            classPath == other.classPath &&
            liveDir == other.liveDir &&
            nativeAgents == other.nativeAgents

    override fun hashCode(): Int {
        var result = schema.hashCode()
        result = 31 * result + entry.hashCode()
        result = 31 * result + (readRoot?.hashCode() ?: 0)
        result = 31 * result + (writeRoot?.hashCode() ?: 0)
        result = 31 * result + modulePath.hashCode()
        result = 31 * result + classPath.hashCode()
        result = 31 * result + (liveDir?.hashCode() ?: 0)
        result = 31 * result + nativeAgents.hashCode()
        return result
    }

    override fun toString(): String =
        "PinnedArtifactsManifest(schema=$schema, entry=$entry, readRoot=${readRoot?.toString() ?: "null"}, " +
            "writeRoot=${writeRoot?.toString() ?: "null"}, modulePath=$modulePath, classPath=$classPath, " +
            "liveDir=${liveDir?.toString() ?: "null"}, nativeAgents=$nativeAgents)"

    @MazewallExperimental
    @ApiStatus.Experimental
    public companion object {
        public const val SCHEMA_V1: String = "mazewall-artifacts/v1"
        public const val MAX_JSON_BYTES: Int = 262_144
        private const val MAX_ENTRIES: Int = 64
        private const val MIN_LIVE_DIR_LENGTH: Int = 2
        private const val MAX_LIVE_DIR_LENGTH: Int = 4000
        private const val MAX_LIVE_DIR_SEGMENT_LENGTH: Int = 255

        @JvmStatic
        public fun fromJson(document: String): PinnedArtifactsManifest {
            val bytes = document.toByteArray(StandardCharsets.UTF_8)
            require(bytes.size <= MAX_JSON_BYTES) { "PinnedArtifactsManifest JSON exceeds $MAX_JSON_BYTES bytes" }
            return PinnedArtifactsManifestJson.decode(document)
        }

        @JvmStatic
        public fun load(path: Path): PinnedArtifactsManifest {
            require(path.isAbsolute && Files.isRegularFile(path)) {
                "PinnedArtifactsManifest must be an existing absolute regular file: $path"
            }
            val bytes =
                Files.newInputStream(path).use { input ->
                    input.readNBytes(MAX_JSON_BYTES + 1)
                }
            require(bytes.size <= MAX_JSON_BYTES) {
                "PinnedArtifactsManifest file exceeds $MAX_JSON_BYTES bytes: $path"
            }
            return PinnedArtifactsManifestJson.decode(String(bytes, StandardCharsets.UTF_8))
        }

        internal fun isValidLiveDirPath(path: String): Boolean {
            val validShape =
                path.length in MIN_LIVE_DIR_LENGTH..MAX_LIVE_DIR_LENGTH &&
                    path.startsWith('/') &&
                    !path.endsWith('/') &&
                    "//" !in path
            return validShape && path.substring(1).split('/').all(::isValidLiveDirSegment)
        }

        private fun isValidLiveDirSegment(part: String): Boolean =
            part.isNotEmpty() &&
                part.length <= MAX_LIVE_DIR_SEGMENT_LENGTH &&
                part != "." &&
                part != ".." &&
                part.all(::isValidLiveDirChar)

        private fun isValidLiveDirChar(c: Char): Boolean =
            c in 'a'..'z' ||
                c in 'A'..'Z' ||
                c in '0'..'9' ||
                c == '_' ||
                c == '-' ||
                c == '.' ||
                c == '+'
    }
}

internal const val SHA256_HEX_CHARS = 64
private const val HASH_BUFFER_BYTES = 8192

private fun hasControlChars(value: String): Boolean = value.any(Char::isISOControl)

internal fun isLowercaseSha256Hex(value: String): Boolean =
    value.length == SHA256_HEX_CHARS &&
        value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

internal fun sha256File(path: Path): String {
    val digest = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path).use { input ->
        val buffer = ByteArray(HASH_BUFFER_BYTES)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
        }
    }
    return HexFormat.of().formatHex(digest.digest())
}
