package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.internal.artifact.LiveCorridorPlanJson
import io.mazewall.platform.lifecycle.MazewallInternal
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Syscall route covered by a [LiveCorridorEntry]. */
@MazewallInternal
public enum class LiveCorridorRoute(
    public val boundaryOwner: String,
    public val boundaryName: String,
    public val boundaryDescriptor: String,
) {
    OPEN0(
        boundaryOwner = "sun.nio.fs.UnixNativeDispatcher",
        boundaryName = "open0",
        boundaryDescriptor = "(JII)I",
    ),
    OPENAT0(
        boundaryOwner = "sun.nio.fs.UnixNativeDispatcher",
        boundaryName = "openat0",
        boundaryDescriptor = "(IJII)I",
    ),
    ;

    public fun boundaryFrame(): LiveCorridorFrame = LiveCorridorFrame(boundaryOwner, boundaryName, boundaryDescriptor)
}

/** Advisory provenance metadata carried with a [LiveCorridorPlan]; never grants authorization. */
@MazewallInternal
public data class LiveCorridorProvenance(
    public val source: String,
    public val policyEligibilityNote: String,
) {
    init {
        require(source.isNotBlank() && source.length <= MAX_SOURCE_LENGTH) { "Invalid plan provenance source" }
        require(policyEligibilityNote.isNotBlank() && policyEligibilityNote.length <= MAX_NOTE_LENGTH) {
            "Invalid plan provenance policyEligibilityNote"
        }
    }

    private companion object {
        const val MAX_SOURCE_LENGTH = 128
        const val MAX_NOTE_LENGTH = 256
    }
}

/** Exact JVM method identity in a [LiveCorridorPlan] corridor. */
@MazewallInternal
public data class LiveCorridorFrame(
    public val owner: String,
    public val name: String,
    public val descriptor: String,
) {
    init {
        require(isValidOwner(owner)) { "Invalid corridor frame owner: $owner" }
        require(isValidMethodName(name)) { "Invalid corridor frame method name: $name" }
        require(descriptor.length in MIN_DESCRIPTOR_LENGTH..MAX_DESCRIPTOR_LENGTH && descriptor.startsWith('(') && ')' in descriptor) {
            "Invalid corridor frame descriptor: $descriptor"
        }
    }

    private companion object {
        const val MAX_OWNER_LENGTH = 512
        const val MAX_NAME_LENGTH = 256
        const val MIN_DESCRIPTOR_LENGTH = 3
        const val MAX_DESCRIPTOR_LENGTH = 1024

        fun isValidOwner(owner: String): Boolean =
            owner.isNotBlank() &&
                owner.length <= MAX_OWNER_LENGTH &&
                '/' !in owner &&
                '\u0000' !in owner &&
                "\$\$Lambda" !in owner &&
                "\$Proxy" !in owner &&
                owner.none(Char::isWhitespace)

        fun isValidMethodName(name: String): Boolean =
            name.isNotBlank() &&
                name.length <= MAX_NAME_LENGTH &&
                name != "<clinit>" &&
                '\u0000' !in name &&
                name.none(Char::isWhitespace)
    }
}

/** SHA-256-pinned application artifact authorized to supply non-`java.base` corridor frames. */
@MazewallInternal
public data class PinnedPlanArtifact(
    public val label: String,
    public val sha256: String,
    public val canonicalPath: String? = null,
) {
    init {
        require(label.isNotBlank() && label.length <= MAX_LABEL_LENGTH && '\u0000' !in label) {
            "Invalid pinned artifact label"
        }
        require(isLowercaseSha256(sha256)) { "Invalid pinned artifact sha256" }
        if (canonicalPath != null) {
            require(canonicalPath.length in 2..MAX_PATH_LENGTH && '\u0000' !in canonicalPath) {
                "Invalid pinned artifact canonicalPath"
            }
            val parsed = Path.of(canonicalPath)
            require(parsed.isAbsolute && parsed.normalize().toString() == canonicalPath) {
                "Pinned artifact canonicalPath must be absolute and normalized"
            }
        }
    }

    private companion object {
        const val MAX_LABEL_LENGTH = 256
        const val MAX_PATH_LENGTH = 4000
    }
}

/** Ordered stack corridor from the native `open0`/`openat0` boundary up to the plan's entry frame. */
@MazewallInternal
public class LiveCorridorEntry(
    public val route: LiveCorridorRoute,
    frames: List<LiveCorridorFrame>,
) {
    public val frames: List<LiveCorridorFrame> = java.util.List.copyOf(frames)

    init {
        require(this.frames.size in MIN_FRAMES..MAX_FRAMES) { "Corridor frame count must be in 2..128" }
        require(this.frames.first() == route.boundaryFrame()) {
            "Corridor first frame must match route boundary"
        }
    }

    override fun equals(other: Any?): Boolean = other is LiveCorridorEntry && route == other.route && frames == other.frames

    override fun hashCode(): Int = 31 * route.hashCode() + frames.hashCode()

    override fun toString(): String = "LiveCorridorEntry(route=$route, frames=$frames)"

    private companion object {
        const val MIN_FRAMES = 2
        const val MAX_FRAMES = 128
    }
}

/** Zero-dependency operator-reviewed plan defining allowed Live Corridor call stacks. */
@MazewallInternal
public class LiveCorridorPlan(
    public val provenance: LiveCorridorProvenance,
    public val entry: LiveCorridorFrame,
    pinnedArtifacts: List<PinnedPlanArtifact>,
    corridors: List<LiveCorridorEntry>,
) {
    public val pinnedArtifacts: List<PinnedPlanArtifact> = java.util.List.copyOf(pinnedArtifacts)
    public val corridors: List<LiveCorridorEntry> = java.util.List.copyOf(corridors)

    init {
        require(isAllowedEntryOwner(entry.owner)) { "Forbidden entry owner: ${entry.owner}" }
        require(this.pinnedArtifacts.size in 1..MAX_PINNED_ARTIFACTS) { "Plan requires 1..64 pinned artifacts" }
        require(
            this.pinnedArtifacts
                .map { it.sha256 }
                .distinct()
                .size == this.pinnedArtifacts.size,
        ) {
            "Duplicate pinned artifact sha256"
        }
        require(
            this.pinnedArtifacts
                .map { it.label }
                .distinct()
                .size == this.pinnedArtifacts.size,
        ) {
            "Duplicate pinned artifact label"
        }
        require(this.corridors.size in 1..MAX_CORRIDORS) { "Plan requires 1..128 corridors" }
        require(this.corridors.distinct().size == this.corridors.size) { "Duplicate corridor entry" }
        require(this.corridors.all { it.frames.last() == entry }) {
            "Every corridor last frame must match plan entry"
        }
    }

    public fun toJson(): String = LiveCorridorPlanJson.encode(this)

    public fun sha256(): String = sha256Hex(toJson().toByteArray(Charsets.UTF_8))

    @MazewallInternal
    public companion object {
        public const val FORMAT_VERSION: Int = 1
        public const val MAX_JSON_BYTES: Int = 524_288
        private const val MAX_PINNED_ARTIFACTS = 64
        private const val MAX_CORRIDORS = 128
        private val FORBIDDEN_ENTRY_PREFIXES =
            listOf(
                "java.lang.invoke.",
                "java.lang.reflect.",
                "jdk.internal.reflect.",
                "java.lang.foreign.",
                "jdk.internal.foreign.",
                "jdk.internal.loader.",
            )

        private fun isAllowedEntryOwner(owner: String): Boolean =
            FORBIDDEN_ENTRY_PREFIXES.none { owner.startsWith(it) } &&
                owner != "sun.misc.Unsafe" &&
                owner != "jdk.internal.misc.Unsafe"

        @JvmStatic
        public fun fromJson(document: String): LiveCorridorPlan {
            val bytes = document.toByteArray(Charsets.UTF_8)
            require(bytes.size <= MAX_JSON_BYTES) { "LiveCorridorPlan JSON exceeds 512 KiB" }
            return LiveCorridorPlanJson.decode(document)
        }

        @JvmStatic
        public fun loadReviewed(
            document: String,
            expectedSha256: String,
        ): ReviewedLiveCorridorPlan {
            val bytes = document.toByteArray(Charsets.UTF_8)
            require(bytes.size <= MAX_JSON_BYTES) { "LiveCorridorPlan JSON exceeds 512 KiB" }
            require(isLowercaseSha256(expectedSha256)) { "Expected plan sha256 must be 64 lowercase hex characters" }
            val actualSha = sha256Hex(bytes)
            require(actualSha == expectedSha256) { "LiveCorridorPlan SHA-256 mismatch" }
            return ReviewedLiveCorridorPlan(LiveCorridorPlanJson.decode(document), expectedSha256)
        }
    }
}

/** Verified [LiveCorridorPlan] bound to an operator-pinned lowercase SHA-256 digest. */
@MazewallInternal
public class ReviewedLiveCorridorPlan internal constructor(
    public val plan: LiveCorridorPlan,
    public val documentSha256: String,
)

private const val SHA256_HEX_LENGTH = 64

private fun isLowercaseSha256(value: String): Boolean =
    value.length == SHA256_HEX_LENGTH &&
        value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

private fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
