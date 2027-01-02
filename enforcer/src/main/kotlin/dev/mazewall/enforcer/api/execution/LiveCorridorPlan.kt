@file:OptIn(MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.internal.artifact.LiveCorridorPlanJson
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Syscall route covered by a [LiveCorridorEntry]. */
@MazewallExperimental
@ApiStatus.Experimental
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
    FIS_OPEN0(
        boundaryOwner = "java.io.FileInputStream",
        boundaryName = "open0",
        boundaryDescriptor = "(Ljava/lang/String;)V",
    ),
    FOS_OPEN0(
        boundaryOwner = "java.io.FileOutputStream",
        boundaryName = "open0",
        boundaryDescriptor = "(Ljava/lang/String;Z)V",
    ),
    RAF_OPEN0(
        boundaryOwner = "java.io.RandomAccessFile",
        boundaryName = "open0",
        boundaryDescriptor = "(Ljava/lang/String;I)V",
    ),
    ;

    public fun boundaryFrame(): LiveCorridorFrame = LiveCorridorFrame(boundaryOwner, boundaryName, boundaryDescriptor)
}

/** Access mode authorized by a [LiveCorridorEntry]. */
@MazewallExperimental
@ApiStatus.Experimental
public enum class LiveCorridorAccess {
    READ,
    WRITE,
    APPEND_ONLY,
}

/** Advisory provenance metadata carried with a [LiveCorridorPlan]; never grants authorization. */
@MazewallExperimental
@ApiStatus.Experimental
public class LiveCorridorProvenance(
    public val source: String,
    public val policyEligibilityNote: String,
) {
    init {
        require(source.isNotBlank() && source.length <= MAX_SOURCE_LENGTH && '\u0000' !in source) {
            "Invalid plan provenance source"
        }
        require(policyEligibilityNote.isNotBlank() && policyEligibilityNote.length <= MAX_NOTE_LENGTH && '\u0000' !in policyEligibilityNote) {
            "Invalid plan provenance policyEligibilityNote"
        }
    }

    override fun equals(other: Any?): Boolean =
        other is LiveCorridorProvenance &&
            source == other.source &&
            policyEligibilityNote == other.policyEligibilityNote

    override fun hashCode(): Int = 31 * source.hashCode() + policyEligibilityNote.hashCode()

    override fun toString(): String = "LiveCorridorProvenance(source=$source, policyEligibilityNote=$policyEligibilityNote)"

    private companion object {
        const val MAX_SOURCE_LENGTH = 128
        const val MAX_NOTE_LENGTH = 256
    }
}

/** Exact JVM method identity in a [LiveCorridorPlan] corridor. */
@MazewallExperimental
@ApiStatus.Experimental
public class LiveCorridorFrame(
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

    override fun equals(other: Any?): Boolean =
        other is LiveCorridorFrame &&
            owner == other.owner &&
            name == other.name &&
            descriptor == other.descriptor

    override fun hashCode(): Int = 31 * (31 * owner.hashCode() + name.hashCode()) + descriptor.hashCode()

    override fun toString(): String = "LiveCorridorFrame(owner=$owner, name=$name, descriptor=$descriptor)"

    @MazewallExperimental
    @ApiStatus.Experimental
    public companion object {
        private const val MAX_OWNER_LENGTH = 512
        private const val MAX_NAME_LENGTH = 256
        private const val MIN_DESCRIPTOR_LENGTH = 3
        private const val MAX_DESCRIPTOR_LENGTH = 1024

        @JvmStatic
        public fun parse(spec: String): LiveCorridorFrame {
            val hashIndex = spec.indexOf('#')
            require(hashIndex > 0 && hashIndex == spec.lastIndexOf('#')) {
                "Corridor entry must use '<owner>#<name><descriptor>' format: $spec"
            }
            val owner = spec.substring(0, hashIndex)
            val member = spec.substring(hashIndex + 1)
            val parenIndex = member.indexOf('(')
            require(parenIndex > 0) {
                "Corridor entry must include method descriptor '<owner>#<name>(...)...': $spec"
            }
            return LiveCorridorFrame(
                owner = owner,
                name = member.substring(0, parenIndex),
                descriptor = member.substring(parenIndex),
            )
        }

        private fun isValidOwner(owner: String): Boolean =
            owner.isNotBlank() &&
                owner.length <= MAX_OWNER_LENGTH &&
                '/' !in owner &&
                '\u0000' !in owner &&
                "\$\$Lambda" !in owner &&
                "\$Proxy" !in owner &&
                owner.none(Char::isWhitespace)

        private fun isValidMethodName(name: String): Boolean =
            name.isNotBlank() &&
                name.length <= MAX_NAME_LENGTH &&
                name != "<clinit>" &&
                '\u0000' !in name &&
                name.none(Char::isWhitespace)
    }
}

/** SHA-256-pinned application artifact authorized to supply non-`java.base` corridor frames. */
@MazewallExperimental
@ApiStatus.Experimental
public class PinnedPlanArtifact
    @JvmOverloads
    constructor(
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

    override fun equals(other: Any?): Boolean =
        other is PinnedPlanArtifact &&
            label == other.label &&
            sha256 == other.sha256 &&
            canonicalPath == other.canonicalPath

    override fun hashCode(): Int = 31 * (31 * label.hashCode() + sha256.hashCode()) + (canonicalPath?.hashCode() ?: 0)

    override fun toString(): String = "PinnedPlanArtifact(label=$label, sha256=$sha256, canonicalPath=${canonicalPath ?: "null"})"

    private companion object {
        const val MAX_LABEL_LENGTH = 256
        const val MAX_PATH_LENGTH = 4000
    }
}

/** Ordered stack corridor from a native open boundary up to the plan's entry frame. */
@MazewallExperimental
@ApiStatus.Experimental
public class LiveCorridorEntry
    @JvmOverloads
    constructor(
        public val route: LiveCorridorRoute,
        frames: List<LiveCorridorFrame>,
        public val access: LiveCorridorAccess = LiveCorridorAccess.READ,
        pathPrefixes: List<String> = emptyList(),
    ) {
    public val frames: List<LiveCorridorFrame> = java.util.List.copyOf(frames)
    public val pathPrefixes: List<String>

    init {
        require(this.frames.size in MIN_FRAMES..MAX_FRAMES) { "Corridor frame count must be in 2..128" }
        require(this.frames.first() == route.boundaryFrame()) {
            "Corridor first frame must match route boundary"
        }
        when (route) {
            LiveCorridorRoute.FIS_OPEN0 ->
                require(access == LiveCorridorAccess.READ) {
                    "FIS_OPEN0 corridor requires access=READ"
                }
            LiveCorridorRoute.FOS_OPEN0 ->
                require(access == LiveCorridorAccess.WRITE || access == LiveCorridorAccess.APPEND_ONLY) {
                    "FOS_OPEN0 corridor requires access=WRITE or APPEND_ONLY"
                }
            LiveCorridorRoute.RAF_OPEN0 ->
                require(access == LiveCorridorAccess.READ || access == LiveCorridorAccess.WRITE) {
                    "RAF_OPEN0 corridor requires access=READ or WRITE"
                }
            LiveCorridorRoute.OPEN0,
            LiveCorridorRoute.OPENAT0,
            -> Unit
        }
        this.pathPrefixes = normalizeAndValidatePathPrefixes(pathPrefixes)
    }

    override fun equals(other: Any?): Boolean =
        other is LiveCorridorEntry &&
            route == other.route &&
            frames == other.frames &&
            access == other.access &&
            pathPrefixes == other.pathPrefixes

    override fun hashCode(): Int {
        var result = route.hashCode()
        result = 31 * result + frames.hashCode()
        result = 31 * result + access.hashCode()
        result = 31 * result + pathPrefixes.hashCode()
        return result
    }

    override fun toString(): String = "LiveCorridorEntry(route=$route, access=$access, pathPrefixes=$pathPrefixes, frames=$frames)"

    private companion object {
        const val MIN_FRAMES = 2
        const val MAX_FRAMES = 128
        const val MAX_PATH_PREFIXES = 64
        const val MAX_PATH_PREFIX_BYTES = 4095
        const val ASCII_CONTROL_LIMIT = 0x20
        const val ASCII_DEL = 0x7F

        private fun normalizeAndValidatePathPrefixes(raw: List<String>): List<String> {
            require(raw.size <= MAX_PATH_PREFIXES) { "Corridor pathPrefixes count must be <= $MAX_PATH_PREFIXES" }
            if (raw.isEmpty()) return emptyList()
            val seen = HashSet<String>(raw.size)
            for (prefix in raw) {
                validateSinglePathPrefix(prefix)
                require(seen.add(prefix)) { "Duplicate corridor pathPrefix: $prefix" }
            }
            return java.util.List.copyOf(raw.sorted())
        }

        private fun validateSinglePathPrefix(prefix: String) {
            val utf8Bytes = prefix.encodeToByteArray(throwOnInvalidSequence = true).size
            require(utf8Bytes in 1..MAX_PATH_PREFIX_BYTES) {
                "Corridor pathPrefix UTF-8 length must be in 1..$MAX_PATH_PREFIX_BYTES: $prefix"
            }
            require(
                prefix.none { ch ->
                    ch == '\u0000' || ch == '\\' || ch.code < ASCII_CONTROL_LIMIT || ch.code == ASCII_DEL
                },
            ) {
                "Corridor pathPrefix contains forbidden character"
            }
            val remainder = if (prefix.endsWith('/')) prefix.dropLast(1) else prefix
            require(remainder.isNotEmpty()) { "Corridor pathPrefix must not be empty or '/'" }
            val segments = remainder.split('/')
            require(segments.none { it.isEmpty() || it == "." || it == ".." }) {
                "Corridor pathPrefix contains empty, '.', or '..' segment: $prefix"
            }
        }
    }
}

/** Zero-dependency operator-reviewed plan defining allowed Live Corridor call stacks. */
@MazewallExperimental
@ApiStatus.Experimental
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
        require(
            this.corridors
                .map { Triple(it.route, it.frames, it.access) }
                .distinct()
                .size == this.corridors.size,
        ) {
            "Duplicate corridor entry for (route, frames, access)"
        }
        require(this.corridors.all { it.frames.last() == entry }) {
            "Every corridor last frame must match plan entry"
        }
    }

    public fun toJson(): String = LiveCorridorPlanJson.encode(this)

    public fun sha256(): String = sha256Hex(toJson().toByteArray(Charsets.UTF_8))

    @MazewallExperimental
    @ApiStatus.Experimental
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
@MazewallExperimental
@ApiStatus.Experimental
public class ReviewedLiveCorridorPlan internal constructor(
    public val plan: LiveCorridorPlan,
    public val documentSha256: String,
)

private const val SHA256_HEX_LENGTH = 64

private fun isLowercaseSha256(value: String): Boolean =
    value.length == SHA256_HEX_LENGTH &&
        value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }

private fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
