package dev.mazewall.portal

import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.PortalGrantProvenance
import java.nio.file.Files
import java.nio.file.Path

/** Stable identifier for a broker root authorized during portal startup. */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
@JvmInline
public value class PortalGrantRootId(
    public val value: String,
) {
    init {
        require(value.isNotBlank()) { "portal grant root id must not be blank" }
        require(value.none { it.isWhitespace() }) { "portal grant root id must not contain whitespace" }
    }
}

/** One trusted directory from which a broker may create read-only capability grants. */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
public data class PortalGrantRoot(
    public val id: PortalGrantRootId,
    public val directory: Path,
)

/** Authorizes one registered service to receive read grants from a configured root. */
@OptIn(ExperimentalStdlibApi::class)
@JvmExposeBoxed
public data class PortalGrantRecipient(
    val root: PortalGrantRootId,
    val service: PortalServiceId,
)

internal data class PinnedPortalGrantRoot(
    val directory: Path,
    val identity: PortalDescriptorIdentity,
    val declaredDirectory: Path = directory,
)

/** Immutable, validated grant authority supplied once at portal runtime startup. */
public class PortalGrantRoots private constructor(
    private val directories: Map<PortalGrantRootId, PinnedPortalGrantRoot>,
    private val recipients: Set<PortalGrantRecipient>?,
) {
    internal val isEmpty: Boolean get() = directories.isEmpty()

    internal val isScoped: Boolean get() = recipients != null

    internal fun directory(id: PortalGrantRootId): Path = pinnedRoot(id).directory

    internal fun pinnedRoot(id: PortalGrantRootId): PinnedPortalGrantRoot = directories[id] ?: throw IllegalArgumentException("unknown portal grant root: ${id.value}")

    internal fun resolveUnderRoot(path: Path): Pair<PortalGrantRootId, String> {
        require(!isEmpty) { "portal has no configured grantRoots" }
        val rawString = path.toString()
        require('\u0000' !in rawString) { "NUL in path" }
        val rawAbsolute = path.toAbsolutePath()
        require(rawAbsolute.none { it.toString() == ".." }) {
            "portal grant path must not contain '..' traversal segments: $path"
        }
        val normalized = rawAbsolute.normalize()
        var bestRoot: PortalGrantRootId? = null
        var bestRelative: Path? = null
        var bestBaseDepth = -1
        for ((rootId, pinned) in directories) {
            val matchedBase =
                when {
                    normalized != pinned.directory && normalized.startsWith(pinned.directory) -> pinned.directory
                    normalized != pinned.declaredDirectory && normalized.startsWith(pinned.declaredDirectory) -> pinned.declaredDirectory
                    else -> null
                }
            if (matchedBase != null && matchedBase.nameCount > bestBaseDepth) {
                bestRoot = rootId
                bestRelative = matchedBase.relativize(normalized)
                bestBaseDepth = matchedBase.nameCount
            }
        }
        val matchedRoot =
            requireNotNull(bestRoot) {
                "path is outside configured portal grantRoots: $path"
            }
        val relative =
            checkNotNull(bestRelative)
                .toString()
                .replace(java.io.File.separatorChar, '/')
        require(relative.isNotEmpty() && !relative.startsWith('/')) {
            "path is outside configured portal grantRoots: $path"
        }
        return matchedRoot to relative
    }

    internal fun validateRecipients(manifests: List<PortalServiceManifest>) {
        val configured = recipients ?: return
        val services = manifests.mapTo(mutableSetOf()) { it.serviceId }
        require(configured.all { it.service in services }) { "Portal grant recipients must refer to registered services" }
    }

    internal fun provenance(
        issuer: PortalGrantIssuer,
        root: PortalGrantRootId,
        service: PortalServiceId,
    ): PortalGrantProvenance {
        val allowed = recipients ?: return PortalGrantProvenance(issuer, root, recipient = null)
        require(PortalGrantRecipient(root, service) in allowed) { "Portal grant root ${root.value} is not authorized for ${service.value}" }
        return PortalGrantProvenance(issuer, root, recipient = service)
    }

    public companion object {
        @JvmStatic
        public fun of(vararg roots: PortalGrantRoot): PortalGrantRoots = PortalGrantRoots(validateRoots(roots.asList()), null)

        /** Creates scoped roots. Only explicitly listed root and service pairs may mint grants. */
        @JvmStatic
        public fun scoped(
            roots: List<PortalGrantRoot>,
            recipients: List<PortalGrantRecipient>,
        ): PortalGrantRoots {
            val directories = validateRoots(roots)
            require(recipients.all { it.root in directories }) { "Portal grant recipients must refer to configured roots" }
            return PortalGrantRoots(directories, recipients.toSet())
        }

        private fun validateRoots(roots: List<PortalGrantRoot>): Map<PortalGrantRootId, PinnedPortalGrantRoot> {
            val validated = linkedMapOf<PortalGrantRootId, PinnedPortalGrantRoot>()
            roots.forEach { root ->
                require(validated.put(root.id, validate(root)) == null) { "duplicate portal grant root: ${root.id.value}" }
            }
            return validated.toMap()
        }

        @JvmStatic
        public fun empty(): PortalGrantRoots = PortalGrantRoots(emptyMap(), null)

        private fun validate(root: PortalGrantRoot): PinnedPortalGrantRoot {
            require(Files.isDirectory(root.directory)) { "portal grant root is not a directory: ${root.directory}" }
            val declared = root.directory.toAbsolutePath().normalize()
            val resolved = root.directory.toRealPath()
            return PinnedPortalGrantRoot(resolved, PortalDescriptorIdentity.measure(resolved), declared)
        }
    }
}
