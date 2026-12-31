package dev.mazewall.profiler.jvmtiebpf.daemon

import dev.mazewall.profiler.jvmtiebpf.attribution.AgentDefinitionFile
import dev.mazewall.profiler.jvmtiebpf.attribution.SessionEpoch
import dev.mazewall.profiler.jvmtiebpf.attribution.TierEDefinitionArtifact
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/**
 * Resolves definition artifacts from daemon-owned configuration and an attached session.
 *
 * Control-protocol v1 never supplies a filesystem path. Operators configure the native agent to
 * publish into this root using the same `tier-e-<pid>-<session-tag>.mzse` convention.
 */
internal class TierEDaemonArtifactResolver(
    root: Path,
) {
    private val root: Path = root.toAbsolutePath().normalize()

    init {
        require(Files.isDirectory(this.root, LinkOption.NOFOLLOW_LINKS)) {
            "Tier E definition artifact root must be an existing directory"
        }
        require(!Files.isSymbolicLink(this.root)) { "Tier E definition artifact root must not be a symbolic link" }
    }

    fun resolve(session: AttachedSessionInfo): TierEDefinitionArtifact {
        require(session.pid > 0) { "attached pid must be positive" }
        require(session.sessionTag > 0) { "attached session tag must be positive" }
        val epoch = SessionEpoch(session.sessionTag.toLong())
        val path = root.resolve("tier-e-${session.pid}-${session.sessionTag.toString(16)}.mzse").normalize()
        require(path.parent == root) { "Tier E definition artifact escaped its configured root" }
        return TierEDefinitionArtifact(path, epoch)
    }

    /** Registered deployments use the operator-approved artifact name, never a namespace PID convention. */
    fun resolve(target: TierERegisteredTarget): TierEDefinitionArtifact {
        val path = root.resolve(target.artifactFileName).normalize()
        require(path.parent == root) { "Tier E registered artifact escaped its configured root" }
        return TierEDefinitionArtifact(path, target.sessionEpoch)
    }

    /** Reads the agent-selected version before BPF installation, with one bounded no-follow FD. */
    fun readMarkerProof(target: TierERegisteredTarget): TierEMarkerVersionProof {
        val name = requireNotNull(target.markerProofFileName) { "registered v2 target lacks marker proof file" }
        val path = root.resolve(name).normalize()
        require(path.parent == root && !Files.isSymbolicLink(path) && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            "marker-version proof must be a regular file under the registered artifact root"
        }
        return FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val size = channel.size()
            require(size in 1..MAX_MARKER_PROOF_BYTES) { "marker-version proof exceeds bounded size" }
            val bytes = ByteBuffer.allocate(size.toInt())
            while (bytes.hasRemaining()) check(channel.read(bytes) > 0) { "marker-version proof changed while reading" }
            TierEMarkerVersionProof.decode(bytes.array().toString(Charsets.UTF_8))
        }
    }

    /** One immutable native MZSE prefix; absence before first publication is normal. */
    fun readLive(
        artifact: TierEDefinitionArtifact,
        maxBytes: Long,
    ): AgentDefinitionFile.Contents? {
        require(maxBytes > 0) { "collector retention cannot hold a live snapshot" }
        val path = artifact.path.toAbsolutePath().normalize()
        require(path.parent == root) { "Tier E live artifact escaped registered root" }
        require(!Files.isSymbolicLink(path)) { "Tier E live artifact is a symbolic link" }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return null
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) { "Tier E live artifact must be a regular file" }
        return FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            require(channel.size() in 1..maxBytes) { "Tier E live snapshot exceeds available collector retention" }
            AgentDefinitionFile.readForSession(channel, artifact.expectedSessionEpoch)
        }
    }

    private companion object {
        const val MAX_MARKER_PROOF_BYTES = 512L
    }

    /** Reads and validates a terminal artifact through one no-follow descriptor. */
    fun readTerminal(artifact: TierEDefinitionArtifact): AgentDefinitionFile.Contents {
        val path = artifact.path.toAbsolutePath().normalize()
        require(path.parent == root) { "Tier E definition artifact is outside its configured root" }
        require(!Files.isSymbolicLink(path)) { "Tier E definition artifact must not be a symbolic link" }
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            "Tier E definition artifact must be an existing regular file"
        }
        return FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
            AgentDefinitionFile.readForSession(channel, artifact.expectedSessionEpoch).also { contents ->
                require(contents.publication?.closed == true) {
                    "Tier E definition artifact must acknowledge producer closure"
                }
            }
        }
    }
}
