package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.frozenCopy
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import java.io.File
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

/** Exact object acquisitions. Read allowances are distinct from explicit read-only recipes. */
internal class PreparedResourceSet private constructor(
    val grants: List<Grant>,
    internal val strict: List<PreparedPath>,
    private val digests: Map<PreparedPath, String>,
    private val definition: PolicyDefinition<*>,
    private val native: NativeEngine,
) : Retireable {
    enum class GrantPurpose { Explicit, AutomaticRuntime }

    internal class PlannedPaths(
        val reads: Set<Path>,
        val writes: Set<Path>,
        val executes: Set<Path>,
        val explicitPaths: List<Path>,
        val runtimePaths: List<Path>,
    )

    class Grant(
        val path: PreparedPath,
        val read: Boolean,
        val write: Boolean,
        val execute: Boolean,
        val purpose: GrantPurpose,
    )

    fun requireSource(
        expected: PolicyDefinition<*>,
        engine: NativeEngine,
    ) {
        check(native === engine) { "Prepared helper resources belong to another native owner" }
        require(
            expected.copy(customViolationRegexes = definition.customViolationRegexes) == definition &&
            expected.customViolationRegexes.map { it.pattern to it.options } == definition.customViolationRegexes.map { it.pattern to it.options },
        ) {
            "Prepared helper resources do not match source policy"
        }
    }

    val generation: String = sha256(
        (
            grants.map { "${it.path.identity}\u0000${it.read}\u0000${it.write}\u0000${it.execute}" } +
                strict.map { "strict\u0000${it.identity}\u0000${digests[it]}" } +
                if (definition.requiresLandlockNet) {
                    listOf(
                        "fsEnforced\u0000${definition.enforceFilesystemLandlock}",
                        "tcpConnect\u0000${definition.tcpConnectPolicy}",
                        "tcpBind\u0000${definition.tcpBindPolicy}",
                    )
                } else {
                    emptyList()
                }
        ).sorted().joinToString("\n").toByteArray(),
    )

    @Synchronized
    fun validate() {
        grants.forEach { it.path.validate() }
        strict.forEach { path ->
            path.validate()
            if (grants.any { it.write }) requireNoWritableAliases(path)
            digests[path]?.let { check(contentDigest(path) == it) { "Read-only resource content changed: ${path.requested}" } }
        }
    }

    fun allowsRead(path: Path): Boolean = grants.any { it.read && (it.path.resolved == path || (it.path.directory && path.startsWith(it.path.resolved))) }

    fun allowsExplicitDirectoryRead(path: Path): Boolean =
        grants.any {
        it.read &&
        it.purpose == GrantPurpose.Explicit &&
        it.path.directory &&
        (it.path.resolved == path || path.startsWith(it.path.resolved))
    }

    fun allowsExplicitDirectoryWrite(path: Path): Boolean =
        grants.any {
        it.write &&
        it.purpose == GrantPurpose.Explicit &&
        it.path.directory &&
        (it.path.resolved == path || path.startsWith(it.path.resolved))
    }

    @Synchronized
    override fun retire() {
        val cleanup = ResourceRetirement()
        (grants.map { it.path } + strict).asReversed().forEach { path -> cleanup.attempt(path::retire) }
        cleanup.finish()
    }

    companion object {
        private const val MAX_RESOURCE_BYTES = 256L * 1024 * 1024

        internal fun planPaths(frozen: PolicyDefinition<*>): PlannedPaths {
            val reads = frozen.allowedFsReadPaths.map { Path.of(it.value).toAbsolutePath().normalize() }.toSet()
            val writes = frozen.allowedFsWritePaths.map { Path.of(it.value).toAbsolutePath().normalize() }.toSet()
            val executes = frozen.allowedFsExecutePaths.map { Path.of(it.value).toAbsolutePath().normalize() }.toSet()
            val explicitPaths = if (frozen.enforceFilesystemLandlock) (reads + writes + executes).toList() else emptyList()
            val runtimePaths =
                if (frozen.enforceFilesystemLandlock) {
                    val runtime = linkedSetOf(Path.of(checkNotNull(System.getProperty("java.home"))))
                    System
                        .getProperty("java.class.path", "")
                        .split(File.pathSeparator)
                        .filter { it.isNotEmpty() }
                        .forEach { runtime.add(Path.of(it)) }
                    System
                        .getProperty("jdk.module.path", "")
                        .split(File.pathSeparator)
                        .filter { it.isNotEmpty() }
                        .forEach { runtime.add(Path.of(it)) }
                    runtime.toList()
                } else {
                    emptyList()
                }
            return PlannedPaths(reads, writes, executes, explicitPaths, runtimePaths)
        }

        fun capture(
            policy: PolicyDefinition<*>,
            native: NativeEngine,
            readOnlyPaths: Set<Path> = emptySet(),
            trackedSlots: MutableList<PreparedPath.TrackedOPathSlot>? = null,
        ): PreparedResourceSet {
            val frozen = policy.frozenCopy()
            require(frozen.enforceLandlock) { "Prepared resource contracts require filesystem containment" }
            val owned = mutableListOf<PreparedPath>()
            val localSlots = mutableListOf<PreparedPath.TrackedOPathSlot>()
            var committed = false

            fun openPinned(path: Path): PreparedPath {
                val slot = PreparedPath.TrackedOPathSlot(native, path, "close prepared resource $path", "Prepared resource close is in progress")
                localSlots.add(slot)
                return slot.open().also { owned.add(it) }
            }

            return ResourceRetirement.runWithCleanup(
                action = {
                    val planned = planPaths(frozen)
                    val explicit = planned.explicitPaths.map { path ->
                        val pinned = openPinned(path)
                        Grant(pinned, path in planned.reads, path in planned.writes, path in planned.executes, GrantPurpose.Explicit)
                    }
                    val strict = readOnlyPaths.map { path -> openPinned(path) }
                    strict.forEach { path ->
                        require(explicit.any { it.read && contains(it.path, path) }) { "Read-only recipe lacks an explicit read allowance: ${path.requested}" }
                        require(explicit.none { it.write && (contains(it.path, path) || contains(path, it.path)) }) {
                            "Writable resource contradicts read-only recipe: ${path.requested}"
                        }
                        if (planned.writes.isNotEmpty()) requireNoWritableAliases(path)
                    }
                    val automatic = planned.runtimePaths.map { path ->
                        Grant(openPinned(path), true, false, true, GrantPurpose.AutomaticRuntime)
                    }
                    val digests = strict.filter { !it.directory }.associateWith { contentDigest(it) }
                    PreparedResourceSet(java.util.List.copyOf(explicit + automatic), strict, digests, frozen, native).also {
                        it.validate()
                        trackedSlots?.addAll(localSlots)
                        committed = true
                    }
                },
                cleanup = {
                    if (!committed) {
                        localSlots.asReversed().forEach { slot ->
                            attempt { slot.closeOwned()?.let { throw it.cause } }
                        }
                    }
                },
            )
        }

        private fun contains(
            parent: PreparedPath,
            child: PreparedPath,
        ): Boolean =
            parent.identity == child.identity ||
                parent.resolved == child.resolved ||
                java.nio.file.Files
                    .isSameFile(parent.descriptorPath(), child.descriptorPath()) ||
                (
                    parent.directory &&
                child.resolved.startsWith(parent.resolved)
                )

        private fun requireNoWritableAliases(path: PreparedPath) {
            require(!path.directory) { "Strict read-only directory with writable resources cannot exclude descendant aliases; select exact read-only files" }
            val links = java.nio.file.Files
                .getAttribute(path.descriptorPath(), "unix:nlink") as Number
            require(links.toLong() == 1L) { "Multiply-linked read-only file may be reachable through writable resources: ${path.requested}" }
        }

        internal fun contentDigest(path: PreparedPath): String =
            java.nio.file.Files.newInputStream(path.descriptorPath()).use { input ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(65536)
                var count = input.read(buffer)
                var bytes = 0L
                while (count >= 0) {
                    bytes += count
                    require(bytes <= MAX_RESOURCE_BYTES) { "Read-only resource exceeds bounded identity budget" }
                    digest.update(buffer, 0, count)
                    count = input.read(buffer)
                }
                HexFormat.of().formatHex(digest.digest())
            }

        private fun sha256(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
    }
}
