package io.mazewall.enforcer.subprocess

import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path

internal data class FileIdentity(
    val device: Long,
    val inode: Long,
)

internal data class HostIdentity(
    val uids: Set<Int>,
    val gids: Set<Int>,
    val capEff: Long,
)

internal data class SpawnerSecurityPolicy(
    val verifyImmutablePaths: Boolean = true,
    val verifyHelperClasspathImmutable: Boolean = true,
    val allowDirectoryClasspath: Boolean = false,
    val verifyNoDangerousCapabilities: Boolean = true,
) {
    companion object {
        val STRICT: SpawnerSecurityPolicy = SpawnerSecurityPolicy()
    }
}

/**
 * Zone 0 host-VFS overwrite protection for [io.mazewall.enforcer.api.SealedProcessSpawner].
 *
 * Verifies `/proc/self/status` credentials/capabilities and ensures catalog binaries, ELF loaders,
 * `java.home`, and helper runtime JARs reside on symlink-free, non-host-writable ancestor chains.
 */
internal object ImmutablePathVerifier {
    private const val S_IFMT = 0b1111_000_000_000_000 // 0170000 octal
    private const val S_IFLNK = 0b1010_000_000_000_000 // 0120000 octal
    private const val S_IFREG = 0b1000_000_000_000_000 // 0100000 octal
    private const val S_IFDIR = 0b0100_000_000_000_000 // 0040000 octal
    private const val GROUP_WRITE_BIT = 0b000_010_000 // 0020 octal
    private const val WORLD_WRITE_BIT = 0b000_000_010 // 0002 octal
    private const val CAP_DAC_OVERRIDE_BIT = 1L shl 1
    private const val CAP_SYS_PTRACE_BIT = 1L shl 19
    private const val UNIX_IDENTITY_ATTRS = "unix:uid,gid,mode,dev,ino"
    private const val PROC_SELF_STATUS = "/proc/self/status"
    private const val HEX_RADIX = 16
    private val WHITESPACE_REGEX = Regex("\\s+")

    fun readHostIdentity(statusPath: Path = Path.of(PROC_SELF_STATUS)): HostIdentity = parseProcStatus(Files.readAllLines(statusPath))

    fun parseProcStatus(lines: List<String>): HostIdentity {
        val uids = LinkedHashSet<Int>()
        val gids = LinkedHashSet<Int>()
        var capEff: Long? = null
        for (line in lines) {
            when {
                line.startsWith("Uid:") -> parseIntFields(line.removePrefix("Uid:"), uids)
                line.startsWith("Gid:") -> parseIntFields(line.removePrefix("Gid:"), gids)
                line.startsWith("Groups:") -> parseIntFields(line.removePrefix("Groups:"), gids)
                line.startsWith("CapEff:") -> capEff = parseHexMask(line.removePrefix("CapEff:"))
            }
        }
        require(uids.isNotEmpty() && gids.isNotEmpty() && capEff != null) {
            "Incomplete /proc/self/status identity fields (uids=$uids, gids=$gids, capEff=${capEff ?: "missing"})"
        }
        return HostIdentity(uids = uids, gids = gids, capEff = capEff)
    }

    fun hasPtraceCapability(identity: HostIdentity): Boolean = (identity.capEff and CAP_SYS_PTRACE_BIT) != 0L

    fun hasDacOverrideCapability(identity: HostIdentity): Boolean = (identity.capEff and CAP_DAC_OVERRIDE_BIT) != 0L

    fun verifyHostCapabilities(identity: HostIdentity) {
        if (hasPtraceCapability(identity)) {
            throw SecurityException(
                "Refusing SealedProcessSpawner with effective CAP_SYS_PTRACE (host can attach to non-dumpable helper)",
            )
        }
        if (hasDacOverrideCapability(identity)) {
            throw SecurityException(
                "Refusing SealedProcessSpawner with effective CAP_DAC_OVERRIDE (host can overwrite root-owned binaries)",
            )
        }
    }

    fun verifyImmutablePathTree(
        path: Path,
        identity: HostIdentity,
        allowDirectory: Boolean = false,
        readOnlyMountProbe: (Path) -> Boolean = { Files.getFileStore(it).isReadOnly },
        writableProbe: (Path) -> Boolean = { Files.isWritable(it) },
    ): FileIdentity {
        val canonical = path.toRealPath()
        var current: Path = requireNotNull(canonical.root) { "Path must be absolute: $canonical" }
        var leafIdentity = inspectComponent(current, isLeaf = canonical.nameCount == 0, allowDirectory = true, identity, readOnlyMountProbe, writableProbe)
        val count = canonical.nameCount
        for (i in 0 until count) {
            current = current.resolve(canonical.getName(i))
            val isLeaf = i == count - 1
            leafIdentity =
                inspectComponent(
                    component = current,
                    isLeaf = isLeaf,
                    allowDirectory = allowDirectory || !isLeaf,
                    identity = identity,
                    readOnlyMountProbe = readOnlyMountProbe,
                    writableProbe = writableProbe,
                )
        }
        return leafIdentity
    }

    fun captureFileIdentity(path: Path): FileIdentity {
        val attrs = Files.readAttributes(path, UNIX_IDENTITY_ATTRS, LinkOption.NOFOLLOW_LINKS)
        return toFileIdentity(attrs)
    }

    fun verifyFileIdentityUnchanged(
        path: Path,
        expected: FileIdentity,
    ) {
        val attrs = Files.readAttributes(path, UNIX_IDENTITY_ATTRS, LinkOption.NOFOLLOW_LINKS)
        val mode = (attrs.getValue("mode") as Number).toInt()
        check((mode and S_IFMT) == S_IFREG) { "Catalog binary is no longer a regular non-symlink file: $path" }
        val actual = toFileIdentity(attrs)
        check(actual == expected) {
            "Catalog binary file identity changed since seal for $path (expected=$expected, actual=$actual)"
        }
    }

    private fun inspectComponent(
        component: Path,
        isLeaf: Boolean,
        allowDirectory: Boolean,
        identity: HostIdentity,
        readOnlyMountProbe: (Path) -> Boolean,
        writableProbe: (Path) -> Boolean,
    ): FileIdentity {
        val attrs = Files.readAttributes(component, UNIX_IDENTITY_ATTRS, LinkOption.NOFOLLOW_LINKS)
        val mode = (attrs.getValue("mode") as Number).toInt()
        val fileType = mode and S_IFMT
        if (fileType == S_IFLNK) {
            throw SecurityException("Symbolic link is forbidden along immutable path tree: $component")
        }
        validateComponentFileType(component, fileType, isLeaf, allowDirectory)
        if (!readOnlyMountProbe(component)) {
            verifyComponentNotWritable(component, attrs, mode, identity, writableProbe)
        }
        return toFileIdentity(attrs)
    }

    private fun validateComponentFileType(
        component: Path,
        fileType: Int,
        isLeaf: Boolean,
        allowDirectory: Boolean,
    ) {
        if (!isLeaf) {
            if (fileType != S_IFDIR) {
                throw SecurityException("Ancestor component is not a directory: $component")
            }
            return
        }
        val validLeaf = fileType == S_IFREG || (allowDirectory && fileType == S_IFDIR)
        if (!validLeaf) {
            throw SecurityException("Unsupported file type for sealed path $component (allowDirectory=$allowDirectory)")
        }
    }

    private fun verifyComponentNotWritable(
        component: Path,
        attrs: Map<String, Any>,
        mode: Int,
        identity: HostIdentity,
        writableProbe: (Path) -> Boolean,
    ) {
        val uid = (attrs.getValue("uid") as Number).toInt()
        val gid = (attrs.getValue("gid") as Number).toInt()
        when {
            uid in identity.uids ->
                rejectMutable("Path component is owned by host UID ($uid) and mutable across NO_EXEC_HOTSPOT: $component")
            (mode and WORLD_WRITE_BIT) != 0 ->
                rejectMutable("Path component is world-writable: $component")
            (mode and GROUP_WRITE_BIT) != 0 && gid in identity.gids ->
                rejectMutable("Path component is group-writable by host GID ($gid): $component")
            writableProbe(component) ->
                rejectMutable("Path component is writable by current host process: $component")
        }
    }

    private fun rejectMutable(message: String): Nothing = throw SecurityException(message)

    private fun toFileIdentity(attrs: Map<String, Any>): FileIdentity =
        FileIdentity(
            device = (attrs.getValue("dev") as Number).toLong(),
            inode = (attrs.getValue("ino") as Number).toLong(),
        )

    private fun parseIntFields(
        raw: String,
        dest: MutableSet<Int>,
    ) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return
        for (token in trimmed.split(WHITESPACE_REGEX)) {
            dest.add(token.toInt())
        }
    }

    private fun parseHexMask(raw: String): Long = raw.trim().toULong(HEX_RADIX).toLong()
}
