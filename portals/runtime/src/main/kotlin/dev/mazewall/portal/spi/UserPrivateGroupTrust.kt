@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.spi

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/**
 * Captured POSIX identity and extended-attribute probes for classpath trust validation.
 *
 * Only used by [RawPortalClasspathValidation] so standard Linux `umask 0002` single-member
 * User Private Groups (UPG) work without weakening [VerifiedWorkerCache] exact `0700` checks.
 */
internal data class ClasspathTrustContext(
    val currentUid: Long,
    val currentGid: Long,
    val isSingleMemberUpg: Boolean,
    val hasNoPosixAccessAcl: (Path) -> Boolean,
) {
    companion object {
        private val NSSWITCH_PATH: Path = Path.of("/etc/nsswitch.conf")
        private val PASSWD_PATH: Path = Path.of("/etc/passwd")
        private val GROUP_PATH: Path = Path.of("/etc/group")

        fun currentProcess(engine: NativeEngine = LinuxNative): ClasspathTrustContext {
            val uid = PosixPathTrust.currentUid()
            val gid = PosixPathTrust.currentGid()
            val nsswitch = readOptionalText(NSSWITCH_PATH)
            val passwd = readRequiredText(PASSWD_PATH)
            val group = readRequiredText(GROUP_PATH)
            val isUpg =
                !nsswitch.failed &&
                    UserPrivateGroupTrust.isSingleMemberUserPrivateGroup(
                        uid = uid,
                        gid = gid,
                        nsswitchContent = nsswitch.content,
                        passwdContent = passwd,
                        groupContent = group,
                    )
            return ClasspathTrustContext(
                currentUid = uid,
                currentGid = gid,
                isSingleMemberUpg = isUpg,
                hasNoPosixAccessAcl = { path -> UserPrivateGroupTrust.hasNoPosixAccessAcl(path, engine) },
            )
        }

        private data class OptionalFileRead(
            val content: String?,
            val failed: Boolean,
        )

        private fun readOptionalText(path: Path): OptionalFileRead =
            try {
                OptionalFileRead(content = Files.readString(path), failed = false)
            } catch (_: NoSuchFileException) {
                OptionalFileRead(content = null, failed = false)
            } catch (_: IOException) {
                OptionalFileRead(content = null, failed = true)
            } catch (_: SecurityException) {
                OptionalFileRead(content = null, failed = true)
            }

        private fun readRequiredText(path: Path): String? =
            try {
                Files.readString(path)
            } catch (_: IOException) {
                null
            } catch (_: SecurityException) {
                null
            }
    }
}

/** Fail-closed verifier for Linux single-member User Private Groups and absent POSIX access ACLs. */
internal object UserPrivateGroupTrust {
    private const val POSIX_ACL_ACCESS_XATTR = "system.posix_acl_access"
    private const val PASSWD_FIELD_COUNT = 7
    private const val PASSWD_UID_INDEX = 2
    private const val PASSWD_GID_INDEX = 3
    private const val GROUP_FIELD_COUNT = 4
    private const val GROUP_GID_INDEX = 2
    private const val GROUP_MEMBERS_INDEX = 3
    private val ALLOWED_NSS_SOURCES: Set<String> = setOf("files", "systemd")
    private val TRACKED_NSS_DBS: Set<String> = setOf("passwd", "group", "initgroups")
    private val WHITESPACE_REGEX: Regex = Regex("\\s+")

    internal fun isSingleMemberUserPrivateGroup(
        uid: Long,
        gid: Long,
        nsswitchContent: String?,
        passwdContent: String?,
        groupContent: String?,
    ): Boolean {
        val inputsValid = uid > 0L && gid > 0L && passwdContent != null && groupContent != null
        val nssLocal = nsswitchContent == null || hasOnlyLocalNssSources(nsswitchContent)
        if (!inputsValid || !nssLocal) return false
        val userName = findUniquePasswdUserForUpg(uid, gid, passwdContent) ?: return false
        return matchesUniqueGroupForUpg(gid, userName, groupContent)
    }

    internal fun hasNoPosixAccessAcl(
        path: Path,
        engine: NativeEngine = LinuxNative,
    ): Boolean =
        NativeArena.ofConfined().use { arena ->
            val pathSegment = arena.allocateFrom(path.toString())
            val attrSegment = arena.allocateFrom(POSIX_ACL_ACCESS_XATTR)
            when (val result = engine.fileSystem.getExtendedAttributeSize(pathSegment, attrSegment)) {
                is LinuxNative.SyscallResult.Success -> false
                is LinuxNative.SyscallResult.Error -> result.errno == NativeConstants.ENODATA
            }
        }

    internal fun isTrustedUpgGroupWritable(
        path: Path,
        snapshot: PosixPathTrust.UnixPathSnapshot,
        trust: ClasspathTrustContext,
    ): Boolean =
        trust.isSingleMemberUpg &&
            trust.currentUid > 0L &&
            trust.currentGid > 0L &&
            snapshot.uid == trust.currentUid &&
            snapshot.gid == trust.currentGid &&
            (snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0 &&
            trust.hasNoPosixAccessAcl(path)

    internal fun isTrustedClasspathAncestorChain(
        start: Path?,
        trust: ClasspathTrustContext,
    ): Boolean {
        var component: Path? = start
        while (component != null) {
            if (!isTrustedClasspathAncestor(component, trust)) return false
            component = component.parent
        }
        return true
    }

    private fun isTrustedClasspathAncestor(
        component: Path,
        trust: ClasspathTrustContext,
    ): Boolean {
        val snapshot = PosixPathTrust.readSnapshot(component) ?: return false
        if (snapshot.isSymbolicLink || !snapshot.isDirectory) return false
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        val hasGroupWrite = (permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0
        val hasOthersWrite = (permissions and PosixPathTrust.OTHERS_WRITE_BIT) != 0
        val hasStickyBit = (snapshot.mode and PosixPathTrust.STICKY_BIT) != 0
        return when {
            snapshot.uid == PosixPathTrust.ROOT_UID ->
                (!hasGroupWrite && !hasOthersWrite) || hasStickyBit
            snapshot.uid != trust.currentUid -> false
            hasOthersWrite -> false
            !hasGroupWrite -> true
            else -> isTrustedUpgGroupWritable(component, snapshot, trust)
        }
    }

    private fun hasOnlyLocalNssSources(content: String): Boolean {
        val dbValues = parseNssDatabases(content) ?: return false
        return dbValues.containsKey("passwd") &&
            dbValues.containsKey("group") &&
            dbValues.values.all(::areNssTokensLocal)
    }

    private fun parseNssDatabases(content: String): Map<String, String>? {
        val dbValues = LinkedHashMap<String, String>()
        val lines =
            content
                .lineSequence()
                .map { it.substringBefore('#').trim() }
                .filter { it.isNotEmpty() }
                .toList()
        for (line in lines) {
            val colonIndex = line.indexOf(':')
            if (colonIndex <= 0) return null
            val dbName = line.substring(0, colonIndex).trim()
            val value = line.substring(colonIndex + 1).trim()
            if (dbName in TRACKED_NSS_DBS && dbValues.put(dbName, value) != null) return null
        }
        return dbValues
    }

    private fun areNssTokensLocal(spec: String): Boolean {
        val stripped = stripBalancedActionBlocks(spec) ?: return false
        val tokens = stripped.trim().split(WHITESPACE_REGEX).filter { it.isNotEmpty() }
        return tokens.isNotEmpty() && tokens.all { it in ALLOWED_NSS_SOURCES }
    }

    private fun stripBalancedActionBlocks(spec: String): String? {
        val out = StringBuilder(spec.length)
        var depth = 0
        for (ch in spec) {
            when (ch) {
                '[' -> {
                    depth++
                    out.append(' ')
                }
                ']' -> {
                    if (depth == 0) return null
                    depth--
                    out.append(' ')
                }
                else -> if (depth == 0) out.append(ch)
            }
        }
        return if (depth == 0) out.toString() else null
    }

    private data class PasswdEntry(
        val userName: String,
        val uid: Long,
        val gid: Long,
    )

    private fun parsePasswdEntry(rawLine: String): PasswdEntry? {
        val line = rawLine.trimEnd('\r')
        val fields = line.split(':')
        val entryUid = fields.getOrNull(PASSWD_UID_INDEX)?.toLongOrNull()
        val entryGid = fields.getOrNull(PASSWD_GID_INDEX)?.toLongOrNull()
        return if (!line.startsWith('+') &&
            !line.startsWith('-') &&
            fields.size == PASSWD_FIELD_COUNT &&
            entryUid != null &&
            entryGid != null
        ) {
            PasswdEntry(fields[0], entryUid, entryGid)
        } else {
            null
        }
    }

    private fun findUniquePasswdUserForUpg(
        targetUid: Long,
        targetGid: Long,
        passwdContent: String,
    ): String? {
        val entries =
            passwdContent
                .lineSequence()
                .map { it.trimEnd('\r') }
                .filter { it.isNotEmpty() }
                .map(::parsePasswdEntry)
                .toList()
        if (entries.any { it == null }) return null
        val parsed = entries.filterNotNull()
        val hasSharedGid = parsed.any { it.uid != targetUid && it.gid == targetGid }
        val userEntries = parsed.filter { it.uid == targetUid }
        val uniqueUser = userEntries.firstOrNull()?.userName
        val validUser =
            uniqueUser != null &&
                uniqueUser.isNotBlank() &&
                userEntries.all { it.gid == targetGid && it.userName == uniqueUser }
        return if (!hasSharedGid && validUser) uniqueUser else null
    }

    private data class GroupEntry(
        val groupName: String,
        val gid: Long,
        val membersRaw: String,
    )

    private fun parseGroupEntry(rawLine: String): GroupEntry? {
        val line = rawLine.trimEnd('\r')
        val fields = line.split(':')
        val entryGid = fields.getOrNull(GROUP_GID_INDEX)?.toLongOrNull()
        return if (!line.startsWith('+') &&
            !line.startsWith('-') &&
            fields.size == GROUP_FIELD_COUNT &&
            entryGid != null
        ) {
            GroupEntry(fields[0], entryGid, fields[GROUP_MEMBERS_INDEX])
        } else {
            null
        }
    }

    private fun matchesUniqueGroupForUpg(
        targetGid: Long,
        expectedUser: String,
        groupContent: String,
    ): Boolean {
        val entries =
            groupContent
                .lineSequence()
                .map { it.trimEnd('\r') }
                .filter { it.isNotEmpty() }
                .map(::parseGroupEntry)
                .toList()
        if (entries.any { it == null }) return false
        val matching = entries.filterNotNull().filter { it.gid == targetGid }
        return matching.isNotEmpty() &&
            matching.all { entry ->
                entry.groupName == expectedUser &&
                    (entry.membersRaw.isEmpty() || areMembersOnlyUser(entry.membersRaw, expectedUser))
            }
    }

    private fun areMembersOnlyUser(
        membersRaw: String,
        expectedUser: String,
    ): Boolean {
        val members = membersRaw.split(',')
        return members.all { it.isNotBlank() && it == expectedUser }
    }
}
