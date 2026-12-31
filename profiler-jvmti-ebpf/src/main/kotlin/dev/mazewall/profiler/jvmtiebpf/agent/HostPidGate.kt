package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.profiler.jvmtiebpf.attribution.PidNamespaceIdentity
import java.nio.file.Files
import java.nio.file.Path

internal sealed interface PidNamespaceResolution {
    data object Initial : PidNamespaceResolution

    data class Container(
        val identity: PidNamespaceIdentity,
    ) : PidNamespaceResolution
}

internal object HostPidGate {
    private const val INITIAL_PID_NAMESPACE_LINK = "pid:[4026531836]"
    private const val PID_NS_PREFIX = "pid:["
    private const val PID_NS_SUFFIX = "]"

    fun requireInitialNamespace(pidNamespaceLink: String) {
        require(pidNamespaceLink.trim() == INITIAL_PID_NAMESPACE_LINK) {
            "jvmti-ebpf-agent requires the initial PID namespace. Docker needs --privileged --pid=host."
        }
    }

    fun requireInitialNamespaceFromProc() {
        val nsPid = Path.of("/proc/self/ns/pid")
        require(Files.isSymbolicLink(nsPid)) { "jvmti-ebpf-agent cannot read /proc/self/ns/pid" }
        requireInitialNamespace(Files.readSymbolicLink(nsPid).toString())
    }

    fun parsePidNamespaceLink(pidNamespaceLink: String): Long {
        val trimmed = pidNamespaceLink.trim()
        require(trimmed.startsWith(PID_NS_PREFIX) && trimmed.endsWith(PID_NS_SUFFIX)) {
            "Invalid /proc/self/ns/pid link format: $pidNamespaceLink"
        }
        val digits = trimmed.removePrefix(PID_NS_PREFIX).removeSuffix(PID_NS_SUFFIX)
        require(digits.isNotEmpty() && digits.all { it in '0'..'9' }) {
            "Invalid /proc/self/ns/pid inode digits: $pidNamespaceLink"
        }
        val parsed =
            try {
                digits.toLong()
            } catch (overflow: NumberFormatException) {
                throw IllegalArgumentException("PID namespace inode out of range: $pidNamespaceLink", overflow)
            }
        require(parsed > 0L) { "PID namespace inode must be positive: $pidNamespaceLink" }
        return parsed
    }

    fun resolveNamespace(
        pidNamespaceLink: String,
        statDev: Long,
        statIno: Long,
    ): PidNamespaceResolution {
        val parsedIno = parsePidNamespaceLink(pidNamespaceLink)
        require(parsedIno == statIno) {
            "PID namespace stat inode $statIno does not match symlink inode $parsedIno (ensure stat follows /proc/self/ns/pid)"
        }
        return if (pidNamespaceLink.trim() == INITIAL_PID_NAMESPACE_LINK) {
            PidNamespaceResolution.Initial
        } else {
            PidNamespaceResolution.Container(PidNamespaceIdentity(dev = statDev, ino = statIno))
        }
    }

    fun resolveNamespaceFromProc(nsPidPath: Path = Path.of("/proc/self/ns/pid")): PidNamespaceResolution {
        require(Files.isSymbolicLink(nsPidPath)) { "jvmti-ebpf-agent cannot read $nsPidPath" }
        val link = Files.readSymbolicLink(nsPidPath).toString()
        // Follow the magic nsfs symlink (NO LinkOption.NOFOLLOW_LINKS) so stat returns nsfs (dev, ino), not procfs.
        val attrs = Files.readAttributes(nsPidPath, "unix:dev,ino")
        val dev = (attrs["dev"] as? Number)?.toLong() ?: error("Missing unix:dev for $nsPidPath")
        val ino = (attrs["ino"] as? Number)?.toLong() ?: error("Missing unix:ino for $nsPidPath")
        return resolveNamespace(link, dev, ino)
    }
}
