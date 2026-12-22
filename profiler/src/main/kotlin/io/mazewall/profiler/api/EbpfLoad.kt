package io.mazewall.profiler.api

import java.nio.file.Files
import java.nio.file.Path

/**
 * Whether this process can load tracing eBPF programs.
 *
 * uid 0 inside a user namespace is not enough: `bpf(2)` needs capabilities in the
 * initial host user namespace.
 */
public sealed interface EbpfLoad {
    public data object Available : EbpfLoad

    public data object UserNamespaceRoot : EbpfLoad

    public data class Denied(
        val reason: String,
    ) : EbpfLoad
}

public object EbpfCapability {
    private const val CAP_SYS_ADMIN = 21
    private const val CAP_PERFMON = 38
    private const val CAP_BPF = 39
    private const val HEX_RADIX = 16
    private const val UID_MAP_FIELD_COUNT = 3
    private const val FULL_UID_RANGE_LENGTH = 4_294_967_295L

    @JvmStatic
    @JvmOverloads
    public fun probe(
        selfNsUser: Path = Path.of("/proc/self/ns/user"),
        initNsUser: Path = Path.of("/proc/1/ns/user"),
        status: Path = Path.of("/proc/self/status"),
        uidMap: Path = Path.of("/proc/self/uid_map"),
        euid: Int? = null,
    ): EbpfLoad {
        val statusText = readStatusText(status)
        val resolvedEuid = euid ?: statusText?.let(::parseEuid) ?: 1
        val inInitNs = sameNamespace(selfNsUser, initNsUser, uidMap)
        val capEff = statusText?.let(::parseCapEff)
        val hasBpfCaps = hasAnyBpfCap(capEff)
        return when {
            inInitNs && hasBpfCaps -> EbpfLoad.Available
            !inInitNs && resolvedEuid == 0 -> EbpfLoad.UserNamespaceRoot
            !inInitNs -> EbpfLoad.Denied("not in the initial user namespace")
            else -> EbpfLoad.Denied("missing CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN (CapEff=${capEff ?: "unreadable"})")
        }
    }

    private fun readStatusText(status: Path): String? =
        try {
            Files.readString(status)
        } catch (_: java.io.IOException) {
            null
        } catch (_: SecurityException) {
            null
        }

    private fun hasAnyBpfCap(capEff: Long?): Boolean = capEff != null && (hasCap(capEff, CAP_BPF) || hasCap(capEff, CAP_SYS_ADMIN) || hasCap(capEff, CAP_PERFMON))

    internal fun parseCapEff(statusText: String): Long? {
        val line = statusText.lineSequence().firstOrNull { it.startsWith("CapEff:") } ?: return null
        val hex = line.substringAfter(':').trim()
        return hex.toLongOrNull(HEX_RADIX)
    }

    internal fun parseInitUserNamespace(uidMapText: String): Boolean {
        val firstNonBlank = uidMapText
            .trim()
            .lineSequence()
            .firstOrNull { it.isNotBlank() }
            ?.trim()
        val parts = firstNonBlank?.split(Regex("\\s+"))
        if (parts == null || parts.size < UID_MAP_FIELD_COUNT) return false
        val inside = parts[0].toLongOrNull()
        val outside = parts[1].toLongOrNull()
        val length = parts[2].toLongOrNull()
        return inside == 0L && outside == 0L && length != null && length >= FULL_UID_RANGE_LENGTH
    }

    internal fun hasCap(
        capEff: Long,
        cap: Int,
    ): Boolean = (capEff ushr cap) and 1L == 1L

    internal fun parseEuid(statusText: String): Int? {
        val line = statusText.lineSequence().firstOrNull { it.startsWith("Uid:") } ?: return null
        val parts = line.substringAfter(':').trim().split(Regex("\\s+"))
        return parts.getOrNull(1)?.toIntOrNull() ?: parts.getOrNull(0)?.toIntOrNull()
    }

    private fun sameNamespace(
        selfNs: Path,
        initNs: Path,
        uidMap: Path,
    ): Boolean {
        val fromUidMap =
            try {
                if (Files.exists(uidMap)) {
                    parseInitUserNamespace(Files.readString(uidMap))
                } else {
                    null
                }
            } catch (_: java.io.IOException) {
                null
            } catch (_: SecurityException) {
                null
            }

        if (fromUidMap != null) {
            return fromUidMap
        }

        return try {
            Files.isSameFile(selfNs, initNs)
        } catch (_: java.io.IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
