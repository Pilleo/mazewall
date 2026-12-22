package io.mazewall.enforcer.api

import io.mazewall.landlock.LandlockWriteAllowlist
import io.mazewall.seccomp.ProcessFilterInstaller
import java.nio.file.Path

/** Installs an irreversible, kernel-synchronized process baseline from a platform thread. */
public object ProcessLockdown {
    /** Curated Linux process-wide policies for trusted startup. */
    public enum class Preset {
        ELASTICSEARCH,
        OPENSEARCH,
        MAZEWALL,
        MAZEWALL_STRICT,
    }

    /** A verified process installation, including the current library-tracked filter depth. */
    public class Installation private constructor(
        public val filterDepth: Int,
        public val architecture: String,
        public val spawnerChannelOpen: Boolean = false,
    ) {
        internal companion object {
            @JvmSynthetic
            internal fun from(installed: ProcessFilterInstaller.InstalledProcessFilter): Installation =
                Installation(
                    filterDepth = installed.filterDepth,
                    architecture = installed.arch.name.lowercase(java.util.Locale.ROOT),
                    spawnerChannelOpen = installed.spawnerChannelOpen,
                )
        }
    }

    /** Configuration for installing an irreversible Landlock write-allowlist lockdown. */
    public data class WriteAllowlistSpec(
        public val writablePaths: Set<Path> = emptySet(),
        public val denyExecute: Boolean = false,
        public val allowedExecutePaths: Set<Path> = emptySet(),
        public val denyTcpBind: Boolean = false,
        public val tsync: Boolean = false,
    )

    /** Verified result of applying a process Landlock write-allowlist ruleset. */
    public class WriteAllowlistInstallation private constructor(
        public val abiVersion: Int,
        public val processWide: Boolean,
        public val appliedRuleCount: Int,
        public val deniedTcpBind: Boolean,
        public val handledFilesystemAccessMask: Long,
    ) {
        override fun equals(other: Any?): Boolean =
            other is WriteAllowlistInstallation &&
                abiVersion == other.abiVersion &&
                processWide == other.processWide &&
                appliedRuleCount == other.appliedRuleCount &&
                deniedTcpBind == other.deniedTcpBind &&
                handledFilesystemAccessMask == other.handledFilesystemAccessMask

        override fun hashCode(): Int =
            java.util.Objects.hash(
                abiVersion,
                processWide,
                appliedRuleCount,
                deniedTcpBind,
                handledFilesystemAccessMask,
            )

        override fun toString(): String =
            "WriteAllowlistInstallation(abiVersion=$abiVersion, processWide=$processWide, " +
                "appliedRuleCount=$appliedRuleCount, deniedTcpBind=$deniedTcpBind, " +
                "handledFilesystemAccessMask=$handledFilesystemAccessMask)"

        internal companion object {
            @JvmSynthetic
            internal fun from(receipt: LandlockWriteAllowlist.WriteAllowlistReceipt): WriteAllowlistInstallation =
                WriteAllowlistInstallation(
                    abiVersion = receipt.abiVersion,
                    processWide = receipt.processWide,
                    appliedRuleCount = receipt.appliedRuleCount,
                    deniedTcpBind = receipt.deniedTcpBind,
                    handledFilesystemAccessMask = receipt.handledFilesystemAccessMask,
                )
        }
    }

    /**
     * Applies [preset] to all existing and future threads. Installation problems are thrown to
     * the caller. Repeating a satisfied policy leaves the filter depth unchanged.
     */
    @JvmStatic
    public fun install(
        preset: Preset,
        runtime: RuntimeProfile,
    ): Installation {
        val blocked =
            when (preset) {
                Preset.ELASTICSEARCH -> ProcessFilterInstaller.ELASTICSEARCH_BLOCKED_SYSCALLS
                Preset.OPENSEARCH -> ProcessFilterInstaller.OPENSEARCH_BLOCKED_SYSCALLS
                Preset.MAZEWALL -> ProcessFilterInstaller.DENY_PROCESS_CREATION_BLOCKED_SYSCALLS
                Preset.MAZEWALL_STRICT -> ProcessFilterInstaller.MAZEWALL_STRICT_BLOCKED_SYSCALLS
            }
        val definition = ProcessFilterInstaller.policyDefinition(blocked, runtime.allowsExecutableMappings)
        return Installation.from(ProcessFilterInstaller.install(definition))
    }

    /**
     * Applies an irreversible write-allowlist Landlock ruleset to the current thread or (when
     * [WriteAllowlistSpec.tsync] is true, requiring Landlock ABI 8+) across all threads in the
     * process. Unhandled read rights remain unrestricted.
     */
    @JvmStatic
    public fun installWriteAllowlist(spec: WriteAllowlistSpec): WriteAllowlistInstallation = WriteAllowlistInstallation.from(LandlockWriteAllowlist.install(spec))
}
