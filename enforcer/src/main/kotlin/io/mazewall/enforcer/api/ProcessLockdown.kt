package io.mazewall.enforcer.api

import io.mazewall.seccomp.ProcessFilterInstaller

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
    ) {
        internal companion object {
            @JvmSynthetic
            internal fun from(installed: ProcessFilterInstaller.InstalledProcessFilter): Installation = Installation(installed.filterDepth, installed.arch.name.lowercase())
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
}
