package dev.mazewall.enforcer.api

import dev.mazewall.platform.lifecycle.SandboxedPath

/** Pre-install filesystem intent. Existing descriptors and mappings are not revoked. */
public sealed interface FileSystemPolicy {
    public data object Unrestricted : FileSystemPolicy

    /** Install filesystem restriction even though no resource is granted. */
    public data object DenyAll : FileSystemPolicy

    public class AllowResources
        @JvmOverloads
        constructor(
            readPaths: Set<SandboxedPath>,
            writePaths: Set<SandboxedPath>,
            executePaths: Set<SandboxedPath> = emptySet(),
        ) : FileSystemPolicy {
            public val readPaths: Set<SandboxedPath> = java.util.Set.copyOf(readPaths)
            public val writePaths: Set<SandboxedPath> = java.util.Set.copyOf(writePaths)
            public val executePaths: Set<SandboxedPath> = java.util.Set.copyOf(executePaths)
        }
}

internal fun <S : PolicyScope> PolicyBuilder<S>.setFilesystem(policy: FileSystemPolicy): PolicyBuilder<S> =
    when (policy) {
        FileSystemPolicy.Unrestricted -> replaceFilesystemGrants(restricted = false)
        FileSystemPolicy.DenyAll -> replaceFilesystemGrants(restricted = true)
        is FileSystemPolicy.AllowResources ->
            replaceFilesystemGrants(
                restricted = true,
                readPaths = policy.readPaths,
                writePaths = policy.writePaths,
                executePaths = policy.executePaths,
            )
    }
