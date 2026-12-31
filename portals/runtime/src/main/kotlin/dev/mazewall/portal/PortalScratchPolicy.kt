// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import java.nio.file.Path

/**
 * Per-worker filesystem scratch policy for libraries that require temporary files
 * (for example via `java.io.tmpdir`).
 */
public sealed interface PortalScratchPolicy {
    /** Denies all worker filesystem writes (the default fail-closed baseline). */
    public data object Disabled : PortalScratchPolicy

    /**
     * Grants each worker a private `0700` ephemeral directory exposed via `-Djava.io.tmpdir`,
     * confined by pre-exec Landlock and scratch-scoped Seccomp, and deleted with
     * `NOFOLLOW_LINKS` on worker retirement and startup rollback.
     *
     * Aggregate directory byte quotas are intentionally not modeled here because unprivileged
     * Linux Landlock/Seccomp cannot enforce a directory-level disk quota; operators who need
     * a hard byte ceiling must mount [parentDirectory] on a sized `tmpfs` or filesystem quota.
     */
    public data class EphemeralDir
        @JvmOverloads
        constructor(
            public val parentDirectory: Path? = null,
        ) : PortalScratchPolicy {
            init {
                parentDirectory?.let { dir ->
                    require(dir.isAbsolute) { "portal scratch parentDirectory must be absolute: $dir" }
                }
            }
        }
}
