// @ref: docs/architecture/portals.md
package io.mazewall.portal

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
     * Note: [maxBytes] is validated positively as the declared scratch budget; unprivileged
     * Linux Landlock/Seccomp alone does not enforce aggregate directory byte quotas without a
     * sized `tmpfs` mount or filesystem quota.
     */
    public data class EphemeralDir
        @JvmOverloads
        constructor(
            public val maxBytes: Long,
            public val parentDirectory: Path? = null,
        ) : PortalScratchPolicy {
            init {
                require(maxBytes > 0L) { "portal scratch maxBytes must be positive: $maxBytes" }
                parentDirectory?.let { dir ->
                    require(dir.isAbsolute) { "portal scratch parentDirectory must be absolute: $dir" }
                }
            }
        }
}
