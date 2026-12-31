// @ref: docs/architecture/portals.md
package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalNativeImageAttestation
import java.nio.file.Path
import java.time.Duration
import java.util.Locale

/**
 * Opt-in specification for launching a dedicated static GraalVM Native Image portal worker
 * (`PortalNativeWorkerMain` / `PortalNativeWorker.run`) over an anonymous FD-3 `AF_UNIX` socketpair.
 *
 * Security invariants:
 * - Pre-exec Landlock (`ProcAccess.NONE`) pins the attested binary via `(st_dev, st_ino)`.
 * - Strict W^X Seccomp (`allowMmapExec = false`) forbids post-`TSYNC` `dlopen` / `PROT_EXEC`.
 * - No arbitrary caller CLI arguments are accepted; every supported flag is typed.
 * - [allowedDependencies] opt-in entries extend the baseline glibc/zlib ELF64 `DT_NEEDED` set
 *   for binaries that dynamically link additional trusted system libraries.
 * - [isolatePerCall] requires a `ServiceLoader`-registered `NativeIsolateExecutor` handling each
 *   invoked method ID (for custom `PortalNativeWorker.run(args, dispatcher)` workers, leave
 *   `isolatePerCall = false` and use `PortalRecyclePolicy.OneShot` for fresh-process isolation).
 */
public data class PortalNativeImageSpec(
    public val binaryPath: Path,
    public val sha256: String,
    public val isolatePerCall: Boolean = false,
    public val idleTimeout: Duration = DEFAULT_IDLE_TIMEOUT,
    public val allowedDependencies: Set<String> = emptySet(),
) {
        public val normalizedSha256: String = normalizeSha256Digest(sha256, "PortalNativeImageSpec.sha256")

        init {
            require(binaryPath.toString().indexOf('\u0000') < 0) {
                "PortalNativeImageSpec.binaryPath must not contain NUL bytes"
            }
            require(binaryPath.isAbsolute) {
                "PortalNativeImageSpec.binaryPath must be an absolute path: $binaryPath"
            }
            require(!idleTimeout.isZero && !idleTimeout.isNegative) {
                "PortalNativeImageSpec.idleTimeout must be positive: $idleTimeout"
            }
            require(idleTimeout.toMillis() > 0L) {
                "PortalNativeImageSpec.idleTimeout must be at least 1 ms: $idleTimeout"
            }
            for (dep in allowedDependencies) {
                require(dep.isNotBlank() && dep.indexOf('\u0000') < 0 && '/' !in dep && '\\' !in dep) {
                    "Invalid DT_NEEDED allowlist entry in PortalNativeImageSpec: '$dep'"
                }
            }
        }

        /** Creates a mutable [Builder] initialized from this specification. */
        public fun toBuilder(): Builder =
            Builder(binaryPath, sha256)
                .isolatePerCall(isolatePerCall)
                .idleTimeout(idleTimeout)
                .allowedDependencies(allowedDependencies)

        public companion object {
            public val DEFAULT_IDLE_TIMEOUT: Duration = Duration.ofSeconds(30)

            /** Creates a fluent builder for [PortalNativeImageSpec]. */
            @JvmStatic
            public fun builder(
                binaryPath: Path,
                sha256: String,
            ): Builder = Builder(binaryPath, sha256)

            /**
             * Loads a [PortalNativeImageSpec] using the sibling `<binary>.sha256` sidecar file.
             *
             * Enforces symlink-free absolute paths, POSIX owner/UPG trust on the sidecar and its
             * ancestor chain, a 4 KiB read bound, and strict single-line plain-hex or `sha256sum`
             * basename matching.
             */
            @JvmStatic
            public fun fromDigestFile(binaryPath: Path): PortalNativeImageSpec {
                require(binaryPath.toString().indexOf('\u0000') < 0) {
                    "PortalNativeImageSpec.binaryPath must not contain NUL bytes"
                }
                require(binaryPath.isAbsolute) {
                    "PortalNativeImageSpec.binaryPath must be an absolute path: $binaryPath"
                }
                val fileName =
                    requireNotNull(binaryPath.fileName) {
                        "PortalNativeImageSpec.binaryPath must name a file: $binaryPath"
                    }.toString()
                require(fileName.isNotEmpty() && fileName != "." && fileName != "..") {
                    "PortalNativeImageSpec.binaryPath must name a valid file: $binaryPath"
                }
                return fromDigestFile(binaryPath, binaryPath.resolveSibling("$fileName.sha256"))
            }

            /**
             * Loads a [PortalNativeImageSpec] from an explicit SHA-256 [digestFile] sidecar.
             *
             * Enforces symlink-free absolute paths, POSIX owner/UPG trust on [digestFile] and its
             * ancestor chain, a 4 KiB read bound, and strict single-line plain-hex or `sha256sum`
             * basename matching.
             */
            @JvmStatic
            public fun fromDigestFile(
                binaryPath: Path,
                digestFile: Path,
            ): PortalNativeImageSpec {
                val sha256 = PortalNativeImageAttestation.readTrustedDigestFile(binaryPath, digestFile)
                return PortalNativeImageSpec(binaryPath = binaryPath, sha256 = sha256)
            }
        }

        /** Fluent Java/Kotlin builder for [PortalNativeImageSpec]. */
        public class Builder internal constructor(
            private val binaryPath: Path,
            private val sha256: String,
        ) {
            private var isolatePerCall: Boolean = false
            private var idleTimeout: Duration = DEFAULT_IDLE_TIMEOUT
            private var allowedDependencies: Set<String> = emptySet()

            public fun isolatePerCall(isolatePerCall: Boolean): Builder = apply { this.isolatePerCall = isolatePerCall }

            public fun idleTimeout(idleTimeout: Duration): Builder = apply { this.idleTimeout = idleTimeout }

            public fun allowedDependencies(allowedDependencies: Set<String>): Builder = apply { this.allowedDependencies = java.util.Set.copyOf(allowedDependencies) }

            public fun addAllowedDependency(dependency: String): Builder = apply { this.allowedDependencies = java.util.Set.copyOf(this.allowedDependencies + dependency) }

            public fun build(): PortalNativeImageSpec =
                PortalNativeImageSpec(
                    binaryPath = binaryPath,
                    sha256 = sha256,
                    isolatePerCall = isolatePerCall,
                    idleTimeout = idleTimeout,
                    allowedDependencies = allowedDependencies,
                )
        }
    }

internal val SHA256_HEX_REGEX: Regex = Regex("^[0-9a-f]{64}$")

internal fun normalizeSha256Digest(
    raw: String,
    fieldName: String,
): String {
    val normalized = raw.lowercase(Locale.ROOT)
    require(SHA256_HEX_REGEX.matches(normalized)) {
        "$fieldName must be a 64-character hex SHA-256 digest"
    }
    return normalized
}
