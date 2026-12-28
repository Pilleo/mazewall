// @ref: docs/architecture/portals.md
package io.mazewall.portal

import java.nio.file.Path

/**
 * Dev-only inverted reattach descriptor emitted by `PortalWorkerMain --dev-reattach-socket <path>`:
 * `MAZEWALL_PORTAL_DEV_REATTACH=<socket>:<nonce>`.
 *
 * Strictly gated to [PortalContainmentPolicy.CrossPlatformDevOnly] and hard-refused with
 * [PortalIsolationException] whenever `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`.
 */
public class PortalDevReattach private constructor(
    public val socketPath: Path,
    public val nonce: String,
) {
    override fun equals(other: Any?): Boolean = this === other || (other is PortalDevReattach && socketPath == other.socketPath && nonce == other.nonce)

    override fun hashCode(): Int = 31 * socketPath.hashCode() + nonce.hashCode()

    override fun toString(): String = "PortalDevReattach(socketPath=$socketPath)"

    public companion object {
        public const val MARKER_PREFIX: String = "MAZEWALL_PORTAL_DEV_REATTACH="
        private const val MIN_NONCE_HEX_CHARS = 16
        private val HEX_NONCE = Regex("^[0-9a-f]{$MIN_NONCE_HEX_CHARS,128}$")

        /**
         * Validates that dev-only reattach is permitted under [containmentPolicy] and [env].
         * Throws [PortalIsolationException] whenever `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`
         * or [containmentPolicy] is not [PortalContainmentPolicy.CrossPlatformDevOnly].
         */
        @JvmStatic
        @JvmOverloads
        public fun requireAllowed(
            containmentPolicy: PortalContainmentPolicy,
            env: (String) -> String? = System::getenv,
        ) {
            PortalContainmentPolicy.requireAllowed(containmentPolicy, env)
            if (containmentPolicy !is PortalContainmentPolicy.CrossPlatformDevOnly) {
                throw PortalIsolationException(
                    "PortalDevReattach is only allowed under PortalContainmentPolicy.CrossPlatformDevOnly (got $containmentPolicy)",
                )
            }
        }

        /** Creates a validated [PortalDevReattach] session descriptor gated to [PortalContainmentPolicy.CrossPlatformDevOnly]. */
        @JvmStatic
        @JvmOverloads
        public fun of(
            socketPath: Path,
            nonce: String,
            containmentPolicy: PortalContainmentPolicy,
            env: (String) -> String? = System::getenv,
        ): PortalDevReattach {
            requireAllowed(containmentPolicy, env)
            require(socketPath.isAbsolute) { "Dev reattach socket path must be absolute: $socketPath" }
            require(HEX_NONCE.matches(nonce)) { "Dev reattach nonce must be lowercase hex ($MIN_NONCE_HEX_CHARS..128 chars)" }
            return PortalDevReattach(socketPath = socketPath, nonce = nonce)
        }

        /**
         * Parses `MAZEWALL_PORTAL_DEV_REATTACH=<socket>:<nonce>` emitted by a dev worker.
         * Returns `null` if [line] does not start with [MARKER_PREFIX].
         */
        @JvmStatic
        @JvmOverloads
        public fun parseMarker(
            line: String,
            containmentPolicy: PortalContainmentPolicy,
            env: (String) -> String? = System::getenv,
        ): PortalDevReattach? {
            if (!line.startsWith(MARKER_PREFIX)) return null
            requireAllowed(containmentPolicy, env)
            val body = line.removePrefix(MARKER_PREFIX)
            val sep = body.lastIndexOf(':')
            require(sep > 0 && sep < body.lastIndex) { "Malformed dev reattach marker" }
            val socket = Path.of(body.substring(0, sep))
            val nonce = body.substring(sep + 1)
            return of(socketPath = socket, nonce = nonce, containmentPolicy = containmentPolicy, env = env)
        }

        /** Disables call/idle timeout only while an explicit dev reattach session is active. */
        @JvmStatic
        public fun effectiveTimeoutMs(
            configuredTimeoutMs: Long,
            devReattachActive: Boolean,
        ): Long = if (devReattachActive) Long.MAX_VALUE else configuredTimeoutMs
    }
}
