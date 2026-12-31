// @ref: docs/architecture/portals.md
package dev.mazewall.portal

/**
 * Containment enforcement policy for portal workers.
 *
 * [LinuxKernelStrict] is always the default fail-closed baseline. [CrossPlatformDevOnly] is an
 * explicit opt-in mode that runs worker IPC over JDK 25 `StandardProtocolFamily.UNIX` sockets
 * without Linux FFM syscalls, Landlock, or Seccomp, and is hard-refused whenever
 * `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`.
 */
public sealed interface PortalContainmentPolicy {
    /** Whether OS-level kernel syscall containment (Landlock and/or Seccomp) is active. */
    public val osContainmentActive: Boolean

    /** Requires pre-exec Landlock + `TSYNC` Seccomp containment (default fail-closed baseline). */
    public data object LinuxKernelStrict : PortalContainmentPolicy {
        public override val osContainmentActive: Boolean = true
    }

    /**
     * Requires Linux Seccomp containment without Landlock filesystem rules (for restricted
     * container profiles where Landlock is unavailable).
     */
    public data object LinuxContainerSeccompOnly : PortalContainmentPolicy {
        public override val osContainmentActive: Boolean = true
    }

    /**
     * Opt-in local development mode that runs worker IPC over JDK 25 `StandardProtocolFamily.UNIX`
     * without Linux FFM syscalls, Landlock, or Seccomp. Hard-refused when
     * `MAZEWALL_REQUIRE_KERNEL_CONTAINMENT=true`.
     */
    public data object CrossPlatformDevOnly : PortalContainmentPolicy {
        public override val osContainmentActive: Boolean = false
    }

    public companion object {
        /** Environment variable that hard-refuses [CrossPlatformDevOnly] when set to `true`. */
        public const val REQUIRE_KERNEL_CONTAINMENT_ENV: String = "MAZEWALL_REQUIRE_KERNEL_CONTAINMENT"

        /** Validates that [policy] is permitted under the active environment configuration. */
        @JvmStatic
        @JvmOverloads
        public fun requireAllowed(
            policy: PortalContainmentPolicy,
            env: (String) -> String? = System::getenv,
        ) {
            when (policy) {
                LinuxKernelStrict, LinuxContainerSeccompOnly -> Unit
                CrossPlatformDevOnly -> {
                    val required = env(REQUIRE_KERNEL_CONTAINMENT_ENV)?.trim().equals("true", ignoreCase = true)
                    if (required) {
                        throw PortalIsolationException(
                            "PortalContainmentPolicy.CrossPlatformDevOnly is refused when $REQUIRE_KERNEL_CONTAINMENT_ENV=true",
                        )
                    }
                }
            }
        }
    }
}
