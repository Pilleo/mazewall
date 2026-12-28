package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*

/**
 * Immutable matrix of supported Linux kernel features.
 *
 * This object is constructed at startup and allows the library to safely
 * degrade or fail-fast based on actual kernel capabilities.
 *
 * @property seccompSupported True if the kernel supports Seccomp (mode 1/2).
 * @property seccompTsyncSupported True if SECCOMP_FILTER_FLAG_TSYNC is supported (Linux 3.17+).
 * @property seccompUserNotifSupported True if SECCOMP_FILTER_FLAG_NEW_LISTENER is supported (Linux 5.0+).
 * @property landlockAbiVersion The supported Landlock ABI version (0 = Unsupported, 1-8+).
 * @property cetSupported True if Intel CET Shadow Stack is supported (requires both CPU and kernel support).
 */
public class KernelFeatureMatrix(
    public val seccompSupported: Boolean,
    public val seccompTsyncSupported: Boolean,
    public val seccompUserNotifSupported: Boolean,
    public val landlockAbiVersion: Int,
    public val cetSupported: Boolean = false,
) {
    /** True if Landlock ABI v8 is available, supporting process-wide TSYNC. */
    public val landlockTsyncSupported: Boolean get() = landlockAbiVersion >= 8

    /** True if any Landlock version is supported. */
    public val landlockSupported: Boolean get() = landlockAbiVersion >= 1

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is KernelFeatureMatrix &&
                    seccompSupported == other.seccompSupported &&
                    seccompTsyncSupported == other.seccompTsyncSupported &&
                    seccompUserNotifSupported == other.seccompUserNotifSupported &&
                    landlockAbiVersion == other.landlockAbiVersion &&
                    cetSupported == other.cetSupported
            )

    override fun hashCode(): Int =
        java.util.Objects.hash(
            seccompSupported,
            seccompTsyncSupported,
            seccompUserNotifSupported,
            landlockAbiVersion,
            cetSupported,
        )

    override fun toString(): String =
        "KernelFeatureMatrix(seccompSupported=$seccompSupported, seccompTsyncSupported=$seccompTsyncSupported, " +
            "seccompUserNotifSupported=$seccompUserNotifSupported, landlockAbiVersion=$landlockAbiVersion, cetSupported=$cetSupported)"

    public companion object {
        /**
         * Resolves the [KernelFeatureMatrix] by probing the provided [provider].
         */
        internal fun resolve(provider: PlatformProvider): KernelFeatureMatrix = KernelFeatureSnapshot.resolve(provider).matrix
    }
}
