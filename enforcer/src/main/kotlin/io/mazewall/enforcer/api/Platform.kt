package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.internal.FallbackConfigParser
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.MazewallException
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LinuxNative.SyscallHandledState
import io.mazewall.platform.engine.LinuxNative.SyscallResult
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.UnsupportedArchitectureException
import java.util.logging.Logger
import kotlin.contracts.ExperimentalContracts
import kotlin.contracts.contract

/**
 * Platform checks and fallback configuration.
 *
 * ARCHITECTURAL INVARIANT: Kernel capability detection is handled via a cached,
 * probe-based [KernelFeatureMatrix]. This ensures that `mazewall` remains resilient
 * to kernel version drift (e.g., Landlock ABI additions) by dynamically querying
 * capabilities at initialization rather than relying on static OS version strings.
 */
public object Platform {
    private val logger = Logger.getLogger(Platform::class.java.name)
    private val lock = Any()

    @Volatile
    private var provider: PlatformProvider = RealPlatformProvider

    internal fun currentProvider(): PlatformProvider = synchronized(lock) { provider }

    @Volatile
    private var cachedSnapshot: KernelFeatureSnapshot? = null

    /** Bumps whenever the test/runtime provider changes; probe results never cross generations. */
    @Volatile
    private var providerGeneration: Long = 0

    /**
     * Immutable matrix of supported Linux kernel features.
     */
    @JvmStatic
    public val featureMatrix: KernelFeatureMatrix
        get() = featureSnapshot.matrix

    @MazewallInternal
    public val featureSnapshot: KernelFeatureSnapshot
        get() {
            val current = cachedSnapshot
            if (current != null) return current
            synchronized(lock) {
                val secondCheck = cachedSnapshot
                if (secondCheck != null) return secondCheck
                val capturedProvider = provider
                val capturedGeneration = providerGeneration
                val resolved = KernelFeatureSnapshot.resolve(capturedProvider)
                if (providerGeneration != capturedGeneration || provider !== capturedProvider) {
                    return featureSnapshot
                }
                cachedSnapshot = resolved
                return resolved
            }
        }

    internal fun featureSnapshot(selected: PlatformProvider): KernelFeatureSnapshot = KernelFeatureSnapshot.resolve(selected)

    internal fun featureMatrix(selected: PlatformProvider): KernelFeatureMatrix = featureSnapshot(selected).matrix

    /** Selects one provider and binds production probes to the installing native owner. */
    internal fun capture(native: NativeEngine): CapturedPlatform {
        val selected = synchronized(lock) { provider }
        return CapturedPlatform(if (selected === RealPlatformProvider) RealPlatformProvider.capture(native) else selected)
    }

    /** Swaps the active platform provider for testing and fault injection. */
    @JvmStatic
    @MazewallInternal
    public fun setProvider(newProvider: PlatformProvider) {
        synchronized(lock) {
            provider = newProvider
            providerGeneration++
            cachedSnapshot = null
            isCpuCetSupportedCached = null
        }
    }

    /**
     * Restores the default RealPlatformProvider.
     */
    @JvmStatic
    @MazewallInternal
    public fun resetToDefault() {
        synchronized(lock) {
            provider = RealPlatformProvider
            providerGeneration++
            cachedSnapshot = null
            isCpuCetSupportedOverride = null
            isCpuCetSupportedCached = null
        }
    }

    /**
     * Enum defining how the library behaves when run on an unsupported platform (e.g. macOS or Windows).
     */
    public enum class FallbackBehavior {
        FAIL, // throw UnsupportedOperationException
        WARN_AND_BYPASS, // manual installer may report bypass with warning; contained executors reject it
        SILENT_BYPASS, // manual installer may report bypass without warning; contained executors reject it
    }

    /** True if [selected] reports Linux as the current operating system. */
    internal fun isLinux(selected: PlatformProvider): Boolean = selected.getOsName().equals("Linux", ignoreCase = true)

    /** True if the current operating system is Linux. */
    @JvmStatic
    public val isLinux: Boolean get() = isLinux(provider)

    internal fun validateLinux(selected: PlatformProvider) {
        if (!isLinux(selected)) {
            throw UnsupportedPlatformException("Mazewall requires Linux for kernel-level containment.")
        }
    }

    /**
     * Validates that the current operating system is Linux.
     *
     * This function uses a Kotlin contract to formalize this invariant.
     */
    @JvmStatic
    @OptIn(ExperimentalContracts::class)
    public fun validateLinux() {
        contract {
            returns()
        }
        validateLinux(provider)
    }

    /**
     * Returns true if the current platform supports seccomp filters.
     */
    @JvmStatic
    public fun isSupported(): Boolean = isSupported(provider)

    internal fun isSupported(selected: PlatformProvider): Boolean =
        isLinux(selected) &&
            selected.hasKernelSeccompSupport() &&
            isSeccompSanityCheckPassing(selected) &&
            isArchitectureSupported(selected.getOsArch())

    internal fun validateSupported(selected: PlatformProvider) {
        if (!isSupported(selected)) {
            throw UnsupportedPlatformException("Platform is not supported.")
        }
    }

    /**
     * Validates that the current platform supports seccomp filters.
     *
     * This function uses a Kotlin contract to formalize this invariant.
     */
    @JvmStatic
    @OptIn(ExperimentalContracts::class)
    public fun validateSupported() {
        contract {
            returns()
        }
        validateSupported(provider)
    }

    private fun isSeccompSanityCheckPassing(selected: PlatformProvider): Boolean {
        // Bogus Sanity Check: Ensure the kernel actively enforces seccomp.
        // We call prctl(PR_SET_SECCOMP) with an invalid mode (-1).
        // A healthy kernel should return -1 and set errno to EINVAL (22).
        // Some container environments or broken kernels might silently return 0 or a different error.
        val bogusCheck = selected.checkSeccompSanity()
        val passed = bogusCheck is SyscallResult.Error && bogusCheck.errno == NativeConstants.EINVAL
        if (!passed) {
            val (ret, errno) =
                when (bogusCheck) {
                    is SyscallResult.Success -> bogusCheck.value to 0
                    is SyscallResult.Error -> bogusCheck.rawValue to bogusCheck.errno
                }
            logger.warning(
                "Seccomp sanity check failed. The kernel returned unexpected results (ret=$ret, errno=$errno). Seccomp may be stubbed or broken in this environment.",
            )
        }
        return passed
    }

    internal fun isArchitectureSupported(osArch: String = provider.getOsArch()): Boolean =
        try {
            val _ = Arch.current(osArch)
            true
        } catch (e: UnsupportedArchitectureException) {
            logger.warning("Architecture not supported: ${e.message ?: e.javaClass.simpleName}")
            false
        } catch (e: UnsupportedOperationException) {
            logger.warning("Architecture not supported: ${e.message ?: e.javaClass.simpleName}")
            false
        }

    /**
     * Resolves the configured fallback behavior based on system properties or environment variables.
     */
    @JvmStatic
    public fun configuredFallback(): FallbackBehavior {
        val resolution =
            FallbackConfigParser.resolve(
                propertyValue = System.getProperty(FallbackConfigParser.PROPERTY),
                envValue = System.getenv(FallbackConfigParser.ENV_VAR),
            )
        resolution.invalidRawValue?.let { invalid ->
            logger.warning("Invalid fallback behavior '$invalid', defaulting to FAIL")
        }
        return resolution.behavior
    }

    /**
     * True when the current OS/architecture is one where Intel CET arch_prctl operations are
     * meaningful (Linux on x86_64). Single source of truth for the CET guard ladder.
     */
    internal val isCetPlatformEligible: Boolean
        get() =
            isLinux &&
                try {
                    Arch.current(provider.getOsArch()) == Arch.AMD64
                } catch (e: UnsupportedArchitectureException) {
                    unsupportedCetPlatform(e)
                } catch (e: UnsupportedOperationException) {
                    unsupportedCetPlatform(e)
                }

    /**
     * Probes enabled SHSTK bits using the read-only Linux status operation. Native errors and
     * unexpected return values remain distinct; enabled status does not prove a lock.
     */
    internal fun probeShstkStatus(
        native: NativeEngine = LinuxNative.snapshot(),
        platformEligible: Boolean = isCetPlatformEligible,
    ): KernelCapability<Long> {
        if (!platformEligible) return KernelCapability.Unsupported
        return try {
            NativeArena.ofConfined().use { arena ->
                val statusSeg = arena.allocate(8)
                when (val res = native.process.archPrctl(NativeConstants.ARCH_SHSTK_STATUS, statusSeg)) {
                    is SyscallResult.Success ->
                        if (res.value == 0L) {
                            KernelCapability.Available(statusSeg.readLong(0))
                        } else {
                            KernelCapability.ProbeFailed(IllegalStateException("ARCH_SHSTK_STATUS returned unexpected success value ${res.value}"))
                        }
                    is SyscallResult.Error -> KernelCapability.Rejected(res.errno)
                }
            }
        } catch (e: UnsupportedOperationException) {
            KernelCapability.ProbeFailed(e)
        } catch (e: IllegalStateException) {
            KernelCapability.ProbeFailed(e)
        } catch (e: MazewallException) {
            KernelCapability.ProbeFailed(e)
        }
    }

    private fun unsupportedCetPlatform(cause: Throwable): Boolean {
        logger.log(java.util.logging.Level.FINE, "CET is unavailable because the architecture is unsupported", cause)
        return false
    }

    internal fun isKernelCetSupported(
        native: NativeEngine = LinuxNative.snapshot(),
        platformEligible: Boolean = isCetPlatformEligible,
    ): Boolean =
        when (val status = probeShstkStatus(native, platformEligible)) {
            is KernelCapability.Available -> true
            KernelCapability.Unsupported -> false
            is KernelCapability.Rejected -> if (isUnsupportedCetErrno(status.errno)) false else throw cetStatusFailure(status)
            is KernelCapability.ProbeFailed -> throw status.cause
        }

    private fun isUnsupportedCetErrno(errno: Int): Boolean = errno == NativeConstants.ENOSYS || errno == NativeConstants.EINVAL || errno == NativeConstants.EOPNOTSUPP

    internal fun cetStatusFailure(status: KernelCapability<Long>): Throwable =
        when (status) {
            KernelCapability.Unsupported -> UnsupportedPlatformException("Shadow-stack status is unsupported on this platform")
            is KernelCapability.Rejected -> IllegalStateException("ARCH_SHSTK_STATUS failed with errno=${status.errno}")
            is KernelCapability.ProbeFailed -> status.cause
            is KernelCapability.Available -> IllegalStateException("Expected failed shadow-stack status, got enabled mask ${status.value}")
        }

    @Volatile
    internal var isCpuCetSupportedOverride: Boolean? = null

    @Volatile
    private var isCpuCetSupportedCached: Boolean? = null

    /**
     * Checks if the CPU supports Intel CET Shadow Stack by delegating to the current
     * PlatformProvider.probeCetSupported().
     */
    @JvmStatic
    public fun isCpuCetSupported(): Boolean {
        (isCpuCetSupportedOverride ?: isCpuCetSupportedCached)?.let { return it }

        // Delegate to the current provider's probe
        val capturedProvider = provider
        val capturedGeneration = providerGeneration
        val result = capturedProvider.probeCetSupported()
        return if (providerGeneration != capturedGeneration || provider !== capturedProvider) {
            isCpuCetSupported()
        } else {
            result.also { isCpuCetSupportedCached = it }
        }
    }

    /**
     * Queries the kernel for active Intel CET Shadow Stack status.
     * Returns enabled bits, or zero for an inactive/unsupported interface. Permission failures and
     * malformed native success results throw. This query does not attest locking or process coverage.
     */
    @JvmStatic
    public fun queryIntelCetStatus(): Long {
        return when (val status = probeShstkStatus()) {
            is KernelCapability.Available -> status.value
            KernelCapability.Unsupported -> 0L
            is KernelCapability.Rejected -> if (isUnsupportedCetErrno(status.errno)) 0L else throw cetStatusFailure(status)
            is KernelCapability.ProbeFailed -> throw status.cause
        }
    }

    /**
     * Immutable snapshot of in-app platform diagnostics.
     */
    public class Diagnostics(
        public val osName: String,
        public val osVersion: String,
        public val osArch: String,
        public val isLinux: Boolean,
        public val isArchitectureSupported: Boolean,
        public val isNoNewPrivsEnabled: Boolean,
        public val seccompMode: SeccompMode,
        public val yamaPtraceScope: YamaPtraceScope,
        public val features: KernelFeatureMatrix,
        public val isContainer: Boolean,
    ) {
        override fun equals(other: Any?): Boolean =
            this === other ||
                (
                    other is Diagnostics &&
                        osName == other.osName &&
                        osVersion == other.osVersion &&
                        osArch == other.osArch &&
                        isLinux == other.isLinux &&
                        isArchitectureSupported == other.isArchitectureSupported &&
                        isNoNewPrivsEnabled == other.isNoNewPrivsEnabled &&
                        seccompMode == other.seccompMode &&
                        yamaPtraceScope == other.yamaPtraceScope &&
                        features == other.features &&
                        isContainer == other.isContainer
                )

        override fun hashCode(): Int =
            java.util.Objects.hash(
                osName,
                osVersion,
                osArch,
                isLinux,
                isArchitectureSupported,
                isNoNewPrivsEnabled,
                seccompMode,
                yamaPtraceScope,
                features,
                isContainer,
            )

        override fun toString(): String {
            return """
                === Mazewall Platform Diagnostics ===
                OS Name: $osName ($osVersion)
                Architecture: $osArch (Supported: $isArchitectureSupported)
                Is Linux: $isLinux
                no_new_privs Enabled: $isNoNewPrivsEnabled
                Seccomp Mode: ${
                when (seccompMode) {
                    is SeccompMode.Disabled -> "Disabled (0)"
                    is SeccompMode.Strict -> "Strict Mode (1)"
                    is SeccompMode.Filter -> "Filter Mode (2)"
                    is SeccompMode.Error -> "Error (${seccompMode.errno})"
                }
            }
                Yama ptrace_scope: ${
                when (yamaPtraceScope) {
                    is YamaPtraceScope.Classic -> "Classic (0)"
                    is YamaPtraceScope.Restricted -> "Restricted (1)"
                    is YamaPtraceScope.AdminOnly -> "AdminOnly (2)"
                    is YamaPtraceScope.Disabled -> "Disabled (3)"
                    is YamaPtraceScope.Unknown -> "Unknown (${yamaPtraceScope.rawValue})"
                    is YamaPtraceScope.Unavailable -> "Unavailable"
                }
            }
                Kernel Features:
                  - Seccomp: ${features.seccompSupported} (TSYNC: ${features.seccompTsyncSupported}, Notif: ${features.seccompUserNotifSupported})
                  - Landlock: ${if (features.landlockSupported) "ABI v${features.landlockAbiVersion}" else "Unsupported"} (TSYNC: ${features.landlockTsyncSupported})
                Container Detected: $isContainer
                =====================================
            """.trimIndent()
        }
    }

    internal fun diagnose(
        selected: PlatformProvider,
        features: KernelFeatureMatrix = featureMatrix(selected),
    ): Diagnostics =
        Diagnostics(
            osName = selected.getOsName(),
            osVersion = selected.getOsVersion(),
            osArch = selected.getOsArch(),
            isLinux = isLinux(selected),
            isArchitectureSupported = isArchitectureSupported(selected.getOsArch()),
            isNoNewPrivsEnabled = selected.isNoNewPrivsEnabled(),
            seccompMode = selected.getSeccompMode(),
            yamaPtraceScope = selected.getYamaPtraceScope(),
            features = features,
            isContainer = selected.isContainer(),
        )

    /**
     * Run diagnostics to check system capabilities and privilege/sandboxing status.
     */
    @JvmStatic
    public fun diagnose(): Diagnostics = diagnose(provider, featureMatrix)
}
