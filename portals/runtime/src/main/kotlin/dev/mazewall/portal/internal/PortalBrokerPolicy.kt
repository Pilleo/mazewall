// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.portal.PortalContainmentPolicy
import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalNativeLibrarySpec
import dev.mazewall.portal.PortalRestartBudget
import dev.mazewall.portal.PortalScratchPolicy
import dev.mazewall.portal.PortalWorkerLogSink
import dev.mazewall.portal.spi.PortalGrantIssuer
import dev.mazewall.portal.spi.RawPortalLaunchSpec
import dev.mazewall.portal.spi.RuntimePortalLaunchSpec
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.portal.wire.PortalReplyBudget

internal data class PortalBrokerPolicy(
    val instanceMode: PortalInstanceMode = PortalInstanceMode.STATELESS,
    val restartBudget: PortalRestartBudget? = null,
    val requestBytes: PortalRequestByteBudget.Group = PortalRequestByteBudget().group(),
    val audit: PortalAuditMonitor? = null,
    val grantIssuer: PortalGrantIssuer? = null,
    val replyBytes: PortalReplyBudget.Group = PortalReplyBudget().group(),
    val rawLaunch: RawPortalLaunchSpec? = null,
    val runtimeLaunch: RuntimePortalLaunchSpec? = null,
    val scratchPolicy: PortalScratchPolicy = PortalScratchPolicy.Disabled,
    val logSink: PortalWorkerLogSink? = null,
    val nativeImage: PortalNativeImageSpec? = null,
    val nativeLibrary: PortalNativeLibrarySpec? = null,
    val containmentPolicy: PortalContainmentPolicy = PortalContainmentPolicy.LinuxKernelStrict,
    val additionalJdkModules: Set<String> = emptySet(),
    val expectedNativeSchemaFingerprint: String? = null,
    val hasHandles: Boolean = false,
) {
    init {
        if (expectedNativeSchemaFingerprint != null) {
            require(PortalWireSchema.isValidFingerprint(expectedNativeSchemaFingerprint)) {
                "expectedNativeSchemaFingerprint must match sha256:<64 lowercase hex>: '$expectedNativeSchemaFingerprint'"
            }
        }
    }

    fun validateLaunchPolicy(
        hasWorkerLaunch: Boolean,
        hasIsolatedEndpoint: Boolean,
        isStrictLaunch: Boolean,
        hasScopedGrantRoots: Boolean,
        hasSealedSpawner: Boolean = false,
        hasCgroup: Boolean = false,
        hasGrantRoots: Boolean = false,
        hasOpenFileLimit: Boolean = false,
    ) {
        PortalContainmentPolicy.requireAllowed(containmentPolicy)
        check(PortalWorkerModulePath.validateAdditionalJdkModules(additionalJdkModules).size == additionalJdkModules.size)
        validateContainmentPolicyCompatibility(
            hasIsolatedEndpoint = hasIsolatedEndpoint,
            hasSealedSpawner = hasSealedSpawner,
            hasCgroup = hasCgroup,
            hasGrantRoots = hasGrantRoots,
            hasOpenFileLimit = hasOpenFileLimit,
        )
        require(nativeImage == null || nativeLibrary == null) {
            "portal cannot combine PortalNativeImageSpec with PortalNativeLibrarySpec"
        }
        if (nativeImage != null) {
            require(rawLaunch == null && runtimeLaunch == null) {
                "native image portal cannot be combined with raw or runtime JVM launch"
            }
            require(!hasWorkerLaunch) { "native image portal cannot be combined with codegen worker launch" }
            require(!hasIsolatedEndpoint) { "native image portal does not support isolated launcher endpoints" }
            require(isStrictLaunch) { "native image portal requires strict launch profile" }
            require(!hasScopedGrantRoots) { "native image portal does not support service-scoped grant roots" }
            return
        }
        require(expectedNativeSchemaFingerprint == null) {
            "expectedNativeSchemaFingerprint requires PortalNativeImageSpec"
        }
        val label =
            when {
                rawLaunch != null -> {
                    require(runtimeLaunch == null) { "raw portal cannot be combined with runtime portal launch" }
                    "raw portal"
                }
                runtimeLaunch != null -> "runtime portal"
                else -> return
            }
        require(!hasWorkerLaunch) { "$label cannot be combined with codegen worker launch" }
        require(!hasIsolatedEndpoint) { "$label does not support isolated launcher endpoints" }
        require(isStrictLaunch) { "$label requires strict launch profile" }
        requireNotNull(grantIssuer) { "$label requires a dedicated grant issuer" }
        require(!hasScopedGrantRoots) { "$label does not support service-scoped grant roots" }
    }

    private fun validateContainmentPolicyCompatibility(
        hasIsolatedEndpoint: Boolean,
        hasSealedSpawner: Boolean,
        hasCgroup: Boolean,
        hasGrantRoots: Boolean,
        hasOpenFileLimit: Boolean,
    ) {
        when (containmentPolicy) {
            PortalContainmentPolicy.LinuxKernelStrict -> Unit
            PortalContainmentPolicy.LinuxContainerSeccompOnly -> {
                require(nativeImage == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalNativeImageSpec"
                }
                require(nativeLibrary == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalNativeLibrarySpec"
                }
                require(audit == null) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalDenialObservation"
                }
                require(scratchPolicy is PortalScratchPolicy.Disabled) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support ephemeral scratch directories"
                }
                require(!hasIsolatedEndpoint) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalLaunchProfile.isolated"
                }
                require(!hasSealedSpawner) {
                    "PortalContainmentPolicy.LinuxContainerSeccompOnly does not support PortalSealedSpawner"
                }
            }
            PortalContainmentPolicy.CrossPlatformDevOnly -> {
                require(!hasGrantRoots) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Capability.ReadFd or non-empty PortalGrantRoots"
                }
                require(nativeImage == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalNativeImageSpec"
                }
                require(nativeLibrary == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalNativeLibrarySpec"
                }
                require(audit == null) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalDenialObservation"
                }
                require(scratchPolicy is PortalScratchPolicy.Disabled) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support ephemeral scratch directories"
                }
                require(!hasIsolatedEndpoint) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalLaunchProfile.isolated"
                }
                require(!hasSealedSpawner) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support PortalSealedSpawner"
                }
                require(!hasCgroup) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support Linux cgroups"
                }
                require(!hasOpenFileLimit) {
                    "PortalContainmentPolicy.CrossPlatformDevOnly does not support RLIMIT_NOFILE worker resource limits"
                }
            }
        }
    }
}
