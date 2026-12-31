package dev.mazewall.enforcer.api

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Internal capability snapshot retaining details omitted by the compatibility matrix. */
@MazewallInternal
public data class KernelFeatureSnapshot(
    public val matrix: KernelFeatureMatrix,
    public val landlockCapability: KernelCapability<Int>,
) {
    @MazewallInternal
    public companion object {
        public fun resolve(provider: PlatformProvider): KernelFeatureSnapshot {
            val landlockCapability = provider.getLandlockCapability()
            val matrix =
                KernelFeatureMatrix(
                    seccompSupported = provider.hasKernelSeccompSupport(),
                    seccompTsyncSupported = provider.probeSeccompTsync(),
                    seccompUserNotifSupported = provider.probeSeccompUserNotif(),
                    landlockAbiVersion = landlockCapability.availableValueOrZero(),
                    cetSupported = provider.probeCetSupported(),
                )
            return KernelFeatureSnapshot(matrix, landlockCapability)
        }
    }
}
