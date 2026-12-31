@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.ffi.enforcer.internal

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

internal class LiveEnrollmentSpec(
    val owners: List<Class<*>>,
    val methods: List<java.lang.reflect.Executable>,
    val corridors: List<List<java.lang.reflect.Executable>>,
    val corridorAccesses: List<LiveCorridorAccess> = corridors.map { LiveCorridorAccess.READ },
)

internal fun requireSupportedLiveArchitecture(arch: Arch = Arch.current()) {
    if (arch != Arch.AMD64) {
        throw UnsupportedOperationException(
            "Live stack scoping currently supports Linux x86_64 (AMD64) only; got ${arch.name}",
        )
    }
}

internal fun openRouteFor(arch: Arch): Int? =
    when (arch) {
        Arch.AMD64 -> Syscall.OPEN.numberFor(arch)
        Arch.AARCH64 -> null
    }

internal fun openatRouteFor(arch: Arch): Int = Syscall.OPENAT.numberFor(arch)

internal fun expectedRouteSubsetFor(arch: Arch): List<Int> = listOfNotNull(openRouteFor(arch), openatRouteFor(arch))

internal fun resolveCheckedRoute(
    route: Int,
    arch: Arch,
): Syscall =
    when (route) {
        openRouteFor(arch) -> Syscall.OPEN
        openatRouteFor(arch) -> Syscall.OPENAT
        else -> error("Unsupported route $route for ${arch.name}")
    }

internal class CheckedObservations(
    val beforeClaim: () -> Unit,
    val afterClaim: () -> Unit,
    val afterReserve: () -> Unit,
    val beforeNotification: () -> Unit,
)

/** Independently reviewed support and trusted-host custody premise; neither is OS proof. */
internal class TrustedHelperSupport private constructor(
    val recipe: dev.mazewall.enforcer.internal.execution.ReviewedHelperSupportRecipe,
) {
    companion object {
        fun reviewed(
            support: List<dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport>,
            lifetime: dev.mazewall.enforcer.internal.execution.HelperSupportLifetime,
        ): TrustedHelperSupport {
            require(lifetime == dev.mazewall.enforcer.internal.execution.HelperSupportLifetime.NoWriters)
            return TrustedHelperSupport(
                dev.mazewall.enforcer.internal.execution.ReviewedHelperSupportRecipe
                    .capture(support),
            )
        }
    }
}
