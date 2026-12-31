@file:OptIn(MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.internal.execution.LiveCorridorRuntimeWarmup
import org.jetbrains.annotations.ApiStatus

/**
 * Public boot-layer probe driver for `libmazewall_manifest_probe.so`.
 *
 * Warms the full Live Corridor runtime ELF closure and lazy PLT slots via
 * [LiveCorridorRuntimeWarmup], preloads any class names passed as command-line
 * arguments on the system class loader, and invokes the native `dump0` hook
 * registered by the probe agent during `VMInit`.
 */
@MazewallExperimental
@ApiStatus.Experimental
public object LiveCorridorProbeMain {
    @JvmStatic
    private external fun dump0()

    @JvmStatic
    public fun main(args: Array<String>) {
        LiveCorridorRuntimeWarmup.warmAll()
        val systemLoader = ClassLoader.getSystemClassLoader()
        for (className in args) {
            Class.forName(className, false, systemLoader)
        }
        dump0()
    }
}
