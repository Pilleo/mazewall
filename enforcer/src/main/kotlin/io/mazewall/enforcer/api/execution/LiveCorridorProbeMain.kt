@file:OptIn(MazewallExperimental::class)

package io.mazewall.enforcer.api.execution

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Files
import java.nio.file.Path

/**
 * Public boot-layer probe driver for `libmazewall_manifest_probe.so`.
 *
 * Resolves `libnio.so` lazy PLT slots for `open0` and `openat0`, preloads any class names
 * passed as command-line arguments on the system class loader, and invokes the native
 * `dump0` hook registered by the probe agent during `VMInit`.
 */
@MazewallExperimental
@ApiStatus.Experimental
public object LiveCorridorProbeMain {
    @JvmStatic
    private external fun dump0()

    @JvmStatic
    public fun main(args: Array<String>) {
        // Trigger both open0 and openat0 so libnio.so lazy PLT slots are resolved.
        Files.newInputStream(Path.of("/dev/null")).use { input ->
            input.read()
        }
        Files.newDirectoryStream(Path.of("/tmp")).use { stream ->
            stream.iterator().hasNext()
        }
        val systemLoader = ClassLoader.getSystemClassLoader()
        for (className in args) {
            Class.forName(className, false, systemLoader)
        }
        dump0()
    }
}
