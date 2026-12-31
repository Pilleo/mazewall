package dev.mazewall.portal.worker

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.portal.spi.PortalOpenFileLimit
import dev.mazewall.portal.spi.PortalWorkerArgs

internal object PortalWorkerOpenFiles {
    fun disableCoreDumps(engine: NativeEngine = LinuxNative.snapshot()) {
        engine.process.disableCoreDumps().getOrThrow("disable worker core dumps")
    }

    fun apply(
        args: Array<String>,
        engine: NativeEngine = LinuxNative.snapshot(),
    ): Int? = applyLimit(parse(args), engine)

    fun applyLimit(
        cap: Int?,
        engine: NativeEngine = LinuxNative.snapshot(),
    ): Int? {
        if (cap == null) return null
        val inherited = PortalOpenFileLimit.readSelf(engine)
        engine.process
            .setOpenFileLimit(minOf(inherited.soft, cap.toLong()), minOf(inherited.hard, cap.toLong()))
            .getOrThrow("install worker open-file limit")
        return cap
    }

    /** The broker puts the optional cap immediately after the socket path. */
    fun parse(args: Array<String>): Int? = PortalWorkerArgs.parsePrefixOpenFileLimit(args)
}
