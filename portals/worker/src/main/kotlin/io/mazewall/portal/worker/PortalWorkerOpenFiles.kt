package io.mazewall.portal.worker

import io.mazewall.platform.engine.LinuxNative
import io.mazewall.portal.PortalOpenFileLimit
import io.mazewall.portal.PortalWorkerArgs

internal object PortalWorkerOpenFiles {
    fun apply(args: Array<String>): Int? {
        val cap = parse(args) ?: return null
        val inherited = PortalOpenFileLimit.readSelf()
        LinuxNative.process
            .setOpenFileLimit(minOf(inherited.soft, cap.toLong()), minOf(inherited.hard, cap.toLong()))
            .getOrThrow("install worker open-file limit")
        return cap
    }

    /** The broker puts the optional cap immediately after the socket path. */
    fun parse(args: Array<String>): Int? = PortalWorkerArgs.parsePrefixOpenFileLimit(args)
}
