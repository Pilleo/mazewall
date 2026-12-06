package io.mazewall.portal.worker

import io.mazewall.platform.native.LinuxNative
import io.mazewall.portal.PortalOpenFileLimit

internal object PortalWorkerOpenFiles {
    private const val PREFIX_INDEX = 1

    fun apply(args: Array<String>): Int? {
        val cap = parse(args) ?: return null
        val inherited = PortalOpenFileLimit.read(ProcessHandle.current().pid())
        LinuxNative.process
            .setOpenFileLimit(minOf(inherited.soft, cap.toLong()), minOf(inherited.hard, cap.toLong()))
            .getOrThrow("install worker open-file limit")
        return cap
    }

    /** The broker puts the optional cap immediately after the socket path. */
    fun parse(args: Array<String>): Int? {
        if (args.getOrNull(PREFIX_INDEX) != PortalOpenFileLimit.ARGUMENT) return null
        require(args.getOrNull(PREFIX_INDEX + 2) != PortalOpenFileLimit.ARGUMENT) { "duplicate worker open-file limit" }
        val raw = args.getOrNull(PREFIX_INDEX + 1)
        return raw?.toIntOrNull()?.takeIf { it > 0 && it.toString() == raw }
            ?: throw IllegalArgumentException("invalid required worker open-file limit")
    }
}
