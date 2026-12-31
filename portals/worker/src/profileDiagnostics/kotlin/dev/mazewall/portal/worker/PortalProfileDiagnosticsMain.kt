package dev.mazewall.portal.worker

import dev.mazewall.profiler.api.ProfilingResult
import java.nio.file.Files
import java.nio.file.Path

private const val ARGUMENT_COUNT = 3

/** Standalone worker launcher for an explicitly selected, measured profile document. */
internal object PortalProfileDiagnosticsMain {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.size == ARGUMENT_COUNT && args[1] == "--complete-profile") {
            "Usage: PortalProfileDiagnosticsMain <socket_path> --complete-profile <profile-document.json>"
        }
        val (socket, _, profile) = args
        PortalWorkerMain.runStandaloneProfile(socket) {
            ProfilingResult.dedicatedWorkerPoliciesFromDocument(Files.readString(Path.of(profile)))
        }
    }
}
