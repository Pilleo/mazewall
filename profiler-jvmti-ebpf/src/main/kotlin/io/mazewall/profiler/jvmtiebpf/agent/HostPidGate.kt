package io.mazewall.profiler.jvmtiebpf.agent

import java.nio.file.Files
import java.nio.file.Path

internal object HostPidGate {
    private const val INITIAL_PID_NAMESPACE_LINK = "pid:[4026531836]"

    fun requireInitialNamespace(pidNamespaceLink: String) {
        require(pidNamespaceLink.trim() == INITIAL_PID_NAMESPACE_LINK) {
            "TIER_E_AGENT requires the initial PID namespace. Docker needs --privileged --pid=host."
        }
    }

    fun requireInitialNamespaceFromProc() {
        val nsPid = Path.of("/proc/self/ns/pid")
        require(Files.isSymbolicLink(nsPid)) { "TIER_E_AGENT cannot read /proc/self/ns/pid" }
        requireInitialNamespace(Files.readSymbolicLink(nsPid).toString())
    }
}
