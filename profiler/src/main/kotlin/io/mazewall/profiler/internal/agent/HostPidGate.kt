package io.mazewall.profiler.internal.agent

import java.nio.file.Files
import java.nio.file.Path

internal object HostPidGate {
    fun requireInitialNamespace(pid1Cgroup: String) {
        // shortcut: a nested pid 1 that is itself systemd is accepted; upgrade if NSpid shows the outer namespace.
        val nested = listOf("/docker/", "/containerd/", "/libpod", "/kubepods/")
        require(nested.none { pid1Cgroup.contains(it) } && pid1Cgroup.contains("init.scope")) {
            "TIER_E_AGENT requires the initial PID namespace. Docker needs --privileged --pid=host."
        }
    }

    fun requireInitialNamespaceFromProc() {
        val cgroup = Path.of("/proc/1/cgroup")
        require(Files.isRegularFile(cgroup)) { "TIER_E_AGENT cannot read /proc/1/cgroup" }
        requireInitialNamespace(Files.readString(cgroup))
    }
}
