package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalJfrBridge

/** Invoked in a child JVM with `--limit-modules java.base,java.logging,jdk.net` to verify JFR-absent boot. */
fun main() {
    check(ModuleLayer.boot().findModule("jdk.jfr").isEmpty) { "jdk.jfr must be absent from boot layer" }
    check(!PortalJfrBridge.isJfrAvailable()) { "PortalJfrBridge.isJfrAvailable() must be false without jdk.jfr" }
    PortalJfrBridge.sink.recordSpawn("probe-group", 1234L, 500L, scaleFromZero = true)
    PortalJfrBridge.sink.recordRetire("probe-group", 1234L, "SHUTDOWN", crashed = false, oomKilled = false, exitCode = 0)
    val token = PortalJfrBridge.sink.beginRpc()
    PortalJfrBridge.sink.endRpc(token, "probe-group", 7, "OK")
    println("JFR_ABSENT_FALLBACK_OK")
}
