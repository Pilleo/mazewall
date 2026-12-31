package dev.mazewall.portal.internal

import jdk.jfr.Category
import jdk.jfr.Event
import jdk.jfr.Label
import jdk.jfr.Name
import jdk.jfr.StackTrace
import jdk.jfr.Threshold

@Name("dev.mazewall.portal.WorkerSpawn")
@Label("Portal Worker Spawn")
@Category("Mazewall", "Portal")
@StackTrace(false)
internal class PortalWorkerSpawnEvent : Event() {
    @Label("Isolation Group")
    var isolationGroup: String = ""

    @Label("PID")
    var pid: Long = 0L

    @Label("Startup Duration (ns)")
    var durationNanos: Long = 0L

    @Label("Scale From Zero")
    var scaleFromZero: Boolean = false
}

@Name("dev.mazewall.portal.WorkerRetire")
@Label("Portal Worker Retire")
@Category("Mazewall", "Portal")
@StackTrace(false)
internal class PortalWorkerRetireEvent : Event() {
    @Label("Isolation Group")
    var isolationGroup: String = ""

    @Label("PID")
    var pid: Long = 0L

    @Label("Reason")
    var reason: String = ""

    @Label("Crashed")
    var crashed: Boolean = false

    @Label("OOM Killed")
    var oomKilled: Boolean = false

    @Label("Exit Code")
    var exitCode: Int = -1
}

@Name("dev.mazewall.portal.Rpc")
@Label("Portal RPC")
@Category("Mazewall", "Portal")
@StackTrace(false)
@Threshold("10 ms")
internal class PortalRpcEvent : Event() {
    @Label("Isolation Group")
    var isolationGroup: String = ""

    @Label("Method ID")
    var methodId: Int = 0

    @Label("Status")
    var status: String = ""
}

internal class RealPortalJfrSink : PortalJfrSink {
    override fun recordSpawn(
        isolationGroup: String,
        pid: Long,
        durationNanos: Long,
        scaleFromZero: Boolean,
    ) {
        val event = PortalWorkerSpawnEvent()
        if (!event.isEnabled) return
        event.isolationGroup = isolationGroup
        event.pid = pid
        event.durationNanos = durationNanos
        event.scaleFromZero = scaleFromZero
        event.commit()
    }

    override fun recordRetire(
        isolationGroup: String,
        pid: Long,
        reason: String,
        crashed: Boolean,
        oomKilled: Boolean,
        exitCode: Int,
    ) {
        val event = PortalWorkerRetireEvent()
        if (!event.isEnabled) return
        event.isolationGroup = isolationGroup
        event.pid = pid
        event.reason = reason
        event.crashed = crashed
        event.oomKilled = oomKilled
        event.exitCode = exitCode
        event.commit()
    }

    override fun beginRpc(): Any? {
        val event = PortalRpcEvent()
        if (!event.isEnabled) return null
        event.begin()
        return event
    }

    override fun endRpc(
        token: Any?,
        isolationGroup: String,
        methodId: Int,
        status: String,
    ) {
        val event = token as? PortalRpcEvent ?: return
        event.end()
        if (!event.shouldCommit()) return
        event.isolationGroup = isolationGroup
        event.methodId = methodId
        event.status = status
        event.commit()
    }
}

internal fun createRealPortalJfrSink(): PortalJfrSink = RealPortalJfrSink()
