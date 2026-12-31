package dev.mazewall.portal.internal

/**
 * Class-presence-guarded bridge to optional `jdk.jfr` events.
 *
 * This file intentionally avoids importing `jdk.jfr.*` so minimal `jlink` runtime images
 * without `jdk.jfr` can boot `:portals:runtime` with zero linkage errors.
 */
internal interface PortalJfrSink {
    fun recordSpawn(
        isolationGroup: String,
        pid: Long,
        durationNanos: Long,
        scaleFromZero: Boolean,
    )

    fun recordRetire(
        isolationGroup: String,
        pid: Long,
        reason: String,
        crashed: Boolean,
        oomKilled: Boolean,
        exitCode: Int,
    )

    fun beginRpc(): Any?

    fun endRpc(
        token: Any?,
        isolationGroup: String,
        methodId: Int,
        status: String,
    )
}

internal object NoopPortalJfrSink : PortalJfrSink {
    override fun recordSpawn(
        isolationGroup: String,
        pid: Long,
        durationNanos: Long,
        scaleFromZero: Boolean,
    ) = Unit

    override fun recordRetire(
        isolationGroup: String,
        pid: Long,
        reason: String,
        crashed: Boolean,
        oomKilled: Boolean,
        exitCode: Int,
    ) = Unit

    override fun beginRpc(): Any? = null

    override fun endRpc(
        token: Any?,
        isolationGroup: String,
        methodId: Int,
        status: String,
    ) = Unit
}

internal object PortalJfrBridge {
    internal fun isJfrAvailable(): Boolean =
        try {
            Class.forName("jdk.jfr.Event", false, PortalJfrBridge::class.java.classLoader)
            true
        } catch (_: ClassNotFoundException) {
            false
        } catch (_: LinkageError) {
            false
        }

    internal val sink: PortalJfrSink = if (isJfrAvailable()) createRealPortalJfrSink() else NoopPortalJfrSink
}

internal fun resolveBrokerIsolationGroup(
    workerLaunch: dev.mazewall.portal.spi.PortalWorkerLaunch?,
    policy: PortalBrokerPolicy,
): String =
    workerLaunch?.manifests?.firstOrNull()?.isolationGroup
        ?: policy.runtimeLaunch?.contractClassName
        ?: policy.rawLaunch?.let { dev.mazewall.portal.spi.RawPortalProtocol.RAW_SERVICE_ID.value }
        ?: "default"

internal fun spawnWorkerWithJfr(
    isolationGroup: String,
    scaleFromZero: Boolean,
    spawn: () -> AcquiredWorker,
): AcquiredWorker {
    val startNanos = System.nanoTime()
    return spawn().also { acquired ->
        PortalJfrBridge.sink.recordSpawn(
            isolationGroup = isolationGroup,
            pid = acquired.slot.process.brokerPid,
            durationNanos = System.nanoTime() - startNanos,
            scaleFromZero = scaleFromZero,
        )
    }
}
