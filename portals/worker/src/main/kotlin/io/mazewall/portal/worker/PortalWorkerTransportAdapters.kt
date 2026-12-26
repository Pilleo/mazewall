package io.mazewall.portal.worker

import io.mazewall.portal.Capability
import io.mazewall.portal.spi.PortalChannel
import io.mazewall.portal.spi.PortalFrame
import io.mazewall.portal.spi.PortalPeerClosedException
import io.mazewall.portal.spi.PortalReadTimeoutException

internal class PortalWorkerStartupChannel(
    private val channel: PortalChannel,
) : PortalWorkerMain.WorkerStartupChannel {
    override fun receiveControl(deadline: io.mazewall.platform.lifecycle.Deadline): PortalFrame = channel.receiveControl(deadline)

    override fun configureTransportBounds(
        sendPayloadLimit: Int,
        receivePayloadLimit: Int,
        capabilityLimit: Int,
    ) {
        channel.configureTransportBounds(sendPayloadLimit, receivePayloadLimit, capabilityLimit)
    }

    override fun checkStartupDescriptors(launch: io.mazewall.portal.spi.PortalLaunchContract) {
        channel.checkStartupDescriptors(launch)
    }

    override fun sendControl(
        frame: PortalFrame,
        deadline: io.mazewall.platform.lifecycle.Deadline,
    ) {
        channel.sendControl(frame, deadline)
    }
}

internal class ChannelWorkerTransport(
    private val channel: PortalChannel,
    private val idleTimeoutMs: Long,
) : PortalWorkerTransport {
    override fun receive(): PortalWorkerReceive = receiveWorkerFrame { channel.receive(idleTimeoutMs) }

    override fun send(frame: io.mazewall.portal.spi.PortalFrame) {
        channel.send(frame)
    }

    override fun maxSendPayloadBytes(): Int = channel.currentSendPayloadLimit()

    override fun retire() {
        channel.retire()
    }
}

internal fun receiveWorkerFrame(read: () -> Pair<PortalFrame, List<Capability.ReadFd>>): PortalWorkerReceive =
    try {
        val (frame, fds) = read()
        PortalWorkerReceive.Frame(frame, fds)
    } catch (_: PortalReadTimeoutException) {
        PortalWorkerReceive.Idle
    } catch (closed: PortalPeerClosedException) {
        if (closed.suppressed.isEmpty()) PortalWorkerReceive.PeerClosed else PortalWorkerReceive.Failure(closed)
    } catch (failure: java.io.IOException) {
        PortalWorkerReceive.Failure(failure)
    }
