package dev.mazewall.portal.internal
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.portal.PortalCallException
import dev.mazewall.portal.PortalDenialCoverage
import dev.mazewall.portal.PortalDenialCoverageFailure
import dev.mazewall.portal.PortalDenialGapReason
import dev.mazewall.portal.PortalDenialObservation
import dev.mazewall.portal.PortalDenialReader
import dev.mazewall.portal.PortalDenialRecord
import dev.mazewall.portal.PortalDenialSource
import dev.mazewall.portal.PortalInvocationEvidence
import dev.mazewall.portal.WorkerPolicyDenial
import jdk.net.ExtendedSocketOptions
import java.io.EOFException
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.nio.file.Path
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal class PortalAuditMonitor(
    private val config: PortalDenialObservation,
    private val reader: PortalDenialReader,
) {
    private val provisional = mutableSetOf<UUID>()
    private val serving = mutableSetOf<UUID>()
    private val verified = mutableSetOf<UUID>()
    private var closed = false

    fun watch(
        id: UUID,
        pid: Long,
        group: String,
        canary: Path,
        startCollector: Boolean = true,
    ): PortalAuditSession {
        val record = synchronized(this) {
            check(!closed)
            provisional.add(id)
            coverageRecordLocked(PortalDenialCoverageFailure.UNVERIFIED)
        }
        reader.publish(record)
        return PortalAuditSession(config, id, pid, canary, this, group, startCollector)
    }

    fun verified(id: UUID) {
        val record = synchronized(this) {
            if (id in provisional || id in serving) {
                verified.add(id)
                coverageRecordLocked(PortalDenialCoverageFailure.UNVERIFIED)
            } else {
                null
            }
        }
        record?.let(reader::publish)
    }

    fun publish(id: UUID) {
        val record = synchronized(this) {
            if (provisional.remove(id) || id in serving) {
                serving.add(id)
                coverageRecordLocked(PortalDenialCoverageFailure.UNVERIFIED)
            } else {
                null
            }
        }
        record?.let(reader::publish)
    }

    fun observed(denial: WorkerPolicyDenial) {
        val isVerified = synchronized(this) { denial.workerInstanceId in verified }
        if (isVerified) reader.publish(PortalDenialRecord.Observed(denial))
    }

    fun lost(id: UUID) {
        val record = synchronized(this) {
            if (verified.remove(id)) {
                coverageRecordLocked(PortalDenialCoverageFailure.COLLECTOR_LOST)
            } else {
                null
            }
        }
        if (record != null) {
            reader.publish(PortalDenialRecord.Gap(PortalDenialGapReason.SOURCE_LOSS))
            reader.publish(record)
        }
    }

    fun retired(id: UUID) {
        val record = synchronized(this) {
            provisional.remove(id)
            serving.remove(id)
            verified.remove(id)
            coverageRecordLocked(PortalDenialCoverageFailure.UNVERIFIED)
        }
        reader.publish(record)
    }

    @Synchronized
    fun requireCoverage(workerInstanceId: UUID? = null) {
        val workerCovered = workerInstanceId == null || workerInstanceId in verified
        if (config.required && (closed || reader.coverage !is PortalDenialCoverage.Active || !workerCovered)) {
            throw PortalCallException("Required Portal denial observation is unavailable", PortalInvocationEvidence.NOT_STARTED)
        }
    }

    fun closed() {
        val record = synchronized(this) {
            closed = true
            coverageRecordLocked(PortalDenialCoverageFailure.CLOSED)
        }
        reader.publish(record)
    }

    private fun coverageRecordLocked(failure: PortalDenialCoverageFailure): PortalDenialRecord.CoverageChanged {
        val coverage = when {
            closed -> PortalDenialCoverage.Unavailable(PortalDenialCoverageFailure.CLOSED)
            serving.isNotEmpty() && serving.all { it in verified } -> PortalDenialCoverage.Active(PortalDenialSource.LANDLOCK)
            serving.isEmpty() && verified.isNotEmpty() && verified == provisional -> PortalDenialCoverage.Active(PortalDenialSource.LANDLOCK)
            else -> PortalDenialCoverage.Unavailable(failure)
        }
        return PortalDenialRecord.CoverageChanged(coverage)
    }
}

internal class PortalAuditSession(
    private val config: PortalDenialObservation,
    private val id: UUID,
    private val pid: Long,
    private val canary: Path,
    private val monitor: PortalAuditMonitor,
    private val group: String,
    startCollector: Boolean = true,
) : Retireable {
    private val watching = CountDownLatch(1)
    private val identified = CountDownLatch(1)
    private var lastEvent = -1L

    @Volatile private var enabled = true

    @Volatile private var bound = false

    @Volatile private var channel: SocketChannel? = null
    private val thread: Thread? =
        if (startCollector) {
            Thread
                .ofVirtual()
                .name("portal-audit-$id")
                .inheritInheritableThreadLocals(false)
                .start(::collect)
        } else {
            null
        }

    val workerInstanceId: UUID
        get() = id

    fun markPublished() {
        monitor.publish(id)
    }

    fun awaitWatch(deadline: Deadline) {
        val registered = watching.await(minOf(REGISTRATION_TIMEOUT_MS, deadline.remainingMillis()).toLong(), TimeUnit.MILLISECONDS)
        check(!config.required || registered) { "Required Portal audit collector did not register the worker" }
    }

    fun awaitIdentification(deadline: Deadline) {
        if (config.required) {
            identified.await(deadline.remainingMillis().toLong(), TimeUnit.MILLISECONDS)
            check(bound) { "Portal audit collector did not verify worker identity" }
        }
    }

    override fun retire() {
        enabled = false
        monitor.retired(id)
        var interrupted = Thread.interrupted()
        try {
            channel?.close()
        } finally {
            thread?.let { worker ->
                worker.interrupt()
                val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L)
                while (worker.isAlive && Thread.currentThread() !== worker) {
                    val remainingMs = ((deadlineNanos - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
                    if (remainingMs <= 0L) break
                    try {
                        worker.join(remainingMs)
                    } catch (_: InterruptedException) {
                        interrupted = true
                    }
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun collect() {
        var registered = false
        while (enabled) {
            collectSingleAttempt(registered) { registered = true }
            if (!enabled) return
            try {
                Thread.sleep(RETRY_INTERVAL_MS)
            } catch (_: InterruptedException) {
                return
            }
        }
    }

    internal fun collectSingleAttempt(
        registered: Boolean,
        onBound: () -> Unit,
    ) {
        try {
            collectConnection(registered, onBound)
        } catch (_: IOException) {
            // The next connection must verify the same worker binding before publishing evidence.
        } finally {
            channel = null
            val lostActiveBinding = bound
            bound = false
            if (lostActiveBinding) {
                monitor.lost(id)
            }
        }
    }

    private fun collectConnection(
        registered: Boolean,
        onBound: () -> Unit,
    ) {
        SocketChannel.open(StandardProtocolFamily.UNIX).use { socket ->
            channel = socket
            socket.connect(UnixDomainSocketAddress.of(config.socket))
            expect(socket.getOption(ExtendedSocketOptions.SO_PEERCRED).user().name == config.collectorUser)
            val token = java.util.Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(canary.toString().encodeToByteArray())
            val kind = if (registered) "RESUME" else "WATCH"
            val request = ByteBuffer.wrap("PORTAL-LANDLOCK-1 $kind $id $pid $token\n".encodeToByteArray())
            while (request.hasRemaining()) socket.write(request)
            socket.configureBlocking(false)
            Selector.open().use { selector ->
                socket.register(selector, SelectionKey.OP_READ)
                val input = AuditInput(socket, selector)
                expect(input.line() == "WATCHING")
                watching.countDown()
                expect(input.line(BIND_TIMEOUT_MS) == "BOUND")
                onBound()
                bound = true
                monitor.verified(id)
                identified.countDown()
                while (enabled) accept(input.line())
            }
        }
    }

    private fun accept(line: String) {
        if (line == "LIVE" || tryAcceptSeccomp(line)) return
        val match = DENIAL.matchEntire(line) ?: throw IOException("Invalid Portal denial record")
        val sequence = checkNotNull(match.groups["sequence"]).value.toLong()
        if (sequence <= lastEvent) return
        lastEvent = sequence
        val timestamp = Instant.ofEpochMilli(checkNotNull(match.groups["timestamp"]).value.toLong())
        val event = checkNotNull(match.groups["event"]).value
        val operation = checkNotNull(match.groups["operation"]).value
        monitor.observed(WorkerPolicyDenial(PortalDenialSource.LANDLOCK, event, timestamp, id, group, operation))
    }

    private fun tryAcceptSeccomp(line: String): Boolean {
        val seccomp = SECCOMP_DENIAL.matchEntire(line) ?: return false
        val sequence = checkNotNull(seccomp.groups["sequence"]).value.toLong()
        if (sequence > lastEvent) {
            lastEvent = sequence
            val timestamp = Instant.ofEpochMilli(checkNotNull(seccomp.groups["timestamp"]).value.toLong())
            val event = checkNotNull(seccomp.groups["event"]).value
            val syscall = checkNotNull(seccomp.groups["syscall"]).value
            val arch = checkNotNull(seccomp.groups["arch"]).value
            val code = checkNotNull(seccomp.groups["code"]).value
            val ip = checkNotNull(seccomp.groups["ip"]).value
            val operation = "seccomp.syscall=$syscall,arch=$arch,code=$code,ip=$ip"
            monitor.observed(WorkerPolicyDenial(PortalDenialSource.SECCOMP, event, timestamp, id, group, operation))
        }
        return true
    }

    private class AuditInput(
        private val socket: SocketChannel,
        private val selector: Selector,
    ) {
        private val buffer = ByteBuffer.allocate(MAX_FRAME_BYTES).flip()

        fun line(timeoutMs: Long = HEARTBEAT_TIMEOUT_MS): String {
            val deadline = Deadline.afterMillis(timeoutMs)
            val line = StringBuilder()
            while (!deadline.isExpired()) {
                if (!buffer.hasRemaining()) {
                    buffer.clear()
                    val count = socket.read(buffer)
                    buffer.flip()
                    if (count < 0) throw EOFException()
                    if (count == 0) {
                        selector.select(maxOf(1L, deadline.remainingMillis().toLong()))
                        selector.selectedKeys().clear()
                        continue
                    }
                }
                val next = buffer.get().toInt()
                if (next == '\n'.code) return line.toString()
                expect(next in ' '.code..'~'.code && line.length < MAX_FRAME_BYTES - 1)
                line.append(next.toChar())
            }
            throw IOException("Portal audit source heartbeat expired")
        }
    }

    private companion object {
        const val REGISTRATION_TIMEOUT_MS = 2_000
        const val RETRY_INTERVAL_MS = 250L
        const val BIND_TIMEOUT_MS = 35_000L
        const val HEARTBEAT_TIMEOUT_MS = 2_500L
        const val MAX_FRAME_BYTES = 512
        val DENIAL = Regex(
            """DENIED (?<sequence>[0-9]{1,18}) (?<timestamp>[0-9]{1,18}) (?<event>[0-9]{1,14}\.[0-9]{3}:[0-9]{1,20}) """ +
                """(?<operation>(?:fs|net|scope|namespace|capability)\.[a-z_]{1,35})""",
        )
        val SECCOMP_DENIAL = Regex(
            """DENIED_SECCOMP (?<sequence>[0-9]{1,18}) (?<timestamp>[0-9]{1,18}) (?<event>[0-9]{1,14}\.[0-9]{3}:[0-9]{1,20}) """ +
                """syscall=(?<syscall>[0-9]{1,5}) arch=(?<arch>(?:0x)?[0-9a-fA-F]{1,16}) """ +
                """code=(?<code>(?:0x)?[0-9a-fA-F]{1,16}) ip=(?<ip>(?:0x)?[0-9a-fA-F]{1,16})""",
        )

        fun expect(condition: Boolean) {
            if (!condition) throw IOException("Invalid or unauthenticated Portal audit frame")
        }
    }
}
