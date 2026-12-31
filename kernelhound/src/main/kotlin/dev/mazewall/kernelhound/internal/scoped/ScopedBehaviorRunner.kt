@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.scoped

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.UnsupportedPlatformException
import dev.mazewall.kernelhound.api.CallAttribution
import dev.mazewall.kernelhound.api.SbobEffect
import dev.mazewall.kernelhound.api.ScopeHandle
import dev.mazewall.kernelhound.api.ScopeOptions
import dev.mazewall.kernelhound.api.ScopedBillOfBehavior
import dev.mazewall.kernelhound.api.SocketIdentity
import dev.mazewall.kernelhound.api.VanishedSocketPolicy
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Internal orchestrator for Layer 1 (`TCP_INFO` byte conservation + optional slow-path JFR). */
internal object ScopedBehaviorRunner {
    private val defaultEngine = ScopedBehaviorEngine(isLinux = { Platform.isLinux })

    fun isSupported(options: ScopeOptions = ScopeOptions.defaults()): Boolean = defaultEngine.isSupported(options)

    fun beginScope(
        name: String,
        options: ScopeOptions,
        captureJfrAttribution: Boolean = true,
    ): ScopeHandle = defaultEngine.beginScope(name, options, captureJfrAttribution)
}

internal class ScopedBehaviorEngine(
    private val isLinux: () -> Boolean,
    private val sensor: TcpConservationSensor = TcpConservationSensor(),
) {
    private val scopeSeqGen = AtomicLong(0L)
    private val procSelfFd: Path = Path.of("/proc/self/fd")

    private sealed interface ProbeResult {
        data object Supported : ProbeResult

        data class Unsupported(
            val reason: String,
        ) : ProbeResult
    }

    @Volatile
    private var probeResult: ProbeResult? = null

    @Volatile
    private var cachedHarness: HarnessExclusionDetector.Detection? = null

    fun isSupported(options: ScopeOptions = ScopeOptions.defaults()): Boolean {
        if (!isLinux() || !isProcSelfFdReadable()) return false
        if (cachedProbeResult() is ProbeResult.Unsupported) return false
        val needsJfr = options.vanishedSocketPolicy == VanishedSocketPolicy.JFR_DISAMBIGUATED || options.detectEphemeralViaJfr
        return !needsJfr || JfrSocketWriteRecorder.isAvailable()
    }

    fun beginScope(
        name: String,
        options: ScopeOptions,
        captureJfrAttribution: Boolean = true,
    ): ScopeHandle {
        requireSupportedFailClosed(options)
        val needsJfr = options.vanishedSocketPolicy == VanishedSocketPolicy.JFR_DISAMBIGUATED || options.detectEphemeralViaJfr
        val jfrActive = if (captureJfrAttribution || needsJfr) JfrSocketWriteRecorder.ensureStarted() else false
        if (needsJfr) {
            check(jfrActive) {
                "Requested JFR option requires JDK module jdk.jfr with Flight Recorder enabled; " +
                    "use VanishedSocketPolicy.FAIL_CLOSED and detectEphemeralViaJfr=false on trimmed runtimes."
            }
        }
        val harness = harnessExclusions()
        val seq = scopeSeqGen.incrementAndGet()
        if (jfrActive) {
            JfrSocketWriteRecorder.enterScope(seq)
        }
        val before =
            dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = { sensor.snapshot() },
                rollback = {
                    if (jfrActive) {
                        JfrSocketWriteRecorder.releaseScope()
                    }
                },
            )
        return ActiveScopeHandle(name, seq, options, before, harness, jfrActive)
    }

    private fun requireSupportedFailClosed(options: ScopeOptions) {
        if (!isLinux()) {
            throw UnsupportedPlatformException("ScopedProfiler requires Linux (current OS: ${System.getProperty("os.name")}).")
        }
        check(isProcSelfFdReadable()) {
            "ScopedProfiler requires readable /proc/self/fd (fail-closed)."
        }
        val probe = cachedProbeResult()
        if (probe is ProbeResult.Unsupported) {
            throw UnsupportedKernelFeatureException("ScopedProfiler kernel probe failed: ${probe.reason}")
        }
        if (options.vanishedSocketPolicy == VanishedSocketPolicy.JFR_DISAMBIGUATED || options.detectEphemeralViaJfr) {
            check(JfrSocketWriteRecorder.isAvailable()) {
                "Requested JFR option requires JDK module jdk.jfr with Flight Recorder enabled."
            }
        }
    }

    private fun isProcSelfFdReadable(): Boolean = Files.isDirectory(procSelfFd) && Files.isReadable(procSelfFd)

    private fun cachedProbeResult(): ProbeResult {
        probeResult?.let { return it }
        return synchronized(this) {
            probeResult ?: (sensor.probeKernelSupport()?.let(ProbeResult::Unsupported) ?: ProbeResult.Supported)
                .also { probeResult = it }
        }
    }

    private fun harnessExclusions(): HarnessExclusionDetector.Detection {
        cachedHarness?.let { return it }
        val detected = HarnessExclusionDetector.detect(sensor)
        return synchronized(this) {
            cachedHarness ?: detected.also { cachedHarness = it }
        }
    }

    private inner class ActiveScopeHandle(
        private val name: String,
        private val seq: Long,
        private val options: ScopeOptions,
        private val before: TcpSnapshot,
        private val harness: HarnessExclusionDetector.Detection,
        private val jfrActive: Boolean,
    ) : ScopeHandle {
        private val finished = AtomicBoolean(false)

        override fun end(): ScopedBillOfBehavior {
            check(finished.compareAndSet(false, true)) { "Scope '$name' is already closed" }
            try {
                val after = sensor.snapshot()
                if (jfrActive) {
                    JfrSocketWriteRecorder.markScopeEnd(seq)
                }
                val delta = TcpConservationDiff.diff(
                    before = before,
                    after = after,
                    excludedSocketKeys = harness.excludedSocketKeys,
                    excludedEndpoints = options.excludedEndpoints,
                    excludeInJvmListeningSockets = options.excludeInJvmListeningSockets,
                    excludedLocalPorts = harness.excludedLocalPorts,
                    excludedRemotePorts = harness.excludedRemotePorts,
                )

                val needJfr = shouldDumpJfr(delta)
                val dump = if (needJfr) JfrSocketWriteRecorder.dumpScope(seq) else null
                val wrapped = (dump?.ringWrapped ?: false) || (needJfr && dump == null && isJfrRequiredForSoundness(delta))

                val effects = mutableListOf<SbobEffect>()
                effects += ScopedEffectAttributor.attributeTransfers(delta.transfers, dump)
                effects += ScopedEffectAttributor.resolveVanishedSockets(delta.vanished, dump, wrapped, options.vanishedSocketPolicy, delta.transfers)
                if (options.detectEphemeralViaJfr && dump != null && !wrapped) {
                    effects += ScopedEffectAttributor.findEphemeralJfrWrites(dump, delta, before, after, options, harness)
                }
                effects += delta.ioUringActivities
                return ScopedBillOfBehavior(name, effects, wrapped)
            } finally {
                if (jfrActive) {
                    JfrSocketWriteRecorder.releaseScope()
                }
            }
        }

        private fun shouldDumpJfr(delta: TcpConservationDelta): Boolean = jfrActive && (delta.transfers.isNotEmpty() || isJfrRequiredForSoundness(delta))

        private fun isJfrRequiredForSoundness(delta: TcpConservationDelta): Boolean =
            options.detectEphemeralViaJfr ||
                (options.vanishedSocketPolicy == VanishedSocketPolicy.JFR_DISAMBIGUATED && delta.vanished.isNotEmpty())

        override fun abort() {
            if (!finished.compareAndSet(false, true)) return
            if (jfrActive) {
                JfrSocketWriteRecorder.releaseScope()
            }
        }
    }
}

internal object ScopedEffectAttributor {
    fun attributeTransfers(
        transfers: List<SbobEffect.TcpTransfer>,
        dump: JfrWindowDump?,
    ): List<SbobEffect.TcpTransfer> =
        transfers.map { transfer ->
            val match = dump?.events?.firstOrNull {
                it.bytesWritten > 0L && it.port == transfer.remotePort && hostsMatch(it.address, transfer.remoteHost)
            }
            if (match != null) {
                SbobEffect.TcpTransfer(
                    remoteHost = transfer.remoteHost,
                    remotePort = transfer.remotePort,
                    bytesDelta = transfer.bytesDelta,
                    socketKey = transfer.socketKey,
                    attribution = CallAttribution.JfrStackTrace(match.threadName, match.topFrames),
                )
            } else {
                transfer
            }
        }

    fun resolveVanishedSockets(
        vanished: List<SbobEffect.VanishedSocket>,
        dump: JfrWindowDump?,
        ringWrapped: Boolean,
        policy: VanishedSocketPolicy,
        liveTransfers: List<SbobEffect.TcpTransfer> = emptyList(),
    ): List<SbobEffect> {
        if (policy == VanishedSocketPolicy.FAIL_CLOSED || ringWrapped || dump == null) {
            return vanished
        }
        return vanished.mapNotNull { socket ->
            val collidesWithLive =
                liveTransfers.any { transfer ->
                    transfer.remotePort == socket.remotePort && hostsMatch(transfer.remoteHost, socket.remoteHost)
                }
            if (collidesWithLive) {
                return@mapNotNull socket
            }
            val matches = dump.events.filter {
                it.bytesWritten > 0L && it.port == socket.remotePort && hostsMatch(it.address, socket.remoteHost)
            }
            if (matches.isEmpty()) {
                null
            } else {
                val first = matches.first()
                val totalBytes = matches.sumOf { it.bytesWritten }
                SbobEffect.TcpTransfer(
                    remoteHost = socket.remoteHost,
                    remotePort = socket.remotePort,
                    bytesDelta = totalBytes,
                    socketKey = socket.socketKey,
                    attribution = CallAttribution.JfrStackTrace(first.threadName, first.topFrames),
                )
            }
        }
    }

    fun findEphemeralJfrWrites(
        dump: JfrWindowDump,
        delta: TcpConservationDelta,
        before: TcpSnapshot,
        after: TcpSnapshot,
        options: ScopeOptions,
        harness: HarnessExclusionDetector.Detection,
    ): List<SbobEffect.TcpTransfer> {
        val explained = buildExplainedPairs(delta, before, after, options, harness)
        val exactInJvmServerRemotes = buildExactInJvmServerRemotes(before, after, options)
        val wildcardHosts = options.excludedEndpoints.filter { it.port == null }.map { normalizeIpHost(it.host) }
        val aggregated = LinkedHashMap<Pair<String, Int>, SbobEffect.TcpTransfer>()
        for (ev in dump.events) {
            if (ev.bytesWritten <= 0L) continue
            val normHost = normalizeIpHost(ev.address)
            val isExplained = explained.any { (h, p) -> p == ev.port && hostsMatch(normHost, h) } ||
                (normHost to ev.port) in exactInJvmServerRemotes ||
                wildcardHosts.any { hostsMatch(normHost, it) } ||
                (isLoopbackHost(normHost) && ev.port in harness.excludedRemotePorts)
            if (isExplained) continue
            val key = normHost to ev.port
            val existing = aggregated[key]
            if (existing == null) {
                aggregated[key] = SbobEffect.TcpTransfer(
                    remoteHost = normHost,
                    remotePort = ev.port,
                    bytesDelta = ev.bytesWritten,
                    socketKey = SocketIdentity(0L, 0L),
                    attribution = CallAttribution.JfrStackTrace(ev.threadName, ev.topFrames),
                )
            } else {
                aggregated[key] = SbobEffect.TcpTransfer(
                    remoteHost = existing.remoteHost,
                    remotePort = existing.remotePort,
                    bytesDelta = existing.bytesDelta + ev.bytesWritten,
                    socketKey = existing.socketKey,
                    attribution = existing.attribution,
                )
            }
        }
        return aggregated.values.toList()
    }

    private fun buildExplainedPairs(
        delta: TcpConservationDelta,
        before: TcpSnapshot,
        after: TcpSnapshot,
        options: ScopeOptions,
        harness: HarnessExclusionDetector.Detection,
    ): Set<Pair<String, Int>> {
        val pairs = HashSet<Pair<String, Int>>()
        delta.transfers.forEach { pairs += normalizeIpHost(it.remoteHost) to it.remotePort }
        delta.vanished.forEach { pairs += normalizeIpHost(it.remoteHost) to it.remotePort }
        options.excludedEndpoints.forEach { ep -> ep.port?.let { port -> pairs += normalizeIpHost(ep.host) to port } }

        val allSockets = before.sockets.values + after.sockets.values
        for (sock in allSockets) {
            if (isHarnessSocketRecord(sock, harness)) {
                pairs += normalizeIpHost(sock.remote.host) to sock.remote.port
            }
        }
        return pairs
    }

    private fun buildExactInJvmServerRemotes(
        before: TcpSnapshot,
        after: TcpSnapshot,
        options: ScopeOptions,
    ): Set<Pair<String, Int>> {
        if (!options.excludeInJvmListeningSockets) return emptySet()
        val verifiedKeys =
            TcpConservationDiff.findInJvmLoopbackServerSockets(before) +
                TcpConservationDiff.findInJvmLoopbackServerSockets(after)
        if (verifiedKeys.isEmpty()) return emptySet()
        val exactRemotes = HashSet<Pair<String, Int>>()
        for (sock in before.sockets.values + after.sockets.values) {
            if (sock.key in verifiedKeys) {
                exactRemotes += normalizeIpHost(sock.remote.host) to sock.remote.port
            }
        }
        return exactRemotes
    }

    private fun isHarnessSocketRecord(
        sock: TcpSocketRecord,
        harness: HarnessExclusionDetector.Detection,
    ): Boolean =
        sock.key in harness.excludedSocketKeys ||
            sock.local?.let { it.port in harness.excludedLocalPorts } == true
}
