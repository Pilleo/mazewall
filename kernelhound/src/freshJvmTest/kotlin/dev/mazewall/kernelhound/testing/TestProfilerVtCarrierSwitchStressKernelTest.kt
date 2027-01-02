@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
class TestProfilerVtCarrierSwitchStressKernelTest : BaseIntegrationTest() {
    @Test
    fun `D_LC1 VT carrier switch under classloading pressure has zero INSPECTION_TIMEOUT and zero false CONCURRENT_FD_SHARING`() {
        val iterations = parseStressIterations(System.getProperty("mazewall.vtStressIterations"))
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "vtCarrierSwitchStressBody", iterations.toString())
    }

    fun vtCarrierSwitchStressBody(iterationsArg: String) {
        val iterations = parseStressIterations(iterationsArg)
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val mockDb = startEchoServer(loopback)
        val probeBytes = loadProbeBytes()
        val stopPressure = AtomicBoolean(false)
        val pressureFailure = AtomicReference<Throwable?>()
        val pressureThreads = startClassloadingPressureThreads(probeBytes, stopPressure, pressureFailure)
        val inspectionTimeouts = AtomicInteger(0)
        val falseFdSharing = AtomicInteger(0)
        val watchdogDumps = AtomicInteger(0)
        val unexpectedFailures = ArrayList<String>()
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("D_LC1_vt_carrier_switch_stress")
                .networkPolicy(NetworkPolicy.Unrestricted(trackedPorts = setOf(mockDb.port)))
                .forbidConcurrentFdSharing(true)
                .forbidOrphanedAsyncIo(true)
                .orphanWindow(Duration.ofMillis(ORPHAN_WINDOW_MS))
                .build()
        try {
            repeat(iterations) { iteration ->
                val isColdStart = iteration == 0
                val startupTimeoutSec = if (isColdStart) COLD_START_WATCHDOG_TIMEOUT_SEC else WATCHDOG_TIMEOUT_SEC
                val socketTimeoutMs = if (isColdStart) COLD_START_SOCKET_TIMEOUT_MS else SOCKET_TIMEOUT_MS
                val vtJoinTimeoutMs = if (isColdStart) COLD_START_VT_JOIN_TIMEOUT_MS else VT_JOIN_TIMEOUT_MS
                val inScopeArmed = CountDownLatch(1)
                val done = CountDownLatch(1)
                val watchdog = startWatchdog(iteration, startupTimeoutSec, WATCHDOG_TIMEOUT_SEC, inScopeArmed, done, watchdogDumps)
                try {
                    runSingleCarrierSwitchIteration(spec, loopback, mockDb.port, socketTimeoutMs, vtJoinTimeoutMs, inScopeArmed)
                } catch (err: MazewallAssertionError) {
                    val rules = err.violations.map { it.rule }
                    if (ViolationRule.INSPECTION_TIMEOUT in rules) inspectionTimeouts.incrementAndGet()
                    if (ViolationRule.CONCURRENT_FD_SHARING in rules) falseFdSharing.incrementAndGet()
                    unexpectedFailures += "iter=$iteration rules=$rules msg=${err.message}"
                } finally {
                    done.countDown()
                    inScopeArmed.countDown()
                    watchdog.join(1_000L)
                }
            }
        } finally {
            stopPressure.set(true)
            pressureThreads.forEach { it.join(2_000L) }
            KernelHound.shutdown()
            mockDb.close()
        }
        println(
            "[d-lc1-stress] completed iterations=$iterations inspectionTimeouts=${inspectionTimeouts.get()} " +
                "falseFdSharing=${falseFdSharing.get()} watchdogDumps=${watchdogDumps.get()}",
        )
        pressureFailure.get()?.let { throw AssertionError("Classloading pressure thread failed", it) }
        assertEquals(0, inspectionTimeouts.get(), "Expected 0 INSPECTION_TIMEOUT across $iterations runs: $unexpectedFailures")
        assertEquals(0, falseFdSharing.get(), "Expected 0 false CONCURRENT_FD_SHARING across $iterations runs: $unexpectedFailures")
        assertEquals(
            0,
            watchdogDumps.get(),
            "Expected 0 watchdog dumps (startupCold=${COLD_START_WATCHDOG_TIMEOUT_SEC}s, inScope=${WATCHDOG_TIMEOUT_SEC}s) across $iterations runs",
        )
        assertTrue(unexpectedFailures.isEmpty(), "Unexpected D_LC1 stress failures: $unexpectedFailures")
    }

    private fun runSingleCarrierSwitchIteration(
        spec: IoBoundarySpec,
        loopback: InetAddress,
        port: Int,
        socketTimeoutMs: Int,
        vtJoinTimeoutMs: Long,
        inScopeArmed: CountDownLatch,
    ) {
        KernelHound.assertIoBoundary(spec) {
            inScopeArmed.countDown()
            val vt =
                Thread.ofVirtual().name("d-lc1-stress-vt").start {
                    KernelHound.enterTask().use {
                        Socket(Proxy.NO_PROXY).use { sock ->
                            sock.connect(InetSocketAddress(loopback, port), socketTimeoutMs)
                            sock.soTimeout = socketTimeoutMs
                            val out = sock.getOutputStream()
                            val inp = sock.getInputStream()
                            roundtrip(out, inp, "SELECT 1\n")
                            LockSupport.parkNanos(CARRIER_SWITCH_PARK_NANOS)
                            roundtrip(out, inp, "SELECT 2\n")
                        }
                    }
                }
            vt.join(vtJoinTimeoutMs)
            assertTrue(!vt.isAlive, "Expected VT to finish within ${vtJoinTimeoutMs}ms")
        }
    }

    private fun startWatchdog(
        iteration: Int,
        startupTimeoutSec: Long,
        inScopeTimeoutSec: Long,
        inScopeArmed: CountDownLatch,
        done: CountDownLatch,
        watchdogDumps: AtomicInteger,
    ): Thread =
        Thread
            .ofPlatform()
            .daemon(true)
            .name("d-lc1-watchdog-$iteration")
            .start {
                if (!inScopeArmed.await(startupTimeoutSec, TimeUnit.SECONDS)) {
                    if (done.count > 0L) {
                        watchdogDumps.incrementAndGet()
                        dumpAllStacksToStderr(iteration, "startup", startupTimeoutSec)
                    }
                    return@start
                }
                if (done.count > 0L && !done.await(inScopeTimeoutSec, TimeUnit.SECONDS)) {
                    watchdogDumps.incrementAndGet()
                    dumpAllStacksToStderr(iteration, "in-scope", inScopeTimeoutSec)
                }
            }

    private fun dumpAllStacksToStderr(
        iteration: Int,
        phase: String,
        watchdogTimeoutSec: Long,
    ) {
        val sb = StringBuilder(4096)
        sb
            .append("[d-lc1-watchdog] iteration=")
            .append(iteration)
            .append(" phase=")
            .append(phase)
            .append(" exceeded ")
            .append(watchdogTimeoutSec)
            .append("s\n")
        for ((thread, stack) in Thread.getAllStackTraces()) {
            sb
                .append("Thread \"")
                .append(thread.name)
                .append("\" id=")
                .append(thread.threadId())
                .append(" state=")
                .append(thread.state)
                .append(" virtual=")
                .append(thread.isVirtual)
                .append('\n')
            for (frame in stack) {
                sb.append("  at ").append(frame).append('\n')
            }
        }
        System.err.print(sb.toString())
    }

    private fun loadProbeBytes(): ByteArray {
        val resource = "${PressureProbe::class.java.name.replace('.', '/')}.class"
        val stream =
            PressureProbe::class.java.classLoader?.getResourceAsStream(resource)
                ?: error("Missing bytecode resource $resource")
        return stream.use { it.readBytes() }
    }

    private fun startClassloadingPressureThreads(
        probeBytes: ByteArray,
        stop: AtomicBoolean,
        pressureFailure: AtomicReference<Throwable?>,
    ): List<Thread> {
        val probeName = PressureProbe::class.java.name
        return List(PRESSURE_THREAD_COUNT) { idx ->
            Thread
                .ofPlatform()
                .daemon(true)
                .name("d-lc1-classload-pressure-$idx")
                .start {
                    try {
                        while (!stop.get()) {
                            val loader = PressureProbeClassLoader(probeName, probeBytes, PressureProbe::class.java.classLoader)
                            Class.forName(probeName, true, loader)
                            LockSupport.parkNanos(PRESSURE_PAUSE_NANOS)
                        }
                    } catch (err: Error) {
                        pressureFailure.compareAndSet(null, err)
                        throw err
                    } catch (ex: Exception) {
                        pressureFailure.compareAndSet(null, ex)
                    }
                }
        }
    }

    private fun parseStressIterations(raw: String?): Int {
        if (raw == null) return DEFAULT_ITERATIONS
        val parsed =
            raw.trim().toIntOrNull()
                ?: throw IllegalArgumentException("mazewall.vtStressIterations must be a positive integer, got '$raw'")
        require(parsed >= 1) { "mazewall.vtStressIterations must be >= 1, got $parsed" }
        return parsed
    }

    private fun roundtrip(
        out: OutputStream,
        inp: InputStream,
        line: String,
    ) {
        val payload = line.toByteArray(StandardCharsets.UTF_8)
        out.write(payload)
        out.flush()
        val reply = inp.readNBytes(payload.size)
        assertEquals(line, String(reply, StandardCharsets.UTF_8))
    }

    private fun startEchoServer(addr: InetAddress): EchoServer {
        val listener = ServerSocket(0, ECHO_BACKLOG, addr)
        val acceptThread =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("d-lc1-echo-accept")
                .start {
                    while (!listener.isClosed) {
                        val conn =
                            try {
                                listener.accept()
                            } catch (_: IOException) {
                                break
                            }
                        Thread.ofPlatform().daemon(true).name("d-lc1-echo-handler").start {
                            conn.use { echoLineLoop(it) }
                        }
                    }
                }
        return EchoServer(listener, acceptThread)
    }

    private fun echoLineLoop(conn: Socket) {
        val reader = conn.getInputStream().bufferedReader(StandardCharsets.UTF_8)
        val writer = conn.getOutputStream()
        while (true) {
            val line = reader.readLine() ?: break
            writer.write((line + "\n").toByteArray(StandardCharsets.UTF_8))
            writer.flush()
        }
    }

    private class EchoServer(
        private val listener: ServerSocket,
        private val acceptThread: Thread,
    ) : AutoCloseable {
        val port: Int get() = listener.localPort

        override fun close() {
            listener.close()
            acceptThread.join(2_000L)
        }
    }

    private class PressureProbeClassLoader(
        private val probeName: String,
        private val probeBytes: ByteArray,
        parent: ClassLoader?,
    ) : ClassLoader(parent) {
        override fun loadClass(
            name: String,
            resolve: Boolean,
        ): Class<*> =
            if (name == probeName) {
                val cls = findLoadedClass(name) ?: defineClass(name, probeBytes, 0, probeBytes.size)
                if (resolve) resolveClass(cls)
                cls
            } else {
                super.loadClass(name, resolve)
            }
    }

    enum class PressureProbe {
        ALPHA,
        BETA,
        GAMMA,
    }

    private companion object {
        const val DEFAULT_ITERATIONS = 40
        const val PRESSURE_THREAD_COUNT = 2
        const val PRESSURE_PAUSE_NANOS = 250_000L
        const val ECHO_BACKLOG = 16
        const val ORPHAN_WINDOW_MS = 200L
        const val CARRIER_SWITCH_PARK_NANOS = 15_000_000L
        const val COLD_START_WATCHDOG_TIMEOUT_SEC = 15L
        const val WATCHDOG_TIMEOUT_SEC = 4L
        const val COLD_START_SOCKET_TIMEOUT_MS = 10_000
        const val SOCKET_TIMEOUT_MS = 5_000
        const val COLD_START_VT_JOIN_TIMEOUT_MS = 15_000L
        const val VT_JOIN_TIMEOUT_MS = 5_000L
    }
}
