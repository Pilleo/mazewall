@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.ViolationRule
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.ValueLayout
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

internal data class ConcurrencyRaceDemoOutcome(
    val naiveFinalBalance: Int,
    val barrierLostUpdateHits: Int,
    val barrierRuns: Int,
    val nativeSleepRuleCaught: ViolationRule,
    val nativeSleepHasAppFrame: Boolean,
    val txViolationRules: Set<ViolationRule>,
    val txHasAppFrame: Boolean,
)

/**
 * Outreach showcase proving three kernel-level bugs invisible to pure-Java bytecode agents:
 * 1. Zero-hook 2-thread check-then-act lost updates reproduced 5/5 times via `SyscallBarrier`.
 * 2. Native FFM `usleep(10_000)` stalling a `ForkJoinPool` carrier caught by `assertNonBlockingThreads`.
 * 3. Mid-transaction leaked TCP socket + post-return orphaned temp-file write caught with live Java stacks.
 */
internal fun runConcurrencyRaceDemo(): ConcurrencyRaceDemoOutcome {
    val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    val walletServer = DemoWalletServer(loopback)
    val externalServer = DemoEchoServer(loopback)
    val orphanFile = Files.createTempFile("mazewall-demo-orphan-", ".tmp")
    try {
        // 1. Naive 2-thread run vs. deterministic 5/5 reproduction with SyscallBarrier.
        walletServer.resetBalance(100)
        val _ = runTwoWithdrawals(loopback, walletServer.port, amount = 80)
        val naiveFinalBalance = walletServer.currentBalance()

        val barrierRuns = 5
        var barrierLostUpdateHits = 0
        repeat(barrierRuns) {
            walletServer.resetBalance(100)
            val barrier =
                SyscallBarrier
                    .builder()
                    .parties(2)
                    .timeout(Duration.ofSeconds(3))
                    .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(walletServer.port, "UPDATE wallet SET balance=")))
                    .build()
            val results =
                KernelHound.withBarrier(barrier) {
                    runTwoWithdrawals(loopback, walletServer.port, amount = 80)
                }
            if (results == listOf(true, true) && walletServer.currentBalance() == 20) {
                barrierLostUpdateHits++
            }
        }
        check(barrierLostUpdateHits == barrierRuns) {
            "Expected $barrierRuns/$barrierRuns deterministic lost updates, got $barrierLostUpdateHits"
        }

        // 2. Native FFM usleep(10_000) caught on a Virtual Thread carrier.
        val nativeSleepErr = captureNativeSleepViolation()
        val nativeSleepRule = ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD
        check(nativeSleepErr.violations.any { it.rule == nativeSleepRule }) {
            "Expected $nativeSleepRule in ${nativeSleepErr.message}"
        }
        val nativeSleepHasAppFrame =
            nativeSleepErr.violations.any { v ->
                v.stackTrace.any { it.className.contains("ConcurrencyRaceExample") }
            }

        // 3. Mid-transaction leaked socket + post-return orphaned disk write caught with stack traces.
        val txErr = captureTxAndOrphanViolations(loopback, walletServer.port, externalServer.port, orphanFile)
        val txRules = txErr.violations.map { it.rule }.toSet()
        check(ViolationRule.FORBID_EXTERNAL_NETWORK in txRules && ViolationRule.ORPHANED_ASYNC_IO in txRules) {
            "Expected FORBID_EXTERNAL_NETWORK and ORPHANED_ASYNC_IO in $txRules (${txErr.message})"
        }
        val txHasAppFrame =
            txErr.violations.any { v ->
                v.stackTrace.any { it.className.contains("ConcurrencyRaceExample") }
            }

        return ConcurrencyRaceDemoOutcome(
            naiveFinalBalance = naiveFinalBalance,
            barrierLostUpdateHits = barrierLostUpdateHits,
            barrierRuns = barrierRuns,
            nativeSleepRuleCaught = nativeSleepRule,
            nativeSleepHasAppFrame = nativeSleepHasAppFrame,
            txViolationRules = txRules,
            txHasAppFrame = txHasAppFrame,
        )
    } finally {
        KernelHound.shutdown()
        walletServer.close()
        externalServer.close()
        Files.deleteIfExists(orphanFile)
    }
}

private fun runTwoWithdrawals(
    addr: InetAddress,
    port: Int,
    amount: Int,
): List<Boolean> =
    Executors.newVirtualThreadPerTaskExecutor().use { pool ->
        val a = pool.submit<Boolean> { withdrawIfSufficient(addr, port, amount) }
        val b = pool.submit<Boolean> { withdrawIfSufficient(addr, port, amount) }
        listOf(a.get(), b.get())
    }

private fun withdrawIfSufficient(
    addr: InetAddress,
    port: Int,
    amount: Int,
): Boolean =
    Socket(Proxy.NO_PROXY).use { sock ->
        sock.connect(InetSocketAddress(addr, port), 5_000)
        val writer = OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8)
        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
        writer.write("SELECT balance\n")
        writer.flush()
        val current = reader.readLine().trim().toInt()
        if (current < amount) return false
        writer.write("UPDATE wallet SET balance=${current - amount}\n")
        writer.flush()
        reader.readLine() == "OK"
    }

private fun captureNativeSleepViolation(): MazewallAssertionError {
    val linker = Linker.nativeLinker()
    val usleepAddr = linker.defaultLookup().find("usleep").orElseThrow()
    val usleep =
        linker.downcallHandle(
            usleepAddr,
            FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
        )
    val spec =
        NonBlockingSpec
            .builder()
            .scopeName("demo-carrier-purity")
            .ignoreClasspathJars(true)
            .build()
    try {
        KernelHound.assertNonBlockingThreads(spec) {
            val vt =
                Thread.ofVirtual().name("demo-ffm-sleep-vt").start {
                    KernelHound.enterTask().use {
                        val rc = usleep.invokeExact(10_000) as Int
                        check(rc == 0) { "usleep returned $rc" }
                    }
                }
            vt.join(5_000L)
            check(!vt.isAlive) { "Virtual thread did not exit in time" }
        }
    } catch (err: MazewallAssertionError) {
        return err
    }
    error("Expected MazewallAssertionError for native FFM usleep on carrier")
}

private fun captureTxAndOrphanViolations(
    loopback: InetAddress,
    dbPort: Int,
    externalPort: Int,
    orphanFile: java.nio.file.Path,
): MazewallAssertionError {
    val spec =
        IoBoundarySpec
            .builder()
            .scopeName("demo-tx-hygiene")
            .networkPolicy(
                NetworkPolicy
                    .builder()
                    .trackedPorts(dbPort)
                    .forbidExternalTcp()
                    .build(),
            )
            .forbidOrphanedAsyncIo(true)
            .orphanWindow(Duration.ofMillis(120L))
            .build()
    val orphanDone = CompletableFuture<Void>()
    try {
        KernelHound.assertIoBoundary(spec) {
            Socket(Proxy.NO_PROXY).use { sock ->
                sock.connect(InetSocketAddress(loopback, externalPort), 5_000)
                sock.getOutputStream().write("POST /leak\n".toByteArray(StandardCharsets.UTF_8))
                sock.getOutputStream().flush()
            }
            val scopeId = KernelHound.currentScopeId()
            Thread.ofVirtual().name("demo-orphan-writer").start {
                try {
                    Thread.sleep(20L)
                    KernelHound.enterTask(scopeId).use {
                        Files.writeString(orphanFile, "late-orphan-write")
                    }
                    orphanDone.complete(null)
                } catch (ex: Throwable) {
                    orphanDone.completeExceptionally(ex)
                }
            }
        }
    } catch (err: MazewallAssertionError) {
        orphanDone.get(5L, TimeUnit.SECONDS)
        return err
    }
    orphanDone.get(5L, TimeUnit.SECONDS)
    error("Expected MazewallAssertionError for external network leak and orphaned async write")
}

private class DemoWalletServer(
    addr: InetAddress,
) : AutoCloseable {
    private val server = ServerSocket(0, 16, addr)
    private val balance = AtomicInteger(100)
    private val worker: Thread

    val port: Int get() = server.localPort

    init {
        worker =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("demo-wallet-accept")
                .start {
                    while (!server.isClosed) {
                        val client =
                            try {
                                server.accept()
                            } catch (_: IOException) {
                                break
                            }
                        Thread.ofPlatform().daemon(true).name("demo-wallet-handler").start { handleClient(client) }
                    }
                }
    }

    fun resetBalance(value: Int) {
        balance.set(value)
    }

    fun currentBalance(): Int = balance.get()

    private fun handleClient(client: Socket) {
        client.use { sock ->
            val reader = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
            val writer = OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8)
            while (true) {
                val line = reader.readLine() ?: break
                when {
                    line == "SELECT balance" -> {
                        writer.write("${balance.get()}\n")
                        writer.flush()
                    }
                    line.startsWith("UPDATE wallet SET balance=") -> {
                        val next = line.removePrefix("UPDATE wallet SET balance=").trim().toInt()
                        balance.set(next)
                        writer.write("OK\n")
                        writer.flush()
                    }
                    else -> {
                        writer.write("ERR\n")
                        writer.flush()
                    }
                }
            }
        }
    }

    override fun close() {
        server.close()
        worker.join(2_000L)
    }
}

private class DemoEchoServer(
    addr: InetAddress,
) : AutoCloseable {
    private val server = ServerSocket(0, 16, addr)
    private val worker: Thread

    val port: Int get() = server.localPort

    init {
        worker =
            Thread
                .ofPlatform()
                .daemon(true)
                .name("demo-echo-accept")
                .start {
                    while (!server.isClosed) {
                        val client =
                            try {
                                server.accept()
                            } catch (_: IOException) {
                                break
                            }
                        Thread.ofPlatform().daemon(true).name("demo-echo-handler").start {
                            client.use { sock ->
                                val buf = ByteArray(256)
                                val inp = sock.getInputStream()
                                val out = sock.getOutputStream()
                                while (true) {
                                    val n = inp.read(buf)
                                    if (n <= 0) break
                                    out.write(buf, 0, n)
                                    out.flush()
                                }
                            }
                        }
                    }
                }
    }

    override fun close() {
        server.close()
        worker.join(2_000L)
    }
}

/**
 * CLI outreach showcase demonstrating [KernelHound] across race-window stretching,
 * native FFM carrier blocking detection, and transaction/orphan I/O boundary verification.
 */
internal object ConcurrencyRaceExample {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty()) { "Usage: ConcurrencyRaceExample (uses private loopback fixtures only)" }
        val outcome = runConcurrencyRaceDemo()
        val naiveNote = if (outcome.naiveFinalBalance == 20) "(lost update occurred by chance)" else "(race hidden in this run)"
        println("1. NAIVE 2-THREAD RUN: final balance = ${outcome.naiveFinalBalance} $naiveNote")
        println("   WITH SyscallBarrier: ${outcome.barrierLostUpdateHits}/${outcome.barrierRuns} runs deterministically hit lost update (balance=20)")
        println("2. KERNEL BLOCKHOUND: caught ${outcome.nativeSleepRuleCaught} on FFM usleep (app stack frame=${outcome.nativeSleepHasAppFrame})")
        println("3. TX & ORPHAN HYGIENE: caught ${outcome.txViolationRules} (app stack frame=${outcome.txHasAppFrame})")
        println("CLEANUP: KernelHound transitioned to pass-through; loopback servers and temp file removed")
    }
}
