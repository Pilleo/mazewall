package dev.mazewall.portal

import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.platform.process.ProcessLauncher
import dev.mazewall.platform.process.RealProcessLauncher
import dev.mazewall.portal.wire.PortalMethod
import java.io.FilterInputStream
import java.io.InputStream
import java.nio.file.Path
import java.time.Instant
import java.util.concurrent.TimeUnit

internal enum class PortalHostDeathCase { GRACEFUL, STARTUP, IDLE, HELD_CALL, LINGERING_THREAD, STALLED_HOOK }

internal data class PortalHostDeathIdentity(
    val pid: Long,
    val start: Instant,
) {
    companion object {
        fun of(process: ProcessHandle): PortalHostDeathIdentity = PortalHostDeathIdentity(process.pid(), process.info().startInstant().orElseThrow())
    }
}

/** Started directly as the transient service's main process. */
internal object PortalHostDeathFixture {
    const val GUEST_MARKER = "MAZEWALL_SUPERVISOR_GUEST_ARMED"
    private const val HOLD_MS = 45_000L

    @JvmStatic
    fun main(args: Array<String>) {
        val scenario = PortalHostDeathCase.valueOf(args[0])
        val directory = Path.of(args[1])
        emit("HOST_STARTED", PortalHostDeathIdentity.of(ProcessHandle.current()))
        val manifest = PortalServiceManifest(
            PortalServiceId("supervisor-fixture"),
            "dev.mazewall.portal.OwnedEchoService",
            "fixture.OwnedEchoImpl",
            "fixture.OwnedEchoPortalDispatcher",
            "supervisor-schema",
            "supervisor-fixture",
            PortalInstanceMode.STATELESS,
            "baseline",
            "supervisor-worker",
        )
        val guest = ownedEchoWorkerFixture(directory, manifest, guestBody)
        val workerClasspath = System.getProperty("dev.mazewall.portal.worker.classpath") + java.io.File.pathSeparator + guest
        val launcher = SupervisedLauncher(scenario)
        ProcessBroker(
            workerClasspath = workerClasspath,
            launcher = launcher,
            launchProfile = PortalLaunchProfile.strict(),
            limits = PortalRuntimeLimits(callTimeout = java.time.Duration.ofMillis(HOLD_MS)),
        ).use { broker ->
            broker.start()
            when (scenario) {
                PortalHostDeathCase.GRACEFUL -> {
                    emit("CASE_ARMED", launcher.worker)
                    check(System.`in`.read() == 1) { "missing graceful release" }
                }
                PortalHostDeathCase.STARTUP -> error("startup fixture released before host death")
                PortalHostDeathCase.IDLE -> {
                    emit("CASE_ARMED", launcher.worker)
                    Thread.sleep(HOLD_MS)
                }
                PortalHostDeathCase.HELD_CALL, PortalHostDeathCase.LINGERING_THREAD, PortalHostDeathCase.STALLED_HOOK -> {
                    val reply = broker.invoke(PortalMethod.Generated(4242), scenario.name.toByteArray()).decodeToString()
                    check(scenario == PortalHostDeathCase.LINGERING_THREAD && reply == scenario.name)
                    emit("CASE_ARMED", launcher.worker)
                    Thread.sleep(HOLD_MS)
                }
            }
        }
    }

    private class SupervisedLauncher(
        private val scenario: PortalHostDeathCase,
    ) : ProcessLauncher by RealProcessLauncher {
        lateinit var worker: PortalHostDeathIdentity
            private set

        override fun startProcess(
            args: List<String>,
            redirectErrorStream: Boolean,
            preparation: JvmLaunchPreparation,
        ): Process {
            check(!::worker.isInitialized) { "unexpected replacement before host death" }
            val child = RealProcessLauncher.startProcess(args, redirectErrorStream, preparation)
            worker = PortalHostDeathIdentity.of(child.toHandle())
            emit("WORKER_ACQUIRED", worker)
            if (scenario == PortalHostDeathCase.STARTUP) {
                try {
                    check(child.inputStream.bufferedReader().readLine() == "MAZEWALL_PORTAL_PARENT_AUTH_PENDING")
                    emit("CASE_ARMED", worker)
                    Thread.sleep(HOLD_MS)
                } finally {
                    child.destroyForcibly()
                    check(child.waitFor(5, TimeUnit.SECONDS))
                }
            }
            return BarrierProcess(child) {
                emit(if (scenario == PortalHostDeathCase.LINGERING_THREAD) "GUEST_ARMED" else "CASE_ARMED", worker)
            }
        }
    }

    private fun emit(
        event: String,
        identity: PortalHostDeathIdentity,
    ) {
        println("$event ${identity.pid} ${identity.start}")
        System.out.flush()
    }

    private val guestBody = """
        new Object() {
            void armed() {
                System.out.println("$GUEST_MARKER");
                System.out.flush();
            }
            void hold() {
                try { Thread.sleep(${HOLD_MS}L); } catch (InterruptedException stopped) { throw new AssertionError(stopped); }
            }
            String run() {
                switch (value) {
                    case "HELD_CALL" -> { armed(); hold(); }
                    case "LINGERING_THREAD" -> {
                        var entered = new java.util.concurrent.CountDownLatch(1);
                        var thread = new Thread(() -> { armed(); entered.countDown(); hold(); });
                        thread.setDaemon(false);
                        thread.start();
                        try {
                            if (!entered.await(5, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("guest thread did not arm");
                        } catch (InterruptedException stopped) { throw new AssertionError(stopped); }
                    }
                    case "STALLED_HOOK" -> {
                        Runtime.getRuntime().addShutdownHook(new Thread(() -> { armed(); hold(); }));
                        System.exit(0);
                    }
                    default -> throw new AssertionError("unexpected guest scenario");
                }
                return value;
            }
        }.run()
    """.trimIndent()
}

/** Preserves the broker's output pump and observes only the exact, bounded fixture marker. */
private class BarrierProcess(
    private val child: Process,
    signal: () -> Unit,
) : Process() {
    private val source = object : FilterInputStream(child.inputStream) {
        private val marker = (PortalHostDeathFixture.GUEST_MARKER + "\n").toByteArray()
        private var position = 0

        override fun read(): Int = super.read().also { if (it >= 0) observe(it.toByte()) }

        override fun read(
            bytes: ByteArray,
            offset: Int,
            length: Int,
        ): Int =
            `in`.read(bytes, offset, length).also { size ->
                for (index in offset until offset + size) observe(bytes[index])
            }

        private fun observe(byte: Byte) {
            if (position >= 0 && marker[position] == byte) {
                position++
                if (position == marker.size) signal()
            } else {
                position = -1
            }
            if (byte == '\n'.code.toByte()) position = 0
        }
    }

    override fun getOutputStream(): java.io.OutputStream = child.outputStream

    override fun getInputStream(): InputStream = source

    override fun getErrorStream(): InputStream = child.errorStream

    override fun waitFor() = child.waitFor()

    override fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ) = child.waitFor(timeout, unit)

    override fun exitValue() = child.exitValue()

    override fun destroy() = child.destroy()

    override fun destroyForcibly(): Process = apply { child.destroyForcibly() }

    override fun isAlive() = child.isAlive

    override fun toHandle(): ProcessHandle = child.toHandle()

    override fun pid() = child.pid()
}
