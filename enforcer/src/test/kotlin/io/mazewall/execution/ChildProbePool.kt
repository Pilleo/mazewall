package io.mazewall.enforcer.api.execution

import io.mazewall.platform.lifecycle.TestProcessLauncher
import io.mazewall.platform.process.JvmChildProcess
import org.junit.jupiter.api.Assertions
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Bounded pool of persistent child JVMs for isolated probe tests.
 *
 * Keeps identical `-javaagent` JaCoCo child coverage and `-XX:TieredStopAtLevel=1 -Xmx256m -Xms64m`
 * launch flags while amortizing 100+ cold JVM startups down to one worker per parallel slot.
 */
internal class ChildProbePool(
    private val mainClassName: String,
    private val coveragePrefix: String,
    private val timeoutSeconds: Long = 45L,
    private val maxWorkers: Int = configuredParallelism(),
) : AutoCloseable {
    private data class Worker(
        val process: Process,
        val writer: BufferedWriter,
        val reader: BufferedReader,
        val logFile: Path,
        val coverageFile: Path?,
    )

    private val permits = Semaphore(maxWorkers)
    private val idleWorkers = ConcurrentLinkedDeque<Worker>()
    private val allWorkers = mutableListOf<Worker>()
    private val workerCounter = AtomicInteger(0)
    private val poolLock = Any()
    private val logRoot: Path by lazy { Files.createTempDirectory("mazewall-probe-pool-") }

    @Volatile
    private var closed = false

    fun run(
        directory: Path,
        mode: String,
    ) {
        check(!closed) { "ChildProbePool is closed" }
        permits.acquire()
        var worker: Worker? = null
        try {
            worker = idleWorkers.pollFirst() ?: spawnWorker()
            val encodedDir = Base64.getEncoder().encodeToString(directory.toString().toByteArray(StandardCharsets.UTF_8))
            worker.writer.write("RUN\t$encodedDir\t$mode\n")
            worker.writer.flush()
            val reply = readLineWithTimeout(worker)
            when {
                reply == "OK" -> {
                    if (returnIfOpen(worker)) {
                        worker = null
                    }
                }
                reply.startsWith("ERR\t") -> {
                    val trace = String(Base64.getDecoder().decode(reply.removePrefix("ERR\t")), StandardCharsets.UTF_8)
                    throw AssertionError("Probe '$mode' failed in pooled worker:\n$trace")
                }
                else -> throw AssertionError("Unexpected probe reply for '$mode': $reply\n${Files.readString(worker.logFile)}")
            }
        } finally {
            if (worker != null) {
                synchronized(poolLock) {
                    allWorkers.remove(worker)
                }
                destroyWorker(worker)
            }
            permits.release()
        }
    }

    override fun close(): Unit = Unit

    fun shutdownAndCollectCoverage(): List<Path> {
        val snapshot: List<Worker>
        synchronized(poolLock) {
            closed = true
            idleWorkers.clear()
            snapshot = allWorkers.toList()
        }
        val coverageFiles = mutableListOf<Path>()
        val failures = mutableListOf<Throwable>()
        for (worker in snapshot) {
            runCatching {
                quitWorker(worker)
                worker.coverageFile?.let(coverageFiles::add)
            }.onFailure(failures::add)
        }
        runCatching { logRoot.toFile().deleteRecursively() }
        if (failures.isNotEmpty()) {
            val first = failures.first()
            failures.drop(1).forEach(first::addSuppressed)
            throw first
        }
        return coverageFiles
    }

    private fun returnIfOpen(worker: Worker): Boolean {
        synchronized(poolLock) {
            if (closed || !worker.process.isAlive) {
                return false
            }
            idleWorkers.addFirst(worker)
            return true
        }
    }

    private fun spawnWorker(): Worker {
        val coverageFile = createCoverageOutputFile(coveragePrefix)
        val coverageArgs =
            if (coverageFile == null) {
                emptyList()
            } else {
                val agent = requireNotNull(System.getProperty("mazewall.test.childCoverage.agent"))
                listOf("-javaagent:$agent=destfile=$coverageFile,append=false,includes=io.mazewall.*")
            }
        val command =
            listOf(Path.of(System.getProperty("java.home"), "bin", "java").toString()) +
                coverageArgs +
                listOf(
                    "-XX:TieredStopAtLevel=1",
                    "-Xmx256m",
                    "-Xms64m",
                    "--enable-native-access=ALL-UNNAMED",
                    "-cp",
                    System.getProperty("java.class.path"),
                    mainClassName,
                    BATCH_ARG,
                )
        val logFile = logRoot.resolve("worker-${workerCounter.incrementAndGet()}.log")
        val builder = ProcessBuilder(command).redirectError(logFile.toFile())
        JvmChildProcess.stripInheritedJvmOptions(builder.environment())
        val process = builder.start()
        val worker =
            Worker(
                process = process,
                writer = process.outputStream.bufferedWriter(StandardCharsets.UTF_8),
                reader = process.inputStream.bufferedReader(StandardCharsets.UTF_8),
                logFile = logFile,
                coverageFile = coverageFile,
            )
        synchronized(poolLock) {
            if (closed) {
                destroyWorker(worker)
                error("ChildProbePool closed during worker startup")
            }
            allWorkers.add(worker)
        }
        return worker
    }

    private fun readLineWithTimeout(worker: Worker): String {
        val future = CompletableFuture.supplyAsync { worker.reader.readLine() }
        return try {
            future.get(timeoutSeconds, TimeUnit.SECONDS)
                ?: error("Pooled probe worker exited unexpectedly.\n${TestProcessLauncher.readLog(worker.logFile)}")
        } catch (failure: Throwable) {
            future.cancel(true)
            throw AssertionError(
                "Timed out or failed waiting ${timeoutSeconds}s for pooled probe.\n${TestProcessLauncher.readLog(worker.logFile)}",
                failure,
            )
        }
    }

    private fun quitWorker(worker: Worker) {
        try {
            if (worker.process.isAlive) {
                runCatching {
                    worker.writer.write("QUIT\n")
                    worker.writer.flush()
                    worker.writer.close()
                }
                Assertions.assertTrue(worker.process.waitFor(15, TimeUnit.SECONDS)) {
                    "Pooled probe worker did not exit cleanly.\n${TestProcessLauncher.readLog(worker.logFile)}"
                }
            }
            Assertions.assertEquals(0, worker.process.exitValue()) {
                TestProcessLauncher.readLog(worker.logFile)
            }
        } finally {
            destroyWorker(worker)
        }
    }

    private fun destroyWorker(worker: Worker) {
        runCatching { worker.writer.close() }
        runCatching { worker.reader.close() }
        if (worker.process.isAlive) {
            worker.process.destroyForcibly()
            worker.process.waitFor(5, TimeUnit.SECONDS)
        }
    }

    companion object {
        const val BATCH_ARG = "--batch"

        fun configuredParallelism(): Int =
            System
                .getProperty("junit.jupiter.execution.parallel.config.fixed.parallelism")
                ?.toIntOrNull()
                ?.coerceIn(1, 4)
                ?: 2

        fun createCoverageOutputFile(prefix: String): Path? {
            val agent = System.getProperty("mazewall.test.childCoverage.agent")
            val coverageDirectory = System.getProperty("mazewall.test.childCoverage.directory")
            check((agent == null) == (coverageDirectory == null)) {
                "Owned child coverage requires both agent and output directory"
            }
            if (agent == null || coverageDirectory == null) return null
            check(coverageDirectory.isNotBlank()) { "Empty owned child coverage directory" }
            val root = Path.of(coverageDirectory)
            check(root.isAbsolute && Files.isDirectory(root) && !Files.isSymbolicLink(root))
            val expectedRoot = Path.of(System.getProperty("user.dir")).toRealPath().resolve("build/jacoco/unit-children")
            check(root.toRealPath() == root && root == expectedRoot)
            val agentPath = Path.of(agent)
            check(agentPath == root.resolve("jacocoagent.jar") && Files.isRegularFile(agentPath, LinkOption.NOFOLLOW_LINKS))
            return root.resolve("$prefix-${UUID.randomUUID()}.exec").also { file ->
                check(!Files.exists(file, LinkOption.NOFOLLOW_LINKS))
            }
        }

        fun runIsolated(
            mainClassName: String,
            coveragePrefix: String,
            directory: Path,
            mode: String,
            logFileName: String,
            timeoutSeconds: Long = 45L,
        ): Path? {
            val agent = System.getProperty("mazewall.test.childCoverage.agent")
            val coverageFile = createCoverageOutputFile(coveragePrefix)
            val coverageArgs =
                if (coverageFile == null) {
                    emptyList()
                } else {
                    listOf("-javaagent:${checkNotNull(agent)}=destfile=$coverageFile,append=false,includes=io.mazewall.*")
                }
            val command =
                listOf(Path.of(System.getProperty("java.home"), "bin", "java").toString()) +
                    coverageArgs +
                    listOf(
                        "-XX:TieredStopAtLevel=1",
                        "-Xmx256m",
                        "-Xms64m",
                        "--enable-native-access=ALL-UNNAMED",
                        "-cp",
                        System.getProperty("java.class.path"),
                        mainClassName,
                        directory.toString(),
                        mode,
                    )
            val builder = ProcessBuilder(command)
            JvmChildProcess.stripInheritedJvmOptions(builder.environment())
            val log = directory.resolve(logFileName)
            val process = TestProcessLauncher.startWithLog(builder, log)
            try {
                Assertions.assertTrue(process.waitFor(timeoutSeconds, TimeUnit.SECONDS), "Isolated probe $mode did not finish")
                Assertions.assertEquals(0, process.exitValue()) { TestProcessLauncher.readLog(log) }
            } finally {
                if (process.isAlive) process.destroyForcibly()
                Assertions.assertTrue(process.waitFor(5, TimeUnit.SECONDS), "Isolated probe $mode was not reaped")
            }
            return coverageFile
        }

        fun serve(runner: (Path, String) -> Unit) {
            val protocolOut = PrintStream(System.out, true, StandardCharsets.UTF_8)
            System.setOut(System.err)
            val input = System.`in`.bufferedReader(StandardCharsets.UTF_8)
            while (true) {
                val line = input.readLine() ?: break
                if (line == "QUIT") break
                if (!line.startsWith("RUN\t")) {
                    val msg = Base64.getEncoder().encodeToString("Unknown command: $line".toByteArray(StandardCharsets.UTF_8))
                    protocolOut.println("ERR\t$msg")
                    protocolOut.flush()
                    continue
                }
                val parts = line.split('\t', limit = 3)
                val directory = Path.of(String(Base64.getDecoder().decode(parts[1]), StandardCharsets.UTF_8))
                val mode = parts[2]
                val failure = runCatching { runner(directory, mode) }.exceptionOrNull()
                if (failure == null) {
                    protocolOut.println("OK")
                } else {
                    val trace = Base64.getEncoder().encodeToString(failure.stackTraceToString().toByteArray(StandardCharsets.UTF_8))
                    protocolOut.println("ERR\t$trace")
                }
                protocolOut.flush()
            }
        }
    }
}
