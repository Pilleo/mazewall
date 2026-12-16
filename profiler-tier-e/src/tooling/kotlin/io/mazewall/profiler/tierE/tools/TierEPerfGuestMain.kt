package io.mazewall.profiler.tierE.tools

import io.mazewall.platform.fd.CleanupFailures
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/** Runs external perf tools inside a disposable analysis container after benchmark completion. */
public object TierEPerfGuestMain {
    @JvmStatic
    public fun main(args: Array<String>) {
    require(args.size == 1) { "Expected perf or allocation analysis mode" }
    val mode = args[0]
    val artifact = Path.of("/artifacts")
    if (mode == "perf") {
        val maps = artifact.resolve("perf-maps")
        if (Files.isDirectory(maps)) {
            Files.list(maps).use { files ->
            files
                .filter { it.fileName.toString().matches(Regex("perf-[0-9]+\\.map")) }
                .forEach { Files.copy(it, Path.of("/tmp").resolve(it.fileName)) }
        }
        }
    }
    val schedule = TierEPerfAnalysisPlan.commands(mode)
    val allocationProbe = if (mode == "allocation") {
        val runId = requireNotNull(System.getenv("TIER_E_ALLOCATION_PROBE_RUN_ID")) { "Missing allocation probe owner" }
        val event = TierEAllocationProbe.nameFor(runId)
        require(Files.readString(artifact.resolve("allocation-probe-name.txt")).trim() == event) {
            "Allocation analysis uses a different probe owner"
        }
        TierEAllocationProbe(event)
    } else {
        null
    }
    var primary: Throwable? = null
    try {
        allocationProbe?.open()
        for ((index, command) in schedule.withIndex()) {
            val output = when (mode) {
                "perf" -> when (index) {
                    1 -> artifact.resolve("perf-report.txt")
                    2 -> artifact.resolve("perf-pid-tid-samples.txt")
                    3 -> artifact.resolve("perf-timed-samples.txt")
                    else -> null
                }
                else -> artifact.resolve("allocation-events.txt")
            }
            val process = ProcessBuilder(command)
                .redirectErrorStream(true)
                .apply {
                if (output != null) redirectOutput(output.toFile()) else inheritIO()
            }.start()
            if (!process.waitFor(180, TimeUnit.SECONDS)) {
                process.descendants().use { descendants -> descendants.forEach { it.destroyForcibly() } }
                process.destroyForcibly()
                error("Perf analysis timed out: ${command.first()}")
            }
            check(process.exitValue() == 0) { "Perf analysis command failed: $command" }
        }
    } catch (
        @Suppress("TooGenericExceptionCaught")
        failure: Throwable,
    ) {
        // Must close owned allocation probe on any Throwable before rethrowing.
        primary = failure
    } finally {
        if (allocationProbe != null) {
            primary = closeAllocationProbe(allocationProbe, primary)
        }
    }
    primary?.let { throw it }
    }

    private fun closeAllocationProbe(
        allocationProbe: TierEAllocationProbe,
        primary: Throwable?,
    ): Throwable? =
        try {
            allocationProbe.close()
            primary
        } catch (cleanup: IOException) {
            CleanupFailures.merge(primary, cleanup)
        } catch (cleanup: InterruptedException) {
            Thread.currentThread().interrupt()
            CleanupFailures.merge(primary, cleanup)
        } catch (cleanup: IllegalStateException) {
            CleanupFailures.merge(primary, cleanup)
        } catch (cleanup: IllegalArgumentException) {
            CleanupFailures.merge(primary, cleanup)
        } catch (cleanup: SecurityException) {
            CleanupFailures.merge(primary, cleanup)
        }
}
