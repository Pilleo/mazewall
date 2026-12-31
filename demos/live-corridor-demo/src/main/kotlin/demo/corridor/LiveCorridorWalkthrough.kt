@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package demo.corridor

import dev.mazewall.profiler.api.ArtifactsLockCommand
import dev.mazewall.profiler.api.CorridorPlanCommand
import dev.mazewall.profiler.api.CorridorSealCommand
import dev.mazewall.profiler.api.CorridorSeedCommand
import kotlinx.serialization.SerializationException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/**
 * Runnable zero-eBPF walkthrough executing the full 4-step Live Corridor workflow:
 * 1. `artifacts-lock`
 * 2. `corridor-seed` (real `libmazewall_stack_slot.so` + `USER_NOTIF`)
 * 3. `corridor-plan` + `--verify --verify-review`
 * 4. `corridor-seal --dry-run`
 */
public object LiveCorridorWalkthrough {
    public const val ENTRY_SPEC: String =
        "demo.corridor.ReportReaderApp\$EnrolledReportOperation#call()Ljava/lang/Object;"
    public const val REPORT_CONTENT: String = "quarterly-report-ok"
    public const val SECRET_CONTENT: String = "top-secret-outside"

    public data class DemoPaths(
        val stackSlotAgent: Path,
        val reportReaderJar: Path,
        val platformJar: Path,
        val enforcerJar: Path,
        val kotlinStdlibJar: Path,
    ) {
        public companion object {
            public fun fromSystemProperties(): DemoPaths =
                DemoPaths(
                    stackSlotAgent = requiredPath("demo.stackSlotAgent"),
                    reportReaderJar = requiredPath("demo.reportReaderJar"),
                    platformJar = requiredPath("demo.platformJar"),
                    enforcerJar = requiredPath("demo.enforcerJar"),
                    kotlinStdlibJar = requiredPath("demo.kotlinStdlibJar"),
                )

            private fun requiredPath(property: String): Path {
                val value =
                    System.getProperty(property)
                        ?.takeIf { it.isNotBlank() }
                        ?: error("Missing required system property: -D$property=<abs-path>")
                return Path.of(value).toRealPath()
            }
        }
    }

    public data class PipelineResult(
        val reviewSha256: String,
        val seedOutput: String,
        val planOutput: String,
        val verifyOutput: String,
        val sealOutput: String,
    )

    public data class CliCallResult(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    ) {
        public val combined: String
            get() = stdout + stderr
    }

    @JvmStatic
    public fun main(args: Array<String>) {
        val paths = DemoPaths.fromSystemProperties()
        val workspace = Files.createTempDirectory("mazewall-live-corridor-demo-").toRealPath()
        try {
            println("=== Live Corridor Zero-eBPF Walkthrough ===")
            println("Workspace: $workspace")
            println("Entry:     $ENTRY_SPEC")
            println("Agent:     ${paths.stackSlotAgent}")
            println()

            val result = runPipeline(paths, workspace)

            println("--- [Step 1 & 2] corridor-seed ---")
            println(result.seedOutput.trim())
            println()
            println("--- [Step 3] corridor-plan (review receipt) ---")
            println(result.planOutput.trim())
            println()
            println("--- [Step 3b] corridor-plan --verify --verify-review ---")
            println(result.verifyOutput.trim())
            println()
            println("--- [Step 4] corridor-seal --dry-run ---")
            println(result.sealOutput.trim())
            println()
            println("review_sha256=${result.reviewSha256}")
            println("Walkthrough completed successfully (no root, no eBPF required).")
        } finally {
            deleteRecursively(workspace)
        }
    }

    public fun runPipeline(
        paths: DemoPaths,
        workspace: Path,
    ): PipelineResult {
        val reportsDir = Files.createDirectories(workspace.resolve("reports")).toRealPath()
        Files.writeString(reportsDir.resolve(ReportReaderApp.REPORT_FILE_NAME), REPORT_CONTENT)
        val secretFile = Files.writeString(workspace.resolve("secret.txt"), SECRET_CONTENT).toRealPath()
        val liveDir = workspace.resolve("live")
        val targetAgent = Files.writeString(workspace.resolve("libmazewall_live_stack.so"), "dry-run-stub")
        val probeAgent = Files.writeString(workspace.resolve("libmazewall_manifest_probe.so"), "dry-run-stub")
        val manifestPath = workspace.resolve("pinned-artifacts.json")
        val profilePath = workspace.resolve("profile.json")
        val planPath = workspace.resolve("live-corridors.json")

        val lock =
            invokeCli(
                "artifacts-lock",
                "--entry",
                ENTRY_SPEC,
                "--read-root",
                reportsDir.toString(),
                "--live-dir",
                liveDir.toString(),
                "--module-jar",
                "platform=${paths.platformJar}",
                "--module-jar",
                "enforcer=${paths.enforcerJar}",
                "--module-jar",
                "kotlin_stdlib=${paths.kotlinStdlibJar}",
                "--class-jar",
                "app=${paths.reportReaderJar}",
                "--out",
                manifestPath.toString(),
            )
        check(lock.exitCode == 0) { "artifacts-lock failed (exit=${lock.exitCode}):\n${lock.combined}" }

        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toRealPath().toString()
        val seed =
            invokeCli(
                "corridor-seed",
                "--agent",
                paths.stackSlotAgent.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--working-dir",
                reportsDir.toString(),
                "--out",
                profilePath.toString(),
                "--",
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                paths.reportReaderJar.toString(),
                ReportReaderApp::class.java.name,
                "seed",
                reportsDir.toString(),
                secretFile.toString(),
            )
        check(seed.exitCode == 0) { "corridor-seed failed (exit=${seed.exitCode}):\n${seed.combined}" }

        val plan =
            invokeCli(
                "corridor-plan",
                "--profile",
                profilePath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--out",
                planPath.toString(),
            )
        check(plan.exitCode == 0) { "corridor-plan failed (exit=${plan.exitCode}):\n${plan.combined}" }

        val reviewSha =
            plan.stdout
                .lineSequence()
                .firstOrNull { it.startsWith("review_sha256=") }
                ?.removePrefix("review_sha256=")
                ?.trim()
                ?: error("Missing review_sha256= in corridor-plan output:\n${plan.combined}")

        val verify =
            invokeCli(
                "corridor-plan",
                "--verify",
                planPath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--verify-review",
            )
        check(verify.exitCode == 0) { "corridor-plan --verify failed (exit=${verify.exitCode}):\n${verify.combined}" }

        val seal =
            invokeCli(
                "corridor-seal",
                "--artifacts",
                manifestPath.toString(),
                "--plan",
                planPath.toString(),
                "--approve-review",
                reviewSha.take(12),
                "--target-main",
                LiveCorridorEnforcedRunner::class.java.name,
                "--target-agent",
                targetAgent.toString(),
                "--probe-agent",
                probeAgent.toString(),
                "--dry-run",
            )
        check(seal.exitCode == 0) { "corridor-seal --dry-run failed (exit=${seal.exitCode}):\n${seal.combined}" }

        return PipelineResult(
            reviewSha256 = reviewSha,
            seedOutput = seed.stdout,
            planOutput = plan.stdout,
            verifyOutput = verify.stdout,
            sealOutput = seal.stdout,
        )
    }

    public fun invokeCli(vararg args: String): CliCallResult {
        val outBuf = ByteArrayOutputStream()
        val errBuf = ByteArrayOutputStream()
        val out = PrintStream(outBuf, true, StandardCharsets.UTF_8)
        val err = PrintStream(errBuf, true, StandardCharsets.UTF_8)
        val subcommand = args.firstOrNull()
        val rest = args.drop(1)
        val exitCode =
            try {
                when (subcommand) {
                    "artifacts-lock" -> ArtifactsLockCommand.execute(rest, out)
                    "corridor-seed" -> CorridorSeedCommand.execute(rest, out, err)
                    "corridor-plan" -> CorridorPlanCommand.execute(rest, out, err)
                    "corridor-seal" -> CorridorSealCommand.execute(rest, out, err)
                    else -> {
                        err.println("Unsupported subcommand: $subcommand")
                        2
                    }
                }
            } catch (failure: SerializationException) {
                err.println(failure.message ?: failure.javaClass.simpleName)
                4
            } catch (failure: IllegalArgumentException) {
                err.println(failure.message ?: failure.javaClass.simpleName)
                2
            } catch (failure: IOException) {
                err.println(failure.message ?: failure.javaClass.simpleName)
                3
            } catch (failure: IllegalStateException) {
                err.println(failure.message ?: failure.javaClass.simpleName)
                5
            }
        return CliCallResult(
            exitCode = exitCode,
            stdout = outBuf.toString(StandardCharsets.UTF_8),
            stderr = errBuf.toString(StandardCharsets.UTF_8),
        )
    }

    public fun deleteRecursively(root: Path) {
        if (!Files.exists(root)) return
        Files.walk(root).use { stream ->
            stream
                .sorted(Comparator.reverseOrder())
                .forEach { Files.deleteIfExists(it) }
        }
    }
}
