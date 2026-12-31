@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package demo.corridor

import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class LiveCorridorDemoTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `zero-eBPF Live Corridor workflow seeds OPEN0 and OPENAT0 corridors and renders seal spec`() {
        val paths = LiveCorridorWalkthrough.DemoPaths.fromSystemProperties()
        val workspace = Files.createDirectories(tempDir.resolve("happy")).toRealPath()
        val reportsDir = Files.createDirectories(workspace.resolve("reports")).toRealPath()
        Files.writeString(reportsDir.resolve(ReportReaderApp.REPORT_FILE_NAME), LiveCorridorWalkthrough.REPORT_CONTENT)
        val secretFile = Files.writeString(workspace.resolve("secret.txt"), LiveCorridorWalkthrough.SECRET_CONTENT).toRealPath()
        val liveDir = workspace.resolve("live")
        val targetAgent = Files.writeString(workspace.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(workspace.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        val manifestPath = workspace.resolve("pinned-artifacts.json")
        val profilePath = workspace.resolve("profile.json")
        val planPath = workspace.resolve("live-corridors.json")

        val lock =
            LiveCorridorWalkthrough.invokeCli(
                "artifacts-lock",
                "--entry",
                LiveCorridorWalkthrough.ENTRY_SPEC,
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
        assertEquals(0, lock.exitCode, lock.combined)

        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toRealPath().toString()
        val seed =
            LiveCorridorWalkthrough.invokeCli(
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
        assertEquals(0, seed.exitCode, seed.combined)
        assertTrue(seed.stdout.contains("SEEDED profile=$profilePath"), seed.combined)

        val plan =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-plan",
                "--profile",
                profilePath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--out",
                planPath.toString(),
            )
        assertEquals(0, plan.exitCode, plan.combined)
        val reviewSha =
            plan.stdout
                .lineSequence()
                .firstOrNull { it.startsWith("review_sha256=") }
                ?.removePrefix("review_sha256=")
                ?.trim()
                ?: error("Missing review_sha256= in corridor-plan stdout:\n${plan.combined}")
        assertEquals(64, reviewSha.length, "review_sha256 must be 64 hex chars: $reviewSha")

        val parsedPlan = LiveCorridorPlan.fromJson(Files.readString(planPath))
        assertTrue(
            parsedPlan.corridors.any { it.route == LiveCorridorRoute.OPEN0 },
            "Expected OPEN0 corridor in ${parsedPlan.corridors}",
        )
        assertTrue(
            parsedPlan.corridors.any { it.route == LiveCorridorRoute.OPENAT0 },
            "Expected OPENAT0 corridor in ${parsedPlan.corridors}",
        )

        val verify =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-plan",
                "--verify",
                planPath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--verify-review",
            )
        assertEquals(0, verify.exitCode, verify.combined)

        val seal =
            LiveCorridorWalkthrough.invokeCli(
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
        assertEquals(0, seal.exitCode, seal.combined)
        assertTrue(seal.stdout.contains("corridor_plan=$planPath"), seal.combined)
        assertTrue(seal.stdout.contains("=== CANONICAL PRODUCTION LAUNCH COMMAND ==="), seal.combined)
    }

    @Test
    fun `tampered jar, tampered plan, and wrong approval prefix fail closed`() {
        val paths = LiveCorridorWalkthrough.DemoPaths.fromSystemProperties()
        val workspace = Files.createDirectories(tempDir.resolve("negative")).toRealPath()
        val reportsDir = Files.createDirectories(workspace.resolve("reports")).toRealPath()
        Files.writeString(reportsDir.resolve(ReportReaderApp.REPORT_FILE_NAME), LiveCorridorWalkthrough.REPORT_CONTENT)
        val secretFile = Files.writeString(workspace.resolve("secret.txt"), LiveCorridorWalkthrough.SECRET_CONTENT).toRealPath()
        val liveDir = workspace.resolve("live")
        val targetAgent = Files.writeString(workspace.resolve("libmazewall_live_stack.so"), "stub-live-agent")
        val probeAgent = Files.writeString(workspace.resolve("libmazewall_manifest_probe.so"), "stub-probe-agent")
        val jarCopy = Files.copy(paths.reportReaderJar, workspace.resolve("report-reader.jar"))
        val manifestPath = workspace.resolve("pinned-artifacts.json")
        val profilePath = workspace.resolve("profile.json")
        val planPath = workspace.resolve("live-corridors.json")

        val lock =
            LiveCorridorWalkthrough.invokeCli(
                "artifacts-lock",
                "--entry",
                LiveCorridorWalkthrough.ENTRY_SPEC,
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
                "app=$jarCopy",
                "--out",
                manifestPath.toString(),
            )
        assertEquals(0, lock.exitCode, lock.combined)

        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toRealPath().toString()
        val seed =
            LiveCorridorWalkthrough.invokeCli(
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
                jarCopy.toString(),
                ReportReaderApp::class.java.name,
                "seed",
                reportsDir.toString(),
                secretFile.toString(),
            )
        assertEquals(0, seed.exitCode, seed.combined)

        val plan =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-plan",
                "--profile",
                profilePath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--out",
                planPath.toString(),
            )
        assertEquals(0, plan.exitCode, plan.combined)
        val reviewSha =
            plan.stdout
                .lineSequence()
                .firstOrNull { it.startsWith("review_sha256=") }
                ?.removePrefix("review_sha256=")
                ?.trim()
                ?: error("Missing review_sha256=")

        // 1. Wrong --approve-review prefix must be refused by corridor-seal.
        val wrongPrefix = if (reviewSha.startsWith("000000000000")) "111111111111" else "000000000000"
        val badApproval =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-seal",
                "--artifacts",
                manifestPath.toString(),
                "--plan",
                planPath.toString(),
                "--approve-review",
                wrongPrefix,
                "--target-main",
                LiveCorridorEnforcedRunner::class.java.name,
                "--target-agent",
                targetAgent.toString(),
                "--probe-agent",
                probeAgent.toString(),
                "--dry-run",
            )
        assertNotEquals(0, badApproval.exitCode, "Expected wrong --approve-review prefix to fail closed")

        // 2. Tampered live-corridors.json must be refused by corridor-plan --verify and corridor-seal.
        val tamperedPlanPath = workspace.resolve("tampered-corridors.json")
        Files.writeString(tamperedPlanPath, Files.readString(planPath) + " ")
        Files.copy(planPath.resolveSibling("live-corridors.json.sha256"), workspace.resolve("tampered-corridors.json.sha256"))
        Files.copy(planPath.resolveSibling("live-corridors.json.review.txt"), workspace.resolve("tampered-corridors.json.review.txt"))

        val badVerify =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-plan",
                "--verify",
                tamperedPlanPath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--verify-review",
            )
        assertNotEquals(0, badVerify.exitCode, "Expected tampered live-corridors.json to fail corridor-plan --verify")

        val badSeal =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-seal",
                "--artifacts",
                manifestPath.toString(),
                "--plan",
                tamperedPlanPath.toString(),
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
        assertNotEquals(0, badSeal.exitCode, "Expected tampered live-corridors.json to fail corridor-seal")

        // 3. Tampered report-reader.jar must be refused by corridor-seed and corridor-plan.
        Files.write(jarCopy, Files.readAllBytes(jarCopy) + byteArrayOf(0x00))
        val badSeed =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-seed",
                "--agent",
                paths.stackSlotAgent.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--working-dir",
                reportsDir.toString(),
                "--out",
                workspace.resolve("profile-tampered.json").toString(),
                "--",
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                jarCopy.toString(),
                ReportReaderApp::class.java.name,
                "seed",
                reportsDir.toString(),
                secretFile.toString(),
            )
        assertNotEquals(0, badSeed.exitCode, "Expected tampered report-reader.jar to fail corridor-seed")

        val badPlan =
            LiveCorridorWalkthrough.invokeCli(
                "corridor-plan",
                "--profile",
                profilePath.toString(),
                "--artifacts",
                manifestPath.toString(),
                "--out",
                workspace.resolve("plan-tampered.json").toString(),
            )
        assertNotEquals(0, badPlan.exitCode, "Expected tampered report-reader.jar to fail corridor-plan")
    }
}
