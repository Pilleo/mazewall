package dev.mazewall.demo.sbob

import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

fun main() {
    val agentPath =
        Path.of(
            requireNotNull(System.getProperty("sbob.agent.bundleJar")) {
                "Missing -Dsbob.agent.bundleJar; launch via `./gradlew :demos:sbob-demo:run`"
            },
        )
    val workDir = Files.createTempDirectory("mazewall-sbob-five-act-")
    val report = SbobFiveActRunner.runAll(workDir, agentPath)

    println("=== Mazewall SBoB v0.4.0 End-to-End 5-Act Showcase ===")
    println("[Act 1] Static AOT RTA & Dead Gadget Pruning:")
    println("  Sealed Fat JAR          : ${report.act1.sealedJarPath}")
    println("  C_AOT classes allowed   : ${report.act1.allowedClassCount}")
    println("  Dead RCE gadget pruned  : ${report.act1.deadGadgetPruned}")
    println("  Endpoints projected     : ${report.act1.discoveredEndpoints}")
    println("  Absent & denied effects : ${report.act1.absentAndDeniedEffects}")
    println("  Steady-state Stage K1 drops: ${report.act1.steadyStateDrops}")
    println("[Act 2] Fail-Closed Build & Seal Verification Gates:")
    println("  Unannotated Class.forName -> ${report.act2.unboundEscapeExitCode} (hop=${report.act2.unboundWitnessLastHop})")
    println("  @SbobReflectiveCaller bound -> passed=${report.act2.boundReflectionSucceeded}")
    println("  Allowlist tamper         -> ${report.act2.allowlistTamperExitCode}")
    println("  META-INF/sbob smuggle    -> ${report.act2.closedSetSmuggleExitCode}")
    println("[Act 3] Live HotSpot -javaagent Enforcement:")
    println("  Sealed launch exit=${report.act3.normalLaunchExitCode}, dead gadget -> POISON_CLASS=${report.act3.poisonClassBlocked}")
    println("  spring.aot.enabled=false -> Exit ${report.act3.aotDisabledExitCode}")
    println("  -Xlog file writer        -> Exit ${report.act3.fileWriterFlagExitCode}")
    println("  -XX:AOTCache flag        -> Exit ${report.act3.aotCacheFlagExitCode}")
    println("[Act 4] Spring Two-Stage Ratchet (ApplicationReadyEvent @ HIGHEST_PRECEDENCE):")
    println("  Child context skipped    : ${!report.act4.childRefreshPrematurelyRatcheted}")
    println("  Ordered HIGHEST_PREC     : ${report.act4.listenerOrderHighestPrecedence}")
    println("  Phase 0 pre-init & idem  : classes=${report.act4.phase0PreInitCount}, idempotent=${report.act4.ratchetIdempotent}")
    println("  ADR-001 Stage K1 events  : ${report.act4.stageK1KernelEvents}")
    println("[Act 5] Scoped Spring AI @Tool Enclave & GraalVM Path A vs Path B:")
    println("  @Tool enclave            : ${report.act5.aiToolId} (denied=${report.act5.aiToolDeniedEffectCount}/12, host TCP=${report.act5.processRetainsTcpConnect})")
    println(
        "  GraalVM soundness        : isSound=${report.act5.graalBenchmarkReport.isSound}, rtaClasses=${report.act5.graalBenchmarkReport.rtaReachableClasses}, pointsToClasses=${report.act5.graalBenchmarkReport.pointsToReachableClasses}",
    )
    println("  Native Stage K0 events   : ${report.act5.nativeStageK0Events}")
}
