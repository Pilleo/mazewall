@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package demo.corridor

import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.api.OperationAdapter
import dev.mazewall.enforcer.api.OperationBinding
import dev.mazewall.enforcer.api.OperationPolicyDocument
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.api.TrustedPolicyReview
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.execution.DomainLimits
import dev.mazewall.enforcer.api.execution.DrainReport
import dev.mazewall.enforcer.api.execution.LiveCorridorBootstrap
import dev.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import dev.mazewall.enforcer.api.execution.PreparedOperationResources
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * Real runtime enforcement entrypoint for the Live Corridor demo.
 *
 * Launched under:
 * `-agentpath:libmazewall_live_stack.so=live-stack=only,live-dir=<dir>`
 * with JPMS `--module-path` containing `platform`, `enforcer`, and `kotlin-stdlib`.
 */
public object LiveCorridorEnforcedRunner {
    private val OPERATION_TIMEOUT: Duration = Duration.ofSeconds(15)
    private const val RESULT_TIMEOUT_SECONDS = 10L
    private const val END_TIMEOUT_SECONDS = 5L

    @JvmStatic
    public fun main(args: Array<String>) {
        require(args.size == 3) {
            "usage: LiveCorridorEnforcedRunner <agentSo> <reportsDir> <secretOutsideFile>"
        }
        val agent = Path.of(args[0]).toRealPath()
        val reportsDir = Path.of(args[1]).toRealPath()
        val secretOutsideFile = Path.of(args[2]).toRealPath()
        val reportFile = reportsDir.resolve(ReportReaderApp.REPORT_FILE_NAME).toRealPath()
        val expectedContent = Files.readString(reportFile)

        // Warm both open0 and openat0 routes before locking runtime support paths.
        check(ReportReaderApp.readReport(reportFile) == expectedContent) {
            "Unexpected initial report content"
        }
        Files.newDirectoryStream(reportsDir).use { stream ->
            val secure = checkNotNull(stream as? java.nio.file.SecureDirectoryStream<Path>) {
                "Expected SecureDirectoryStream on Linux"
            }
            secure.newByteChannel(reportFile.fileName, setOf(StandardOpenOption.READ)).use { }
        }

        val supportPaths = LiveCorridorBootstrap.collectRuntimeSupportPaths(agent)
        val owner = LiveCorridorBootstrap.createProtectedOwner(supportPaths)
        val runtime = owner.start(OPERATION_TIMEOUT, OPERATION_TIMEOUT)
        var retiredCleanly = false
        try {
            val opClass = ReportReaderApp.EnrolledReportOperation::class.java
            val opJar =
                Path
                    .of(opClass.protectionDomain.codeSource.location.toURI())
                    .toRealPath()
            val policyBuilder =
                WorkerPolicyBuilder
                    .denyList()
                    .allowFsRead(reportsDir)
                    .allowFsRead(opJar)
            supportPaths.forEach { policyBuilder.allowFsRead(it) }
            val policy = policyBuilder.build()

            val resources = PreparedOperationResources.resolve(policy, opClass, emptySet())
            val binding =
                OperationBinding(
                    "live-corridor-demo",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "call()Ljava/lang/Object;"),
                )
            val doc = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(policy), emptySet(), emptyMap())
            val reviewed =
                ReviewedOperationArtifact.load(
                    doc.toJson(),
                    TrustedPolicyReview("live-corridor-demo", doc.sha256(), emptySet()),
                    binding,
                )
            val reviewedPlan = LiveCorridorBootstrap.loadPinnedReviewedPlan(owner)
            val limits = DomainLimits(4, 8)
            val domain = owner.prepareDomain(runtime, policy, reviewed, limits, resources, reviewedPlan)

            for (allowedMode in listOf(ReportReaderApp.Mode.READ_REPORT, ReportReaderApp.Mode.READ_REPORT_NOFOLLOW)) {
                val future =
                    runtime.submit(
                        domain,
                        ReportReaderApp.EnrolledReportOperation(
                            ReportReaderApp.Request(allowedMode, reportsDir, secretOutsideFile),
                        ),
                    )
                val outcome = future.result().toCompletableFuture().get(RESULT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                future.executionEnd().toCompletableFuture().get(END_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                check(outcome == expectedContent) { "Allowed mode $allowedMode returned unexpected value: $outcome" }
                println("ALLOWED $allowedMode via ADDFD_SEND -> OK")
            }

            val escapeLink = reportsDir.resolve(ReportReaderApp.ESCAPE_LINK_NAME)
            check(Files.isSymbolicLink(escapeLink)) {
                "Expected escape symlink fixture at $escapeLink"
            }
            check(escapeLink.toRealPath() == secretOutsideFile) {
                "Expected $escapeLink to target $secretOutsideFile"
            }

            for (deniedMode in listOf(
                ReportReaderApp.Mode.UNENROLLED_HELPER,
                ReportReaderApp.Mode.OUTSIDE_ROOT,
                ReportReaderApp.Mode.SYMLINK_ESCAPE,
            )) {
                val future =
                    runtime.submit(
                        domain,
                        ReportReaderApp.EnrolledReportOperation(
                            ReportReaderApp.Request(deniedMode, reportsDir, secretOutsideFile),
                        ),
                    )
                val failed =
                    runCatching {
                        val value = future.result().toCompletableFuture().get(RESULT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        future.executionEnd().toCompletableFuture().get(END_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        value
                    }
                val error = failed.exceptionOrNull()
                check(error is IOException || (error?.cause is IOException)) {
                    "Expected IOException/EPERM denial for $deniedMode, got: $failed"
                }
                println("DENIED $deniedMode -> ${error.javaClass.simpleName}: ${error.message}")
            }

            val drain = runtime.drain(OPERATION_TIMEOUT)
            check(drain is DrainReport.Complete) { "Drain incomplete: $drain" }
            val retired = owner.retire(OPERATION_TIMEOUT)
            check(retired is ManagedRuntimeAcquisitionStatus.Complete) { "Retire incomplete: $retired" }
            retiredCleanly = true
        } finally {
            if (!retiredCleanly) {
                val _ = runCatching { runtime.drain(Duration.ofSeconds(5)) }
                val _ = runCatching { owner.retire(Duration.ofSeconds(5)) }
            }
        }
        println("LIVE_CORRIDOR_ENFORCED_DEMO_OK")
    }
}
