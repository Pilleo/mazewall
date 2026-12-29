@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package com.example.mazewall.confined

import com.example.mazewall.conformance.CanonicalCorridorWorkload
import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.LiveCorridorBootstrap
import io.mazewall.enforcer.api.execution.LiveCorridorPlan
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Target child process for real-kernel Live Corridor Manifest v2 + JPMS module-path + LiveCorridorPlan v1 verification. */
object LiveCorridorConfinedChild {
    @JvmStatic
    fun main(args: Array<String>) {
        check(args.size == 5) { "expected <agentPath> <appDir> <outsideFile> <planPath> <planSha256>" }
        val agent = Path.of(args[0]).toRealPath()
        val appDir = Path.of(args[1]).toRealPath()
        val outsideFile = Path.of(args[2]).toRealPath()
        val planPath = Path.of(args[3]).toRealPath()
        val planSha256 = args[4]
        val allowedFile = appDir.resolve("allowed.txt").toRealPath()

        // Confirm untrusted -cp code runs in unnamed module with zero FFM/internal access.
        check(!LiveCorridorConfinedChild::class.java.module.isNamed) { "app child must run in unnamed module" }
        check(io.mazewall.enforcer.api.ProcessLockdown::class.java.module.name == "io.mazewall.enforcer") { "enforcer must run in io.mazewall.enforcer module" }
        check(
            io.mazewall.platform.syscall.Arch::class.java.module.name == "io.mazewall.platform",
        ) { "platform must run in io.mazewall.platform module" }
        assertUntrustedBoundariesBlocked()
        println("MODE_B_JPMS_FFM_BOUNDARY_OK")

        // Warm both open0 and openat0 routes before checking the bound native deployment.
        check(Files.readString(allowedFile) == "mode-b-ok") { "unexpected sample content" }
        Files.newDirectoryStream(appDir).use { stream ->
            val secure = checkNotNull(stream as? java.nio.file.SecureDirectoryStream<Path>) { "Expected SecureDirectoryStream on Linux" }
            secure.newByteChannel(allowedFile.fileName, setOf(java.nio.file.StandardOpenOption.READ)).use { }
        }

        val supportPaths = LiveCorridorBootstrap.collectRuntimeSupportPaths(agent)
        val timeout = Duration.ofSeconds(15)
        val owner = LiveCorridorBootstrap.createProtectedOwner(supportPaths)
        check(owner.agentArtifact == agent) { "fromProtectedStartup resolved unexpected agent: ${owner.agentArtifact}" }
        val runtime = owner.start(timeout, timeout)
        var retiredCleanly = false
        try {
            val opClass = CanonicalCorridorWorkload.EnrolledOperation::class.java
            val opJar = Path
                .of(
                    opClass.protectionDomain.codeSource.location
                        .toURI(),
                ).toRealPath()
            val policyBuilder = WorkerPolicyBuilder
                .denyList()
                .allowFsRead(appDir)
                .allowFsRead(opJar)
            supportPaths.forEach { policyBuilder.allowFsRead(it) }
            val policy = policyBuilder.build()
            val resources = PreparedOperationResources.resolve(policy, opClass, emptySet())
            val binding =
                OperationBinding(
                    "mode-b-confined",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "call()Ljava/lang/Object;"),
                )
            val doc = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(policy), emptySet(), emptyMap())
            val reviewed = ReviewedOperationArtifact.load(doc.toJson(), TrustedPolicyReview("confined-e2e", doc.sha256(), emptySet()), binding)
            val reviewedPlan = LiveCorridorPlan.loadReviewed(Files.readString(planPath), planSha256)
            val limits = DomainLimits(4, 8)
            val domain = owner.prepareDomain(runtime, policy, reviewed, limits, resources, reviewedPlan)

            val barrier = CountDownLatch(4)
            val open0Futures =
                (0 until 4).map {
                    runtime.submit(
                        domain,
                        CanonicalCorridorWorkload.EnrolledOperation(
                            CanonicalCorridorWorkload.Request(CanonicalCorridorWorkload.Mode.OPEN0_ALLOWED, appDir, outsideFile),
                            barrier,
                        ),
                    )
                }
            val open0Outcomes =
                open0Futures.mapIndexed { idx, f ->
                    runCatching {
                        val value = f.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                        f.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                        value
                    }.onFailure { err ->
                        System.err.println("OPEN0_WORKER_$idx FAILED: ${err.stackTraceToString()}")
                    }
                }
            val firstFailure = open0Outcomes.firstNotNullOfOrNull { it.exceptionOrNull() }
            if (firstFailure != null) throw firstFailure
            open0Outcomes.forEachIndexed { idx, result ->
                check(result.getOrThrow() == "mode-b-ok") { "open0 ADDFD read mismatch on worker $idx: $result" }
            }

            // Verify O_NOFOLLOW regular-file read succeeds cleanly through ADDFD_SEND.
            val nofollowFuture =
                runtime.submit(
                    domain,
                    CanonicalCorridorWorkload.EnrolledOperation(
                        CanonicalCorridorWorkload.Request(CanonicalCorridorWorkload.Mode.OPEN0_NOFOLLOW_ALLOWED, appDir, outsideFile),
                        null,
                    ),
                )
            val nofollowOutcome = nofollowFuture.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
            check(nofollowOutcome == "mode-b-ok") { "open0 O_NOFOLLOW ADDFD read mismatch: $nofollowOutcome" }
            nofollowFuture.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            println("MODE_B_NOFOLLOW_OK")

            for (deniedMode in listOf(
                CanonicalCorridorWorkload.Mode.OPENAT0_DFD_DENIED,
                CanonicalCorridorWorkload.Mode.UNENROLLED_DENIED,
                CanonicalCorridorWorkload.Mode.OUTSIDE_DENIED,
                CanonicalCorridorWorkload.Mode.SYMLINK_DENIED,
                CanonicalCorridorWorkload.Mode.SYMLINK_NOFOLLOW_DENIED,
            )) {
                val f =
                    runtime.submit(
                        domain,
                        CanonicalCorridorWorkload.EnrolledOperation(
                            CanonicalCorridorWorkload.Request(deniedMode, appDir, outsideFile),
                            null,
                        ),
                    )
                val outcome = f.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                check(outcome == "DENIED_IO") { "Live Corridor failed to deny $deniedMode: $outcome" }
                f.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            }

            val drain = runtime.drain(timeout)
            check(drain is DrainReport.Complete) { "Live Corridor drain incomplete: $drain" }
            val retired = owner.retire(timeout)
            check(retired is ManagedRuntimeAcquisitionStatus.Complete) { "Live Corridor owner.retire incomplete: $retired" }
            retiredCleanly = true
        } finally {
            if (!retiredCleanly) {
                runCatching { runtime.drain(Duration.ofSeconds(5)) }
                runCatching { owner.retire(Duration.ofSeconds(5)) }
            }
        }
        println("MODE_B_CONFINED_ADDFD_OK")
        println("MODE_B_CONFINED_OK")
    }

    internal fun assertUntrustedBoundariesBlocked() {
        try {
            Linker.nativeLinker().downcallHandle(FunctionDescriptor.ofVoid())
            throw AssertionError("untrusted -cp code must not obtain FFM downcallHandle")
        } catch (_: IllegalCallerException) {
            // Expected under --enable-native-access=io.mazewall.platform --illegal-native-access=deny
        }
        val appModule = LiveCorridorConfinedChild::class.java.module
        val platformModule = io.mazewall.platform.syscall.Arch::class.java.module
        check(!platformModule.isExported("io.mazewall.ffi.internal", appModule)) {
            "untrusted -cp code must not access io.mazewall.ffi.internal (exported)"
        }
        check(!platformModule.isOpen("io.mazewall.ffi.internal", appModule)) {
            "untrusted -cp code must not access io.mazewall.ffi.internal (opened)"
        }
    }
}
