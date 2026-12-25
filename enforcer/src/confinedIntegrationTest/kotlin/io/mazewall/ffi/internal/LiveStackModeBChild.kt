package io.mazewall.ffi.internal

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import io.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import io.mazewall.ffi.enforcer.internal.prepareOwnedStackScoping
import io.mazewall.platform.engine.LiveSetup
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.Optional
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Target child process for real-kernel Mode B Manifest v2 + ADDFD_SEND verification inside confined-helper-kernel. */
object LiveStackModeBChild {
    @JvmStatic
    fun main(args: Array<String>) {
        check(args.size == 3) { "expected <agentPath> <appDir> <outsideFile>" }
        val agent = Path.of(args[0]).toRealPath()
        val appDir = Path.of(args[1]).toRealPath()
        val outsideFile = Path.of(args[2]).toRealPath()
        val allowedFile = appDir.resolve("allowed.txt").toRealPath()
        val classpath = System.getProperty("java.class.path").split(File.pathSeparator).map { Path.of(it).toRealPath() }

        // Warm both open0 and openat0 routes before checking the bound native deployment.
        check(Files.readString(allowedFile) == "mode-b-ok") { "unexpected sample content" }
        Files.newDirectoryStream(appDir).use { stream ->
            val secure = checkNotNull(stream as? java.nio.file.SecureDirectoryStream<Path>) { "Expected SecureDirectoryStream on Linux" }
            secure.newByteChannel(allowedFile.fileName, setOf(java.nio.file.StandardOpenOption.READ)).use { }
        }

        val supportPaths = collectSupportPaths(agent, classpath)
        val reviewedSupport = supportPaths.map { ReviewedHelperSupport(it, sha256(it)) }

        val artifacts =
            listOf(
                LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "0".repeat(64), "00", "confined-e2e"),
                LiveStackBootstrap.ArtifactIdentity("enforcer", classpath[1].toString(), "0".repeat(64), "sha256:${"0".repeat(64)}", "confined-e2e"),
            )
        val identity =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "confined-e2e",
                artifacts,
                emptyList(),
                emptyList(),
                "helper",
                listOf(
                    LiveStackBootstrap.BindingTarget(1, "libnio", 1L),
                    LiveStackBootstrap.BindingTarget(2, "libnio", 2L),
                ),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        val handle = LiveDeploymentHandles.of(identity)
        val timeout = Duration.ofSeconds(15)
        val owner = newCheckedRuntimeOwner(agent, handle, TrustedHelperSupport.reviewed(reviewedSupport, HelperSupportLifetime.NoWriters))
        val runtime = owner.start(timeout, timeout)
        var retiredCleanly = false
        try {
            val opClass = LiveStackModeBProbeDriver.EnrolledOperation::class.java
            val opJar = Path
                .of(
                    opClass.protectionDomain.codeSource.location
                        .toURI(),
                ).toRealPath()
            val policyBuilder = WorkerPolicyBuilder
                .denyList(RuntimeProfile.HOTSPOT_JIT)
                .allowFsRead(appDir)
                .allowFsRead(opJar)
            supportPaths.forEach { policyBuilder.allowFsRead(it) }
            val policy = policyBuilder.build()
            val resources = PreparedOperationResources.resolve(RuntimeProfile.HOTSPOT_JIT, policy, opClass, emptySet())
            val binding =
                OperationBinding(
                    "mode-b-confined",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "call()Ljava/lang/Object;"),
                )
            val doc = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, policy), emptySet(), emptyMap())
            val reviewed = ReviewedOperationArtifact.load(doc.toJson(), TrustedPolicyReview("confined-e2e", doc.sha256(), emptySet()), binding)
            val enrollment = LiveStackModeBProbeDriver.buildEnrollment()
            val limits = DomainLimits(4, 8)
            val prepared =
                when (val res = prepareOwnedStackScoping(runtime, reviewed, limits, resources, agent, handle, enrollment.owners, enrollment.methods, enrollment.corridors)) {
                    is LiveSetup.Ready -> res.value
                    is LiveSetup.Refused -> error("Mode B prepareOwnedStackScoping refused: ${res.failure}")
                }

            val domain = runtime.prepare(policy, limits, prepared)
            val barrier = CountDownLatch(4)
            val open0Futures =
                (0 until 4).map {
                    runtime.submit(
                        domain,
                        LiveStackModeBProbeDriver.EnrolledOperation(
                            LiveStackModeBProbeDriver.Request(LiveStackModeBProbeDriver.Mode.OPEN0_ALLOWED, appDir, outsideFile),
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

            for (deniedMode in listOf(
                LiveStackModeBProbeDriver.Mode.OPENAT0_DFD_DENIED,
                LiveStackModeBProbeDriver.Mode.UNENROLLED_DENIED,
                LiveStackModeBProbeDriver.Mode.OUTSIDE_DENIED,
                LiveStackModeBProbeDriver.Mode.SYMLINK_DENIED,
            )) {
                val f =
                    runtime.submit(
                        domain,
                        LiveStackModeBProbeDriver.EnrolledOperation(
                            LiveStackModeBProbeDriver.Request(deniedMode, appDir, outsideFile),
                            null,
                        ),
                    )
                val outcome = f.result().toCompletableFuture().get(10, TimeUnit.SECONDS)
                check(outcome == "DENIED_IO") { "Mode B failed to deny $deniedMode: $outcome" }
                f.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
            }

            val drain = runtime.drain(timeout)
            check(drain is DrainReport.Complete) { "Mode B drain incomplete: $drain" }
            val retired = owner.retire(timeout)
            check(retired is ManagedRuntimeAcquisitionStatus.Complete) { "Mode B owner.retire incomplete: $retired" }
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

    private fun collectSupportPaths(
        agent: Path,
        classpath: List<Path>,
    ): List<Path> {
        // Warm native libraries mapped by SocketHelperMain so /proc/self/maps captures the full runtime closure.
        io.mazewall.platform.engine.LinuxNative
            .snapshot()
        ProcessHandle.current().pid()
        java.lang.management.ManagementFactory
            .getRuntimeMXBean()
            .inputArguments
        java.nio.channels.SocketChannel
            .open(java.net.StandardProtocolFamily.UNIX)
            .close()
        io.mazewall.enforcer.api.InstallationEnvironment
            .capture()
        val mapped =
            Files.readAllLines(Path.of("/proc/self/maps")).mapNotNull { row ->
                val fields = row.split(Regex(" +"), limit = 6)
                fields
                    .getOrNull(5)
                    ?.takeIf { it.startsWith('/') && !it.endsWith(" (deleted)") && (fields[1].endsWith('p') || (fields[1][1] != 'w' && fields[1].endsWith('s'))) }
                    ?.let(Path::of)
                    ?.takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        val cdsArchives =
            listOf("lib/server/classes.jsa", "lib/server/classes_nocoops.jsa").mapNotNull { rel ->
                Path
                    .of(System.getProperty("java.home"), rel)
                    .takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        return (classpath + mapped + cdsArchives + listOf(Path.of(System.getProperty("java.home"), "lib/modules").toRealPath()))
            .filter { it != agent }
            .distinct()
            .also { check(it.size in 1..64) { "unexpected helper support count: ${it.size}" } }
    }

    private fun sha256(path: Path): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))
}
