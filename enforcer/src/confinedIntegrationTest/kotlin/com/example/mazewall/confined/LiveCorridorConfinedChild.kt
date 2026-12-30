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
import io.mazewall.enforcer.api.execution.ManagedRuntimeAcquisitionStatus
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Target child process for real-kernel Live Corridor Manifest v2 + JPMS module-path + LiveCorridorPlan v1 verification. */
object LiveCorridorConfinedChild {
    @JvmStatic
    fun main(args: Array<String>) {
        check(args.size == 3) { "expected <agentPath> <appDir> <outsideFile>" }
        val agent = Path.of(args[0]).toRealPath()
        val appDir = Path.of(args[1]).toRealPath()
        val outsideFile = Path.of(args[2]).toRealPath()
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
            val reviewedPlan = LiveCorridorBootstrap.loadPinnedReviewedPlan(owner)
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

/** Target child process verifying full file-open parity (FIS, FOS, RAF, NIO write) across readRoot and writeRoot. */
object LiveCorridorWriteParityChild {
    enum class Mode {
        FIS_READ_OK,
        RAF_READ_OK,
        NIO_WRITE_OK,
        FOS_WRITE_OK,
        RAF_WRITE_OK,
        READ_CORRIDOR_WRITE_DENIED,
        UNENROLLED_WRITE_DENIED,
        OUTSIDE_WRITE_DENIED,
        SYMLINK_WRITE_DENIED,
    }

    class ParityOperation(
        private val mode: Mode,
        private val readRoot: Path,
        private val writeRoot: Path,
        private val outsideFile: Path,
    ) : Callable<String> {
        override fun call(): String =
            when (mode) {
                Mode.FIS_READ_OK -> readWithFis(readRoot.resolve("allowed.txt"))
                Mode.RAF_READ_OK -> readWithRaf(readRoot.resolve("allowed.txt"))
                Mode.NIO_WRITE_OK -> writeWithNio(writeRoot.resolve("nio.txt"), "nio-ok")
                Mode.FOS_WRITE_OK -> writeWithFos(writeRoot.resolve("fos.txt"), "fos-ok")
                Mode.RAF_WRITE_OK -> writeWithRaf(writeRoot.resolve("raf.txt"), "raf-ok")
                Mode.READ_CORRIDOR_WRITE_DENIED ->
                    try {
                        readOnlyOpenForWrite(writeRoot.resolve("bad-read-write.txt"))
                    } catch (_: IOException) {
                        "DENIED_IO"
                    } catch (_: SecurityException) {
                        "DENIED_IO"
                    }
                Mode.UNENROLLED_WRITE_DENIED ->
                    try {
                        unenrolledWrite(writeRoot.resolve("unenrolled.txt"))
                    } catch (_: IOException) {
                        "DENIED_IO"
                    } catch (_: SecurityException) {
                        "DENIED_IO"
                    }
                Mode.OUTSIDE_WRITE_DENIED ->
                    try {
                        writeWithNio(outsideFile, "escape")
                    } catch (_: IOException) {
                        "DENIED_IO"
                    } catch (_: SecurityException) {
                        "DENIED_IO"
                    }
                Mode.SYMLINK_WRITE_DENIED ->
                    try {
                        writeWithNio(writeRoot.resolve("escape.txt"), "escape")
                    } catch (_: IOException) {
                        "DENIED_IO"
                    } catch (_: SecurityException) {
                        "DENIED_IO"
                    }
            }

        private fun readWithFis(path: Path): String =
            FileInputStream(path.toFile()).use { input ->
                String(input.readAllBytes(), StandardCharsets.UTF_8)
            }

        private fun readWithRaf(path: Path): String =
            RandomAccessFile(path.toFile(), "r").use { raf ->
                val bytes = ByteArray(raf.length().toInt())
                raf.readFully(bytes)
                String(bytes, StandardCharsets.UTF_8)
            }

        private fun writeWithNio(
            path: Path,
            content: String,
        ): String {
            FileChannel
                .open(
                    path,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                ).use { ch ->
                    ch.write(ByteBuffer.wrap(content.toByteArray(StandardCharsets.UTF_8)))
                }
            return "WRITE_OK"
        }

        private fun writeWithFos(
            path: Path,
            content: String,
        ): String {
            FileOutputStream(path.toFile(), false).use { output ->
                output.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "WRITE_OK"
        }

        private fun writeWithRaf(
            path: Path,
            content: String,
        ): String {
            RandomAccessFile(path.toFile(), "rw").use { raf ->
                raf.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "WRITE_OK"
        }

        private fun readOnlyOpenForWrite(path: Path): String {
            FileChannel.open(path, StandardOpenOption.CREATE, StandardOpenOption.WRITE).use { }
            return "UNEXPECTED_ALLOW"
        }

        private fun unenrolledWrite(path: Path): String {
            Files.writeString(path, "unenrolled")
            return "UNEXPECTED_ALLOW"
        }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        check(args.size == 4) { "expected <agentPath> <readRoot> <writeRoot> <outsideFile>" }
        val agent = Path.of(args[0]).toRealPath()
        val readRoot = Path.of(args[1]).toRealPath()
        val writeRoot = Path.of(args[2]).toRealPath()
        val outsideFile = Path.of(args[3]).toRealPath()

        val supportPaths = LiveCorridorBootstrap.collectRuntimeSupportPaths(agent)
        val timeout = Duration.ofSeconds(15)
        val owner = LiveCorridorBootstrap.createProtectedOwner(supportPaths)
        val runtime = owner.start(timeout, timeout)
        var retiredCleanly = false
        try {
            val opClass = ParityOperation::class.java
            val opJar =
                Path
                    .of(
                        opClass.protectionDomain.codeSource.location
                            .toURI(),
                    ).toRealPath()
            val policyBuilder =
                WorkerPolicyBuilder
                    .denyList()
                    .allowFsRead(readRoot)
                    .allowFsWrite(writeRoot)
                    .allowFsRead(opJar)
            supportPaths.forEach { policyBuilder.allowFsRead(it) }
            val policy = policyBuilder.build()
            val resources = PreparedOperationResources.resolve(policy, opClass, emptySet())
            val binding =
                OperationBinding(
                    "mode-b-write-parity",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "call()Ljava/lang/Object;"),
                )
            val doc = OperationPolicyDocument(binding, CanonicalPolicyArtifact.worker(policy), emptySet(), emptyMap())
            val reviewed = ReviewedOperationArtifact.load(doc.toJson(), TrustedPolicyReview("confined-e2e", doc.sha256(), emptySet()), binding)
            val reviewedPlan = LiveCorridorBootstrap.loadPinnedReviewedPlan(owner)
            val domain = owner.prepareDomain(runtime, policy, reviewed, DomainLimits(2, 8), resources, reviewedPlan)

            fun runMode(mode: Mode): String {
                val future = runtime.submit(domain, ParityOperation(mode, readRoot, writeRoot, outsideFile))
                val value = future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) as String
                future.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                return value
            }

            check(runMode(Mode.FIS_READ_OK) == "mode-b-ok") { "FIS read failed" }
            check(runMode(Mode.RAF_READ_OK) == "mode-b-ok") { "RAF read failed" }
            check(runMode(Mode.NIO_WRITE_OK) == "WRITE_OK") { "NIO write failed" }
            check(runMode(Mode.FOS_WRITE_OK) == "WRITE_OK") { "FOS write failed" }
            check(runMode(Mode.RAF_WRITE_OK) == "WRITE_OK") { "RAF write failed" }
            println("MODE_B_PARITY_POSITIVE_OK")

            for (denied in listOf(
                Mode.READ_CORRIDOR_WRITE_DENIED,
                Mode.UNENROLLED_WRITE_DENIED,
                Mode.OUTSIDE_WRITE_DENIED,
                Mode.SYMLINK_WRITE_DENIED,
            )) {
                val outcome = runMode(denied)
                check(outcome == "DENIED_IO") { "Expected denial for $denied but got $outcome" }
            }
            println("MODE_B_PARITY_NEGATIVE_OK")

            val drain = runtime.drain(timeout)
            check(drain is DrainReport.Complete) { "drain incomplete: $drain" }
            val retired = owner.retire(timeout)
            check(retired is ManagedRuntimeAcquisitionStatus.Complete) { "retire incomplete: $retired" }
            retiredCleanly = true
        } finally {
            if (!retiredCleanly) {
                try {
                    runtime.drain(Duration.ofSeconds(5))
                } finally {
                    owner.retire(Duration.ofSeconds(5))
                }
            }
        }
        println("MODE_B_PARITY_OK")
    }
}
