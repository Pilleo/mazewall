@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package com.example.mazewall.confined

import com.example.mazewall.conformance.CanonicalCorridorWorkload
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
import java.io.ByteArrayOutputStream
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
        check(dev.mazewall.enforcer.api.ProcessLockdown::class.java.module.name == "dev.mazewall.enforcer") { "enforcer must run in dev.mazewall.enforcer module" }
        check(
            dev.mazewall.platform.syscall.Arch::class.java.module.name == "dev.mazewall.platform",
        ) { "platform must run in dev.mazewall.platform module" }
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
            // Expected under --enable-native-access=dev.mazewall.platform --illegal-native-access=deny
        }
        val appModule = LiveCorridorConfinedChild::class.java.module
        val platformModule = dev.mazewall.platform.syscall.Arch::class.java.module
        check(!platformModule.isExported("dev.mazewall.ffi.internal", appModule)) {
            "untrusted -cp code must not access dev.mazewall.ffi.internal (exported)"
        }
        check(!platformModule.isOpen("dev.mazewall.ffi.internal", appModule)) {
            "untrusted -cp code must not access dev.mazewall.ffi.internal (opened)"
        }
    }
}

/** Target child process verifying full file-open parity (FIS, FOS, RAF, NIO write) across readRoot and writeRoot. */
object LiveCorridorWriteParityChild {
    private const val NON_BMP_FILE_NAME = "nonbmp-\uD83D\uDD12.txt"
    private const val NON_BMP_NIO_FILE_NAME = "nonbmp-nio-\uD83D\uDD12.txt"
    private const val CONCURRENT_WORKERS = 4
    private const val CONCURRENT_ROUNDS = 4

    enum class Mode {
        FIS_READ_OK,
        RAF_READ_OK,
        NIO_WRITE_OK,
        FOS_WRITE_OK,
        RAF_WRITE_OK,
        FOS_APPEND_OK,
        RAF_RWS_OK,
        RAF_RWD_OK,
        NON_BMP_READ_WRITE_OK,
        CONCURRENT_WRITE_STRESS,
        READ_CORRIDOR_SEED_OK,
        READ_CORRIDOR_WRITE_DENIED,
        NON_BMP_FIS_UPCALL_DENIED,
        UNENROLLED_WRITE_DENIED,
        OUTSIDE_WRITE_DENIED,
        SYMLINK_WRITE_DENIED,
    }

    class ParityOperation(
        private val mode: Mode,
        private val readRoot: Path,
        private val writeRoot: Path,
        private val outsideFile: Path,
        private val workerId: Int = 0,
        private val round: Int = 0,
        private val barrier: CountDownLatch? = null,
    ) : Callable<String> {
        override fun call(): String =
            when (mode) {
                Mode.FIS_READ_OK -> readWithFis(readRoot.resolve("allowed.txt"))
                Mode.RAF_READ_OK -> readWithRaf(readRoot.resolve("allowed.txt"))
                Mode.NIO_WRITE_OK -> writeWithNio(writeRoot.resolve("nio.txt"), "nio-ok")
                Mode.FOS_WRITE_OK -> writeWithFos(writeRoot.resolve("fos.txt"), "fos-ok")
                Mode.RAF_WRITE_OK -> writeWithRaf(writeRoot.resolve("raf.txt"), "raf-ok")
                Mode.FOS_APPEND_OK -> {
                    val target = writeRoot.resolve("fos-append.txt")
                    appendWithFos(target, "first:")
                    appendWithFos(target, "second")
                }
                Mode.RAF_RWS_OK -> writeWithRafSync(writeRoot.resolve("raf-rws.txt"), "rws-ok")
                Mode.RAF_RWD_OK -> writeWithRafDsync(writeRoot.resolve("raf-rwd.txt"), "rwd-ok")
                Mode.NON_BMP_READ_WRITE_OK -> {
                    val src = readRoot.resolve(NON_BMP_FILE_NAME)
                    check(readOnlyOpenForWrite(src, write = false) == "nonbmp-ok") { "NIO non-BMP read mismatch" }
                    writeWithNio(writeRoot.resolve(NON_BMP_NIO_FILE_NAME), "nonbmp-nio-ok")
                }
                Mode.CONCURRENT_WRITE_STRESS -> {
                    barrier?.let {
                        it.countDown()
                        check(it.await(10, TimeUnit.SECONDS)) { "concurrent write barrier timed out" }
                    }
                    val tag = "w$workerId-r$round"
                    appendWithFos(writeRoot.resolve("concurrent-append.txt"), "$tag\n")
                    writeWithRafSync(writeRoot.resolve("concurrent-rws-$tag.txt"), "rws-$tag")
                    writeWithRafDsync(writeRoot.resolve("concurrent-rwd-$tag.txt"), "rwd-$tag")
                    writeWithNio(writeRoot.resolve("concurrent-nio-$tag.txt"), "nio-$tag")
                }
                Mode.READ_CORRIDOR_SEED_OK -> readOnlyOpenForWrite(readRoot.resolve("allowed.txt"), write = false)
                Mode.READ_CORRIDOR_WRITE_DENIED ->
                    try {
                        readOnlyOpenForWrite(writeRoot.resolve("bad-read-write.txt"), write = true)
                    } catch (_: IOException) {
                        "DENIED_IO"
                    } catch (_: SecurityException) {
                        "DENIED_IO"
                    }
                Mode.NON_BMP_FIS_UPCALL_DENIED ->
                    try {
                        readWithFis(readRoot.resolve(NON_BMP_FILE_NAME))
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

        private fun appendWithFos(
            path: Path,
            content: String,
        ): String {
            FileOutputStream(path.toFile(), true).use { output ->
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

        private fun writeWithRafSync(
            path: Path,
            content: String,
        ): String {
            RandomAccessFile(path.toFile(), "rws").use { raf ->
                raf.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "WRITE_OK"
        }

        private fun writeWithRafDsync(
            path: Path,
            content: String,
        ): String {
            RandomAccessFile(path.toFile(), "rwd").use { raf ->
                raf.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "WRITE_OK"
        }

        private fun readOnlyOpenForWrite(
            path: Path,
            write: Boolean,
        ): String {
            if (!write) {
                FileChannel.open(path, StandardOpenOption.READ).use { ch ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteBuffer.allocate(256)
                    while (ch.read(buf) >= 0) {
                        buf.flip()
                        val chunk = ByteArray(buf.remaining())
                        buf.get(chunk)
                        out.write(chunk)
                        buf.clear()
                    }
                    return out.toString(StandardCharsets.UTF_8)
                }
            }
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
        if (args.size == 3 && args[0] == "--seed-only") {
            val readRoot = Path.of(args[1]).toRealPath()
            val writeRoot = Path.of(args[2]).toRealPath()
            val unusedOutside = writeRoot.resolve("unused-outside.txt")
            for (mode in listOf(
                Mode.FIS_READ_OK,
                Mode.RAF_READ_OK,
                Mode.READ_CORRIDOR_SEED_OK,
                Mode.NIO_WRITE_OK,
                Mode.FOS_WRITE_OK,
                Mode.RAF_WRITE_OK,
                Mode.FOS_APPEND_OK,
                Mode.RAF_RWS_OK,
                Mode.RAF_RWD_OK,
            )) {
                (ParityOperation(mode, readRoot, writeRoot, unusedOutside) as Callable<*>).call()
            }
            println("MODE_B_PARITY_SEED_ONLY_OK")
            return
        }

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
            val domain = owner.prepareDomain(runtime, policy, reviewed, DomainLimits(CONCURRENT_WORKERS, 16), resources, reviewedPlan)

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
            check(runMode(Mode.FOS_APPEND_OK) == "WRITE_OK") { "FOS append failed" }
            check(runMode(Mode.RAF_RWS_OK) == "WRITE_OK") { "RAF rws write failed" }
            check(runMode(Mode.RAF_RWD_OK) == "WRITE_OK") { "RAF rwd write failed" }
            check(runMode(Mode.NON_BMP_READ_WRITE_OK) == "WRITE_OK") { "Non-BMP read/write failed" }
            println("MODE_B_PARITY_POSITIVE_OK")

            for (round in 0 until CONCURRENT_ROUNDS) {
                val barrier = CountDownLatch(CONCURRENT_WORKERS)
                val futures =
                    (0 until CONCURRENT_WORKERS).map { workerId ->
                        runtime.submit(
                            domain,
                            ParityOperation(
                                Mode.CONCURRENT_WRITE_STRESS,
                                readRoot,
                                writeRoot,
                                outsideFile,
                                workerId = workerId,
                                round = round,
                                barrier = barrier,
                            ),
                        )
                    }
                futures.forEachIndexed { workerId, future ->
                    val outcome = future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) as String
                    future.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                    check(outcome == "WRITE_OK") { "Concurrent write failed for w$workerId-r$round: $outcome" }
                }
            }
            println("MODE_B_PARITY_CONCURRENT_OK")

            for (denied in listOf(
                Mode.READ_CORRIDOR_WRITE_DENIED,
                Mode.NON_BMP_FIS_UPCALL_DENIED,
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
        verifyWrittenFiles(writeRoot, outsideFile)
        println("MODE_B_PARITY_FILES_VERIFIED_OK")
        println("MODE_B_PARITY_OK")
    }

    private fun verifyWrittenFiles(
        writeRoot: Path,
        outsideFile: Path,
    ) {
        check(Files.readString(writeRoot.resolve("nio.txt")) == "nio-ok") { "nio.txt mismatch" }
        check(Files.readString(writeRoot.resolve("fos.txt")) == "fos-ok") { "fos.txt mismatch" }
        check(Files.readString(writeRoot.resolve("raf.txt")) == "raf-ok") { "raf.txt mismatch" }
        check(Files.readString(writeRoot.resolve("fos-append.txt")) == "first:second") { "fos-append.txt mismatch" }
        check(Files.readString(writeRoot.resolve("raf-rws.txt")) == "rws-ok") { "raf-rws.txt mismatch" }
        check(Files.readString(writeRoot.resolve("raf-rwd.txt")) == "rwd-ok") { "raf-rwd.txt mismatch" }
        check(Files.readString(writeRoot.resolve(NON_BMP_NIO_FILE_NAME)) == "nonbmp-nio-ok") { "nonbmp nio mismatch" }
        val expectedLines =
            (0 until CONCURRENT_WORKERS)
                .flatMap { w -> (0 until CONCURRENT_ROUNDS).map { r -> "w$w-r$r" } }
                .sorted()
        val actualLines =
            Files
                .readAllLines(writeRoot.resolve("concurrent-append.txt"))
                .filter { it.isNotEmpty() }
                .sorted()
        check(actualLines == expectedLines) { "concurrent-append.txt mismatch: expected=$expectedLines actual=$actualLines" }
        for (w in 0 until CONCURRENT_WORKERS) {
            for (r in 0 until CONCURRENT_ROUNDS) {
                val tag = "w$w-r$r"
                check(Files.readString(writeRoot.resolve("concurrent-rws-$tag.txt")) == "rws-$tag") { "concurrent-rws-$tag.txt mismatch" }
                check(Files.readString(writeRoot.resolve("concurrent-rwd-$tag.txt")) == "rwd-$tag") { "concurrent-rwd-$tag.txt mismatch" }
                check(Files.readString(writeRoot.resolve("concurrent-nio-$tag.txt")) == "nio-$tag") { "concurrent-nio-$tag.txt mismatch" }
            }
        }
        check(Files.readString(outsideFile) == "forbidden") { "outside.txt was modified" }
        check(!Files.exists(writeRoot.resolve("bad-read-write.txt"))) { "bad-read-write.txt should not exist" }
        check(!Files.exists(writeRoot.resolve("unenrolled.txt"))) { "unenrolled.txt should not exist" }
    }
}

object LiveCorridorCapabilityScopeChild {
    enum class Mode {
        READ_TEMPLATE_OK,
        READ_SECRET_DENIED,
        READ_TEMPLATE_EVIL_DENIED,
        READ_TRAVERSAL_DENIED,
        READ_SUPPORT_JAR_DENIED,
        APPEND_LOG_OK,
        TRUNC_LOG_DENIED,
        APPEND_OUTSIDE_PREFIX_DENIED,
        CHANNEL_TRUNCATE_DENIED,
    }

    class ScopeOperation(
        private val mode: Mode,
        private val readRoot: Path,
        private val writeRoot: Path,
        private val supportJar: Path,
    ) : Callable<String> {
        override fun call(): String =
            when (mode) {
                Mode.READ_TEMPLATE_OK -> readTemplate(readRoot.resolve("templates/ok.txt"))
                Mode.READ_SECRET_DENIED -> expectDenied { readTemplate(readRoot.resolve("secrets/secret.txt")) }
                Mode.READ_TEMPLATE_EVIL_DENIED -> expectDenied { readTemplate(readRoot.resolve("templates-evil/x.txt")) }
                Mode.READ_TRAVERSAL_DENIED -> expectDenied { readTemplate(readRoot.resolve("templates/../secrets/secret.txt")) }
                Mode.READ_SUPPORT_JAR_DENIED -> expectDenied { readTemplate(supportJar) }
                Mode.APPEND_LOG_OK -> {
                    val target = writeRoot.resolve("logs/app.log")
                    appendLog(target, "a:")
                    appendLog(target, "b")
                }
                Mode.TRUNC_LOG_DENIED -> expectDenied { truncLog(writeRoot.resolve("logs/trunc.log"), "bad") }
                Mode.APPEND_OUTSIDE_PREFIX_DENIED -> expectDenied { appendLog(writeRoot.resolve("other/bad.log"), "bad") }
                Mode.CHANNEL_TRUNCATE_DENIED -> expectDenied { appendAndTruncate(writeRoot.resolve("logs/app.log")) }
            }

        private fun readTemplate(path: Path): String =
            FileInputStream(path.toFile()).use { input ->
                String(input.readAllBytes(), StandardCharsets.UTF_8)
            }

        private fun appendLog(
            path: Path,
            content: String,
        ): String {
            FileOutputStream(path.toFile(), true).use { output ->
                output.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "APPEND_OK"
        }

        private fun truncLog(
            path: Path,
            content: String,
        ): String {
            FileOutputStream(path.toFile(), false).use { output ->
                output.write(content.toByteArray(StandardCharsets.UTF_8))
            }
            return "UNEXPECTED_ALLOW"
        }

        private fun appendAndTruncate(path: Path): String {
            FileOutputStream(path.toFile(), true).use { output ->
                output.channel.truncate(0)
            }
            return "UNEXPECTED_ALLOW"
        }

        private fun expectDenied(block: () -> String): String =
            try {
                block()
            } catch (_: IOException) {
                "DENIED_IO"
            } catch (_: SecurityException) {
                "DENIED_IO"
            }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        check(args.size == 4) { "expected <agentPath> <readRoot> <writeRoot> <supportJar>" }
        val agent = Path.of(args[0]).toRealPath()
        val readRoot = Path.of(args[1]).toRealPath()
        val writeRoot = Path.of(args[2]).toRealPath()
        val supportJar = Path.of(args[3]).toRealPath()

        val supportPaths = LiveCorridorBootstrap.collectRuntimeSupportPaths(agent)
        val timeout = Duration.ofSeconds(15)
        val owner = LiveCorridorBootstrap.createProtectedOwner(supportPaths)
        val runtime = owner.start(timeout, timeout)
        var retiredCleanly = false
        try {
            val opClass = ScopeOperation::class.java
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
                    "mode-b-capability-scope",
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
                val future = runtime.submit(domain, ScopeOperation(mode, readRoot, writeRoot, supportJar))
                val value = future.result().toCompletableFuture().get(10, TimeUnit.SECONDS) as String
                future.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
                return value
            }

            check(runMode(Mode.READ_TEMPLATE_OK) == "tpl-ok") { "prefixed template read failed" }
            check(runMode(Mode.APPEND_LOG_OK) == "APPEND_OK") { "prefixed append log failed" }
            println("CAPABILITY_SCOPE_POSITIVE_OK")

            for (denied in listOf(
                Mode.READ_SECRET_DENIED,
                Mode.READ_TEMPLATE_EVIL_DENIED,
                Mode.READ_TRAVERSAL_DENIED,
                Mode.READ_SUPPORT_JAR_DENIED,
                Mode.TRUNC_LOG_DENIED,
                Mode.APPEND_OUTSIDE_PREFIX_DENIED,
                Mode.CHANNEL_TRUNCATE_DENIED,
            )) {
                val outcome = runMode(denied)
                check(outcome == "DENIED_IO") { "Expected denial for $denied but got $outcome" }
            }
            println("CAPABILITY_SCOPE_NEGATIVE_OK")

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
        check(Files.readString(writeRoot.resolve("logs/app.log")) == "a:b") { "logs/app.log content mismatch" }
        check(!Files.exists(writeRoot.resolve("logs/trunc.log"))) { "logs/trunc.log should not exist" }
        check(!Files.exists(writeRoot.resolve("other/bad.log"))) { "other/bad.log should not exist" }
        println("CAPABILITY_SCOPE_OK")
    }
}
