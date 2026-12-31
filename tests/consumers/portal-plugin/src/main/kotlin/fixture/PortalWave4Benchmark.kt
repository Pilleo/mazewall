@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package fixture

import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalRecyclePolicy
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.Portals
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalFrame
import dev.mazewall.portal.spi.PortalKind
import dev.mazewall.portal.spi.schema.PortalWireSchema
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.portal.wire.PortalMethod
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Arrays
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.math.ceil

private const val READY_SENTINEL = "MAZEWALL_PORTAL_WORKER_READY"
private const val BLOB_WARMUP = 50
private const val BLOB_SAMPLES = 500
private const val MUX_THREADS = 4
private const val MUX_CALLS_PER_THREAD = 125
private const val ONESHOT_WARMUP = 2
private const val ONESHOT_SAMPLES = 10
private const val LEYDEN_SAMPLES = 8
private const val NATIVE_COLD_SAMPLES = 15
private const val NATIVE_WARMUP = 100
private const val NATIVE_SAMPLES = 1_000

private data class Wave4Row(
    val benchmark: String,
    val mode: String,
    val payloadBytes: Int,
    val samples: Int,
    val p50Us: Double?,
    val p95Us: Double?,
    val p99Us: Double?,
    val coldStartP50Ms: Double?,
    val coldStartP95Ms: Double?,
    val workerPssKib: Long?,
    val workerRssKib: Long?,
    val status: String,
) {
    fun csv(): String =
        listOf(
            benchmark,
            mode,
            payloadBytes.toString(),
            samples.toString(),
            fmt(p50Us),
            fmt(p95Us),
            fmt(p99Us),
            fmt(coldStartP50Ms),
            fmt(coldStartP95Ms),
            workerPssKib?.toString().orEmpty(),
            workerRssKib?.toString().orEmpty(),
            status,
        ).joinToString(",")

    private fun fmt(v: Double?): String = if (v == null) "" else String.format(Locale.ROOT, "%.2f", v)
}

fun main(args: Array<String>) {
    require(args.size >= 2) { "Usage: PortalWave4BenchmarkKt <evidenceDir> <version> [nativeWorkerBinary] [pthreadEntryC]" }
    val evidenceDir = Path.of(args[0]).toAbsolutePath().normalize()
    val version = args[1]
    val nativeBinaryArg = args.getOrNull(2)?.takeIf { it.isNotBlank() }?.let { Path.of(it).toAbsolutePath().normalize() }
    val pthreadEntryArg = args.getOrNull(3)?.takeIf { it.isNotBlank() }?.let { Path.of(it).toAbsolutePath().normalize() }
    val nativeBinaryPresent = nativeBinaryArg != null && Files.isExecutable(nativeBinaryArg)
    val outputDir = Files.createDirectories(evidenceDir.resolve("wave4"))
    val workDir = Files.createTempDirectory(outputDir, "work-")
    Files.setPosixFilePermissions(workDir, PosixFilePermissions.fromString("rwx------"))

    val rows = mutableListOf<Wave4Row>()
    val retiredPids = mutableSetOf<Long>()

    val (contractJar, implJar) = compileBlobDigestJars(workDir)
    val portalBlobIface = Class.forName("fixture.bench.BlobDigest", true, makeLoader(contractJar))

    rows += runBlobAndMuxBenchmarks(contractJar, implJar, portalBlobIface, retiredPids)
    rows += runOneShotBenchmarks(contractJar, implJar, portalBlobIface, retiredPids)
    rows += runLeydenAotBenchmarks(outputDir, workDir, retiredPids)
    rows +=
        if (nativeBinaryArg != null && Files.isExecutable(nativeBinaryArg)) {
            runNativeWorkerBenchmarks(workDir, nativeBinaryArg, retiredPids)
        } else {
            listOf(
                Wave4Row("native_worker", "persistent", 64, 0, null, null, null, null, null, null, null, "skipped_no_native_binary"),
                Wave4Row("native_worker", "isolate_per_call", 64, 0, null, null, null, null, null, null, null, "skipped_no_native_binary"),
            )
        }
    rows += runPathANativeIsolateBenchmarks(outputDir, workDir, portalBlobIface, pthreadEntryArg, retiredPids)

    val allRetired = retiredPids.all { pid -> ProcessHandle.of(pid).map { !it.isAlive }.orElse(true) }
    val csvLines = buildList {
        add("benchmark,mode,payload_bytes,samples,p50_us,p95_us,p99_us,cold_start_p50_ms,cold_start_p95_ms,worker_pss_kib,worker_rss_kib,status")
        rows.forEach { add(it.csv()) }
    }
    Files.write(outputDir.resolve("wave4-summary.csv"), csvLines)
    Files.writeString(
        outputDir.resolve("environment.txt"),
        listOf(
            "artifactVersion=$version",
            "osName=${System.getProperty("os.name")}",
            "kernel=${System.getProperty("os.version")}",
            "arch=${System.getProperty("os.arch")}",
            "javaVersion=${System.getProperty("java.version")}",
            "vmVersion=${System.getProperty("java.vm.version")}",
            "availableProcessors=${Runtime.getRuntime().availableProcessors()}",
            "cpuModel=${readCpuModel()}",
            "nativeBinaryPresent=$nativeBinaryPresent",
            "nativeBinary=${nativeBinaryArg ?: ""}",
            "trackedWorkerPids=${retiredPids.size}",
            "allChildrenRetired=$allRetired",
            "",
        ).joinToString("\n"),
    )
    check(allRetired) { "Not all benchmark child processes retired cleanly: $retiredPids" }
    println("PORTAL_WAVE4_BENCHMARK_OK $outputDir")
}

private fun makeLoader(contractJar: Path): ClassLoader =
    java.net.URLClassLoader(arrayOf(contractJar.toUri().toURL()), PortalBlob::class.java.classLoader)

private fun compileBlobDigestJars(workDir: Path): Pair<Path, Path> {
    val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
    val contractSrc = Files.createDirectories(workDir.resolve("src-contract/fixture/bench"))
    val implSrc = Files.createDirectories(workDir.resolve("src-impl/fixture/bench"))
    val contractClasses = Files.createDirectories(workDir.resolve("cls-contract"))
    val implClasses = Files.createDirectories(workDir.resolve("cls-impl"))

    val ifaceFile = contractSrc.resolve("BlobDigest.java")
    Files.writeString(
        ifaceFile,
        """
        package fixture.bench;
        import dev.mazewall.portal.PortalBlob;
        public interface BlobDigest {
            byte[] sha256Bytes(byte[] data);
            byte[] sha256Blob(PortalBlob blob);
        }
        """.trimIndent(),
    )
    val implFile = implSrc.resolve("BlobDigestImpl.java")
    Files.writeString(
        implFile,
        """
        package fixture.bench;
        import dev.mazewall.portal.PortalBlob;
        import java.nio.ByteBuffer;
        import java.security.MessageDigest;
        import java.security.NoSuchAlgorithmException;
        public final class BlobDigestImpl implements BlobDigest {
            @Override
            public byte[] sha256Bytes(byte[] data) {
                return sha256().digest(data);
            }
            @Override
            public byte[] sha256Blob(PortalBlob blob) {
                MessageDigest md = sha256();
                ByteBuffer buf = blob.asReadOnlyByteBuffer();
                md.update(buf);
                return md.digest();
            }
            private static MessageDigest sha256() {
                try {
                    return MessageDigest.getInstance("SHA-256");
                } catch (NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
        """.trimIndent(),
    )
    val runtimeCp = System.getProperty("java.class.path")
    val r1 = compiler.run(null, null, null, "-parameters", "-cp", runtimeCp, "-d", contractClasses.toString(), ifaceFile.toString())
    check(r1 == 0) { "Failed to compile BlobDigest.java" }
    val r2 = compiler.run(
        null,
        null,
        null,
        "-parameters",
        "-cp",
        "$runtimeCp${File.pathSeparator}$contractClasses",
        "-d",
        implClasses.toString(),
        implFile.toString(),
    )
    check(r2 == 0) { "Failed to compile BlobDigestImpl.java" }
    return jarDir(contractClasses, workDir.resolve("blob-contract.jar")) to
        jarDir(implClasses, workDir.resolve("blob-impl.jar"))
}

private fun jarDir(
    dir: Path,
    outJar: Path,
): Path {
    JarOutputStream(Files.newOutputStream(outJar)).use { jar ->
        Files.walk(dir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.sorted().forEach { file ->
                val rel = dir.relativize(file).toString().replace(File.separatorChar, '/')
                jar.putNextEntry(JarEntry(rel))
                jar.write(Files.readAllBytes(file))
                jar.closeEntry()
            }
        }
    }
    Files.setPosixFilePermissions(outJar, PosixFilePermissions.fromString("rw-r--r--"))
    return outJar
}

private fun runBlobAndMuxBenchmarks(
    contractJar: Path,
    implJar: Path,
    iface: Class<*>,
    retiredPids: MutableSet<Long>,
): List<Wave4Row> {
    val rows = mutableListOf<Wave4Row>()
    val runtimeCp = requiredRuntimeModuleJars()
    val shaMethodBytes = iface.getMethod("sha256Bytes", ByteArray::class.java)
    val shaMethodBlob = iface.getMethod("sha256Blob", PortalBlob::class.java)

    val config =
        PortalIsolateConfig(
            workerClasspath = runtimeCp + listOf(contractJar, implJar),
            workerProfile = PortalWorkerProfile(maxHeapBytes = 64L * 1024L * 1024L),
            limits = PortalRuntimeLimits(workers = 1, maxRequestBytes = 2 * 1024 * 1024),
        )
    Portals.isolate(iface, "fixture.bench.BlobDigestImpl", config).use { portal ->
        val pid = portal.warmUp().workerPids.single()
        retiredPids += pid
        val svc = portal.service
        for (size in listOf(65_536, 1_048_576)) {
            val payload = ByteArray(size) { (it % 251).toByte() }
            val expected = MessageDigest.getInstance("SHA-256").digest(payload)
            val byteSamples = LongArray(BLOB_SAMPLES)
            repeat(BLOB_WARMUP) { check(Arrays.equals(expected, shaMethodBytes.invoke(svc, payload) as ByteArray)) }
            for (i in 0 until BLOB_SAMPLES) {
                val start = System.nanoTime()
                val actual = shaMethodBytes.invoke(svc, payload) as ByteArray
                byteSamples[i] = System.nanoTime() - start
                check(Arrays.equals(expected, actual))
            }
            val blobSamples = LongArray(BLOB_SAMPLES)
            repeat(BLOB_WARMUP) {
                PortalBlob.fromBytes(payload).use { blob ->
                    check(Arrays.equals(expected, shaMethodBlob.invoke(svc, blob) as ByteArray))
                }
            }
            for (i in 0 until BLOB_SAMPLES) {
                val start = System.nanoTime()
                val actual = PortalBlob.fromBytes(payload).use { blob -> shaMethodBlob.invoke(svc, blob) as ByteArray }
                blobSamples[i] = System.nanoTime() - start
                check(Arrays.equals(expected, actual))
            }
            val pss = readPssKib(pid)
            val rss = readRssKib(pid)
            val blobMode = if (size <= PortalBlob.INLINE_THRESHOLD_BYTES) "inline" else "memfd"
            rows += latencyRow("portal_isolate_copy", "bytes", size, byteSamples, pss, rss)
            rows += latencyRow("portal_isolate_blob", blobMode, size, blobSamples, pss, rss)
        }
    }

    val muxConfig =
        PortalIsolateConfig(
            workerClasspath = runtimeCp + listOf(contractJar, implJar),
            workerProfile = PortalWorkerProfile(maxHeapBytes = 64L * 1024L * 1024L, maxConcurrencyPerWorker = MUX_THREADS),
            limits = PortalRuntimeLimits(workers = 1, maxAdmissions = 64),
        )
    Portals.isolate(iface, "fixture.bench.BlobDigestImpl", muxConfig).use { portal ->
        val pid = portal.warmUp().workerPids.single()
        retiredPids += pid
        val svc = portal.service
        val payload = ByteArray(4_096) { (it % 251).toByte() }
        val expected = MessageDigest.getInstance("SHA-256").digest(payload)
        repeat(20) { check(Arrays.equals(expected, shaMethodBytes.invoke(svc, payload) as ByteArray)) }
        val pool = Executors.newFixedThreadPool(MUX_THREADS)
        try {
            val futures =
                (0 until MUX_THREADS).map {
                    pool.submit<LongArray> {
                        val local = LongArray(MUX_CALLS_PER_THREAD)
                        for (i in 0 until MUX_CALLS_PER_THREAD) {
                            val start = System.nanoTime()
                            val actual = shaMethodBytes.invoke(svc, payload) as ByteArray
                            local[i] = System.nanoTime() - start
                            check(Arrays.equals(expected, actual))
                        }
                        local
                    }
                }
            val all = futures.flatMap { it.get(60, TimeUnit.SECONDS).toList() }.toLongArray()
            rows += latencyRow("portal_isolate_mux", "concurrency_4", 4_096, all, readPssKib(pid), readRssKib(pid))
        } finally {
            pool.shutdownNow()
        }
    }
    return rows
}

private fun runOneShotBenchmarks(
    contractJar: Path,
    implJar: Path,
    iface: Class<*>,
    retiredPids: MutableSet<Long>,
): List<Wave4Row> {
    val rows = mutableListOf<Wave4Row>()
    val runtimeCp = requiredRuntimeModuleJars()
    val shaMethodBytes = iface.getMethod("sha256Bytes", ByteArray::class.java)
    val payload = ByteArray(4_096) { (it % 251).toByte() }
    val expected = MessageDigest.getInstance("SHA-256").digest(payload)

    for ((mode, standby, settleMs) in listOf(
        Triple("oneshot_cold", 0, 0L),
        Triple("oneshot_standby2", 2, 2_000L),
    )) {
        val limits =
            PortalRuntimeLimits
                .builder()
                .workers(1)
                .recyclePolicy(PortalRecyclePolicy.OneShot)
                .standbyWorkers(standby)
                .build()
        val config =
            PortalIsolateConfig(
                workerClasspath = runtimeCp + listOf(contractJar, implJar),
                workerProfile = PortalWorkerProfile(maxHeapBytes = 64L * 1024L * 1024L),
                limits = limits,
            )
        Portals.isolate(iface, "fixture.bench.BlobDigestImpl", config).use { portal ->
            val initialPids = portal.warmUp().workerPids
            retiredPids += initialPids
            val pss = initialPids.firstOrNull()?.let(::readPssKib)
            val rss = initialPids.firstOrNull()?.let(::readRssKib)
            val svc = portal.service
            repeat(ONESHOT_WARMUP) {
                if (settleMs > 0L) Thread.sleep(settleMs)
                check(Arrays.equals(expected, shaMethodBytes.invoke(svc, payload) as ByteArray))
                retiredPids += portal.health().workerPids
            }
            val samples = LongArray(ONESHOT_SAMPLES)
            for (i in 0 until ONESHOT_SAMPLES) {
                if (settleMs > 0L) Thread.sleep(settleMs)
                val start = System.nanoTime()
                val actual = shaMethodBytes.invoke(svc, payload) as ByteArray
                samples[i] = System.nanoTime() - start
                check(Arrays.equals(expected, actual))
                retiredPids += portal.health().workerPids
            }
            rows += latencyRow("portal_oneshot", mode, 4_096, samples, pss, rss)
        }
    }
    return rows
}

private fun runLeydenAotBenchmarks(
    outputDir: Path,
    workDir: Path,
    retiredPids: MutableSet<Long>,
): List<Wave4Row> {
    val rows = mutableListOf<Wave4Row>()
    val baselineStarts = LongArray(LEYDEN_SAMPLES)
    var baselinePss: Long? = null
    var baselineRss: Long? = null
    for (i in 0 until LEYDEN_SAMPLES) {
        val cacheDir = workDir.resolve("leyden-base-$i")
        val cfg = JavaDigestConsumer.withGrants(workDir, cacheDir)
        val start = System.nanoTime()
        PortalRuntime.open(cfg).use { runtime ->
            val worker = JavaDigestConsumer.readyWorker(runtime)
            baselineStarts[i] = System.nanoTime() - start
            retiredPids += worker.pid()
            if (i == LEYDEN_SAMPLES - 1) {
                baselinePss = readPssKib(worker.pid())
                baselineRss = readRssKib(worker.pid())
            }
        }
    }
    rows += coldStartRow("leyden_aot", "baseline", LEYDEN_SAMPLES, baselineStarts, baselinePss, baselineRss)

    // Pre-materialize the exact worker cache once so Leyden training uses the identical
    // extracted --module-path JAR paths that PortalRuntime passes to worker launches.
    val sampleCache = workDir.resolve("leyden-aot-cache")
    val sampleCfg = JavaDigestConsumer.withGrants(workDir, sampleCache)
    var exactModulePath: String? = null
    PortalRuntime.open(sampleCfg).use { runtime ->
        val worker = JavaDigestConsumer.readyWorker(runtime)
        retiredPids += worker.pid()
        exactModulePath = readWorkerModulePathFromCmdline(worker.pid())
    }
    val trainingModulePath =
        exactModulePath ?: requiredRuntimeModuleJars().joinToString(File.pathSeparator) { it.toString() }
    val aotDir = Files.createDirectories(workDir.resolve("leyden-training"))
    Files.setPosixFilePermissions(aotDir, PosixFilePermissions.fromString("rwx------"))
    val aotFile = aotDir.resolve("worker.aot")
    val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
    val procs = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
    val trainCmd =
        listOf(
            javaBin,
            "-Xmx64m",
            "-XX:-UsePerfData",
            "-XX:-UseContainerSupport",
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-XX:ActiveProcessorCount=$procs",
            "-XX:AOTCacheOutput=$aotFile",
            "--module-path",
            trainingModulePath,
            "--enable-native-access=dev.mazewall.platform,dev.mazewall.enforcer",
            "-m",
            "dev.mazewall.portal.worker/dev.mazewall.portal.worker.PortalWorkerMain",
        )
    val trainPb = ProcessBuilder(trainCmd).redirectErrorStream(true)
    trainPb.environment().clear()
    val trainProc = trainPb.start()
    val trainOutput = trainProc.inputStream.bufferedReader().readText()
    val trainExit = trainProc.waitFor()
    Files.writeString(outputDir.resolve("leyden-train.log"), "exit=$trainExit\nmodulePath=$trainingModulePath\n$trainOutput")

    if (!Files.isRegularFile(aotFile) || Files.size(aotFile) == 0L) {
        rows += Wave4Row("leyden_aot", "tier_a_aot", 0, 0, null, null, null, null, null, null, null, "skipped_training_exit_$trainExit")
        return rows
    }

    // Place worker.aot + worker.aot.attest beside the bundle ZIP (artifactPath.parent),
    // never inside the extracted WorkerBundleIntegrity-verified cache directory.
    val artifact = sampleCfg.workerArtifacts.values.single()
    val bundleSha = artifact.sha256
    val vmVersion = System.getProperty("java.vm.version")

    val bundleParent = artifact.path.parent
    if (bundleParent == null) {
        rows += Wave4Row("leyden_aot", "tier_a_aot", 0, 0, null, null, null, null, null, null, null, "skipped_missing_bundle_dir")
        return rows
    }
    val targetAot = bundleParent.resolve("worker.aot")
    val attestFile = bundleParent.resolve("worker.aot.attest")
    Files.deleteIfExists(targetAot)
    Files.deleteIfExists(attestFile)
    Files.copy(aotFile, targetAot)
    Files.setPosixFilePermissions(targetAot, PosixFilePermissions.fromString("r--------"))
    val attrs = Files.readAttributes(targetAot, "unix:dev,ino")
    val dev = (attrs["dev"] as Number).toLong()
    val ino = (attrs["ino"] as Number).toLong()
    val aotSha = sha256(targetAot)
    Files.writeString(
        attestFile,
        "bundleSha256=${bundleSha.lowercase(Locale.ROOT)}\n" +
            "javaVmVersion=$vmVersion\n" +
            "stDev=$dev\n" +
            "stIno=$ino\n" +
            "aotSha256=$aotSha\n",
    )
    Files.setPosixFilePermissions(attestFile, PosixFilePermissions.fromString("r--------"))

    val aotStarts = LongArray(LEYDEN_SAMPLES)
    var aotPss: Long? = null
    var aotRss: Long? = null
    var verifiedFlagSeen = false
    try {
        for (i in 0 until LEYDEN_SAMPLES) {
            val cfg = JavaDigestConsumer.withGrants(workDir, sampleCache)
            val start = System.nanoTime()
            PortalRuntime.open(cfg).use { runtime ->
                val worker = JavaDigestConsumer.readyWorker(runtime)
                aotStarts[i] = System.nanoTime() - start
                retiredPids += worker.pid()
                if (i == 0) {
                    val cmdline = runCatching { Files.readString(Path.of("/proc/${worker.pid()}/cmdline")) }.getOrDefault("")
                    verifiedFlagSeen = cmdline.contains("-XX:AOTCache=")
                }
                if (i == LEYDEN_SAMPLES - 1) {
                    aotPss = readPssKib(worker.pid())
                    aotRss = readRssKib(worker.pid())
                }
            }
        }
    } finally {
        runCatching { Files.deleteIfExists(attestFile) }
        runCatching { Files.deleteIfExists(targetAot) }
    }
    val status = if (verifiedFlagSeen) "ok" else "skipped_flag_not_observed"
    rows += coldStartRow("leyden_aot", "tier_a_aot", LEYDEN_SAMPLES, aotStarts, aotPss, aotRss, status)
    return rows
}

private fun readWorkerModulePathFromCmdline(pid: Long): String? =
    runCatching {
        val raw = Files.readAllBytes(Path.of("/proc/$pid/cmdline"))
        val parts = String(raw, Charsets.UTF_8).split('\u0000')
        val idx = parts.indexOf("--module-path")
        if (idx >= 0 && idx + 1 < parts.size) parts[idx + 1].takeIf { it.isNotBlank() } else null
    }.getOrNull()

private fun runPathANativeIsolateBenchmarks(
    outputDir: Path,
    workDir: Path,
    iface: Class<*>,
    pthreadEntryArg: Path?,
    retiredPids: MutableSet<Long>,
): List<Wave4Row> {
    val nativeImageBin = findGraalNativeImageExecutable()
    val gccBin = findExecutableOnPath("gcc")
    val pthreadSource = pthreadEntryArg?.takeIf { Files.isRegularFile(it) }
    if (nativeImageBin == null || gccBin == null || pthreadSource == null) {
        return listOf(
            Wave4Row("portal_isolate_native", "path_a_sha256", 64, 0, null, null, null, null, null, null, null, "skipped_no_native_toolchain"),
            Wave4Row("portal_isolate_native", "path_a_sha256", 4_096, 0, null, null, null, null, null, null, null, "skipped_no_native_toolchain"),
        )
    }

    val binary = buildPathABlobDigestBinary(outputDir, workDir, iface, nativeImageBin, gccBin, pthreadSource)
    val digestHex = sha256(binary)
    val shaMethodBytes = iface.getMethod("sha256Bytes", ByteArray::class.java)
    val config =
        PortalIsolateConfig
            .builder()
            .limits(PortalRuntimeLimits(workers = 1))
            .nativeImage(PortalNativeImageSpec(binary, digestHex))
            .build()

    val coldStarts = LongArray(NATIVE_COLD_SAMPLES)
    val rows = mutableListOf<Wave4Row>()
    for (i in 0 until NATIVE_COLD_SAMPLES) {
        val start = System.nanoTime()
        Portals.isolate(iface, "fixture.bench.BlobDigestNativeWorkerMain", config).use { portal ->
            val pid = portal.warmUp().workerPids.single()
            coldStarts[i] = System.nanoTime() - start
            retiredPids += pid
            if (i == NATIVE_COLD_SAMPLES - 1) {
                val pss = readPssKib(pid)
                val rss = readRssKib(pid)
                val svc = portal.service
                for (size in listOf(64, 4_096)) {
                    val payload = ByteArray(size) { (it % 251).toByte() }
                    val expected = MessageDigest.getInstance("SHA-256").digest(payload)
                    repeat(NATIVE_WARMUP) {
                        check(Arrays.equals(expected, shaMethodBytes.invoke(svc, payload) as ByteArray))
                    }
                    val samples = LongArray(NATIVE_SAMPLES)
                    for (j in 0 until NATIVE_SAMPLES) {
                        val t0 = System.nanoTime()
                        val actual = shaMethodBytes.invoke(svc, payload) as ByteArray
                        samples[j] = System.nanoTime() - t0
                        check(Arrays.equals(expected, actual))
                    }
                    rows +=
                        latencyRow("portal_isolate_native", "path_a_sha256", size, samples, pss, rss).copy(
                            coldStartP50Ms = percentileMs(coldStarts, 50),
                            coldStartP95Ms = percentileMs(coldStarts, 95),
                        )
                }
            }
        }
    }
    return rows
}

private fun buildPathABlobDigestBinary(
    outputDir: Path,
    workDir: Path,
    iface: Class<*>,
    nativeImageBin: String,
    gccBin: String,
    pthreadSource: Path,
): Path {
    val sha256BytesId = PortalWireSchema.methodId(iface, iface.getMethod("sha256Bytes", ByteArray::class.java))
    val buildDir = Files.createTempDirectory(workDir, "path-a-native-")
    Files.setPosixFilePermissions(buildDir, PosixFilePermissions.fromString("rwx------"))
    val srcFile = buildDir.resolve("fixture/bench/BlobDigestNativeWorkerMain.java")
    Files.createDirectories(srcFile.parent)
    Files.writeString(
        srcFile,
        """
        package fixture.bench;

        import dev.mazewall.portal.Capability;
        import dev.mazewall.portal.wire.PortalCodec;
        import dev.mazewall.portal.wire.PortalRequestWriter;
        import dev.mazewall.portal.worker.PortalNativeWorker;
        import java.security.MessageDigest;
        import java.security.NoSuchAlgorithmException;
        import java.util.List;

        public final class BlobDigestNativeWorkerMain {
            private static final int SHA256_BYTES_ID = $sha256BytesId;

            public static void main(String[] args) {
                PortalNativeWorker.run(args, BlobDigestNativeWorkerMain::dispatch);
            }

            private static byte[] dispatch(int methodId, byte[] payload, List<Capability.ReadFd> capabilities) {
                if (methodId != SHA256_BYTES_ID) {
                    throw new IllegalArgumentException("Unknown methodId: " + methodId);
                }
                PortalCodec.Reader reader = new PortalCodec.Reader(payload, "native-blob-digest");
                byte[] input = reader.bytes();
                reader.requireExhausted();
                byte[] digest = sha256().digest(input);
                PortalRequestWriter writer = PortalRequestWriter.forReply();
                writer.bytes(digest);
                return writer.toByteArray();
            }

            private static MessageDigest sha256() {
                try {
                    return MessageDigest.getInstance("SHA-256");
                } catch (NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
        """.trimIndent(),
    )

    val classesDir = Files.createDirectory(buildDir.resolve("classes"))
    val runtimeJars = requiredRuntimeModuleJars()
    val graalJavac = Path.of(nativeImageBin).parent.resolve("javac").toString()
    runBuildCommand(
        listOf(graalJavac, "-cp", runtimeJars.joinToString(File.pathSeparator), "-d", classesDir.toString(), srcFile.toString()),
        outputDir.resolve("path-a-javac.log"),
        timeoutSeconds = 60L,
    )

    val objFile = buildDir.resolve("portal_native_pthread_entry.o")
    runBuildCommand(
        listOf(
            gccBin,
            "-c",
            "-O2",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fstack-protector-strong",
            pthreadSource.toString(),
            "-o",
            objFile.toString(),
        ),
        outputDir.resolve("path-a-gcc.log"),
        timeoutSeconds = 60L,
    )

    val outBinary = buildDir.resolve("blob-digest-native-worker")
    val cp = (runtimeJars + listOf(classesDir)).joinToString(File.pathSeparator)
    runBuildCommand(
        listOf(
            nativeImageBin,
            "--enable-native-access=ALL-UNNAMED",
            "-H:+UnlockExperimentalVMOptions",
            "-H:-UseContainerSupport",
            "-H:NativeLinkerOption=$objFile",
            "-H:NativeLinkerOption=-Wl,--wrap=main",
            "-H:NativeLinkerOption=-Wl,-z,noexecstack",
            "-H:NativeLinkerOption=-lpthread",
            "-cp",
            cp,
            "-o",
            outBinary.toString(),
            "fixture.bench.BlobDigestNativeWorkerMain",
        ),
        outputDir.resolve("path-a-native-image.log"),
        timeoutSeconds = 300L,
    )
    Files.setPosixFilePermissions(outBinary, PosixFilePermissions.fromString("r-x------"))
    return outBinary
}

private fun runBuildCommand(
    command: List<String>,
    logFile: Path,
    timeoutSeconds: Long,
) {
    val process =
        ProcessBuilder(command)
            .redirectErrorStream(true)
            .redirectOutput(logFile.toFile())
            .start()
    val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
    if (!finished) {
        process.destroyForcibly()
        process.waitFor(5, TimeUnit.SECONDS)
        error("Path A native build timed out after ${timeoutSeconds}s: ${command.first()}\n${Files.readString(logFile)}")
    }
    check(process.exitValue() == 0) {
        "Path A native build failed (${command.first()}):\n${Files.readString(logFile)}"
    }
}

private fun findGraalNativeImageExecutable(): String? {
    val userHome = System.getProperty("user.home")
    val candidates =
        listOfNotNull(
            System.getenv("GRAALVM_HOME")?.let { "$it/bin/native-image" },
            System.getenv("JAVA_HOME")?.let { "$it/bin/native-image" },
            userHome?.let { "$it/.sdkman/candidates/java/current/bin/native-image" },
        )
    return candidates.firstOrNull { File(it).canExecute() } ?: findExecutableOnPath("native-image")
}

private fun findExecutableOnPath(name: String): String? =
    System
        .getenv("PATH")
        ?.split(File.pathSeparator)
        ?.map { "$it/$name" }
        ?.firstOrNull { File(it).canExecute() }

private fun runNativeWorkerBenchmarks(
    workDir: Path,
    binaryPath: Path,
    retiredPids: MutableSet<Long>,
): List<Wave4Row> {
    val rows = mutableListOf<Wave4Row>()
    for ((mode, extraArgs) in listOf(
        "persistent" to emptyList<String>(),
        "isolate_per_call" to listOf("--isolate-per-call"),
    )) {
        val coldStarts = LongArray(NATIVE_COLD_SAMPLES)
        var pss: Long? = null
        var rss: Long? = null
        for (i in 0 until NATIVE_COLD_SAMPLES) {
            val start = System.nanoTime()
            val (proc, reader, channel) = launchNativeWorker(workDir, binaryPath, extraArgs)
            try {
                retiredPids += proc.pid()
                check(reader.readLine() == READY_SENTINEL) { "native worker ($mode) failed readiness" }
                coldStarts[i] = System.nanoTime() - start
                if (i == NATIVE_COLD_SAMPLES - 1) {
                    pss = readPssKib(proc.pid())
                    rss = readRssKib(proc.pid())
                    for (size in listOf(64, 4_096)) {
                        val payload = ByteArray(size) { (it % 251).toByte() }
                        repeat(NATIVE_WARMUP) { req ->
                            channel.send(PortalFrame(PortalKind.Request, req + 1, PortalMethod.Echo, payload, 0))
                            val (reply, fds) = channel.receive(5_000L)
                            check(fds.isEmpty() && reply.kind == PortalKind.Response && Arrays.equals(payload, reply.payload.unsafeBytes()))
                        }
                        val samples = LongArray(NATIVE_SAMPLES)
                        for (j in 0 until NATIVE_SAMPLES) {
                            val reqId = NATIVE_WARMUP + j + 1
                            val t0 = System.nanoTime()
                            channel.send(PortalFrame(PortalKind.Request, reqId, PortalMethod.Echo, payload, 0))
                            val (reply, fds) = channel.receive(5_000L)
                            samples[j] = System.nanoTime() - t0
                            check(fds.isEmpty() && reply.kind == PortalKind.Response && Arrays.equals(payload, reply.payload.unsafeBytes()))
                        }
                        val base = latencyRow("native_worker", mode, size, samples, pss, rss)
                        rows +=
                            base.copy(
                                coldStartP50Ms = percentileMs(coldStarts, 50),
                                coldStartP95Ms = percentileMs(coldStarts, 95),
                            )
                    }
                }
            } finally {
                closeNativeWorker(proc, reader, channel)
            }
        }
    }
    return rows
}

private fun launchNativeWorker(
    workDir: Path,
    binaryPath: Path,
    extraArgs: List<String>,
): Triple<Process, BufferedReader, PortalChannel> {
    val engine = LinuxNative.snapshot()
    val pair = SeqpacketSocket.createStreamPair(engine)
    val channel = PortalChannel(pair.first, RealSocketManager, useEpollWait = false)
    val launch =
        PreExecLandlockLauncher.start(
            PreExecLandlockLaunchRequest(
                command = listOf(binaryPath.toString(), "--inherited-fd", "3") + extraArgs,
                workingDir = workDir,
                readOnlyPaths = setOf(binaryPath),
                environment = emptyMap(),
                readWritePaths = emptySet(),
                inheritedFd3 = pair.second,
                redirectErrorStream = true,
            ),
        )
    val proc = launch.process
    val reader = BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8))
    return Triple(proc, reader, channel)
}

private fun closeNativeWorker(
    proc: Process,
    reader: BufferedReader,
    channel: PortalChannel,
) {
    runCatching { channel.retire() }
    val exited = proc.waitFor(5, TimeUnit.SECONDS)
    if (!exited) {
        proc.destroyForcibly()
        proc.waitFor()
    }
    runCatching { reader.close() }
    runCatching { proc.outputStream.close() }
    runCatching { proc.inputStream.close() }
    runCatching { proc.errorStream.close() }
}

private fun requiredRuntimeModuleJars(): List<Path> {
    val combined =
        listOfNotNull(
            System.getProperty("dev.mazewall.bench.worker.modules"),
            System.getProperty("java.class.path"),
        ).joinToString(File.pathSeparator)
    val byModule = LinkedHashMap<String, Path>()
    for (raw in combined.split(File.pathSeparatorChar)) {
        if (raw.isBlank() || !raw.endsWith(".jar")) continue
        val jar = Path.of(raw)
        val name =
            runCatching {
                val desc = java.lang.module.ModuleFinder.of(jar).findAll().singleOrNull()?.descriptor()
                desc?.takeUnless { it.isAutomatic }?.name()?.takeIf { it in REQUIRED_MODULES }
            }.getOrNull()
        if (name != null) byModule.putIfAbsent(name, jar)
    }
    return byModule.values.toList()
}

private val REQUIRED_MODULES =
    setOf(
        "dev.mazewall.platform",
        "dev.mazewall.enforcer",
        "dev.mazewall.portal.runtime",
        "dev.mazewall.portal.worker",
        "kotlin.stdlib",
    )

private fun latencyRow(
    benchmark: String,
    mode: String,
    payloadBytes: Int,
    samplesNanos: LongArray,
    pssKib: Long?,
    rssKib: Long?,
): Wave4Row {
    val sorted = samplesNanos.copyOf().apply { sort() }
    return Wave4Row(
        benchmark = benchmark,
        mode = mode,
        payloadBytes = payloadBytes,
        samples = sorted.size,
        p50Us = percentile(sorted, 50) / 1_000.0,
        p95Us = percentile(sorted, 95) / 1_000.0,
        p99Us = percentile(sorted, 99) / 1_000.0,
        coldStartP50Ms = null,
        coldStartP95Ms = null,
        workerPssKib = pssKib,
        workerRssKib = rssKib,
        status = "ok",
    )
}

private fun coldStartRow(
    benchmark: String,
    mode: String,
    samples: Int,
    coldStartNanos: LongArray,
    pssKib: Long?,
    rssKib: Long?,
    status: String = "ok",
): Wave4Row =
    Wave4Row(
        benchmark = benchmark,
        mode = mode,
        payloadBytes = 0,
        samples = samples,
        p50Us = null,
        p95Us = null,
        p99Us = null,
        coldStartP50Ms = percentileMs(coldStartNanos, 50),
        coldStartP95Ms = percentileMs(coldStartNanos, 95),
        workerPssKib = pssKib,
        workerRssKib = rssKib,
        status = status,
    )

private fun percentileMs(
    values: LongArray,
    pct: Int,
): Double {
    val sorted = values.copyOf().apply { sort() }
    return percentile(sorted, pct) / 1_000_000.0
}

private fun percentile(
    sorted: LongArray,
    pct: Int,
): Long {
    val index = ceil((pct / 100.0) * sorted.size).toInt() - 1
    return sorted[index.coerceIn(0, sorted.lastIndex)]
}

private fun readPssKib(pid: Long): Long? =
    runCatching {
        Files.readAllLines(Path.of("/proc/$pid/smaps_rollup"))
            .firstOrNull { it.startsWith("Pss:") }
            ?.split(Regex("\\s+"))
            ?.getOrNull(1)
            ?.toLongOrNull()
    }.getOrNull()

private fun readRssKib(pid: Long): Long? =
    runCatching {
        Files.readAllLines(Path.of("/proc/$pid/status"))
            .firstOrNull { it.startsWith("VmRSS:") }
            ?.split(Regex("\\s+"))
            ?.getOrNull(1)
            ?.toLongOrNull()
    }.getOrNull()

private fun readCpuModel(): String =
    runCatching {
        Files.readAllLines(Path.of("/proc/cpuinfo"))
            .firstOrNull { it.startsWith("model name") }
            ?.substringAfter(':', "")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: "unknown"
    }.getOrDefault("unknown")

private fun sha256(path: Path): String {
    val md = MessageDigest.getInstance("SHA-256")
    Files.newInputStream(path).use { input ->
        val buf = ByteArray(8_192)
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            md.update(buf, 0, n)
        }
    }
    return md.digest().joinToString("") { "%02x".format(it) }
}
