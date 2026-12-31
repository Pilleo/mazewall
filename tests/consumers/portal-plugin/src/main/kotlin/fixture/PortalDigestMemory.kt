package fixture

import dev.mazewall.enforcer.api.execution.ExecutionEnd
import dev.mazewall.enforcer.api.execution.InvocationHandle
import dev.mazewall.portal.PortalOperationCall
import dev.mazewall.portal.PortalRestartBudget
import dev.mazewall.portal.PortalRuntime
import dev.mazewall.portal.PortalRuntimeConfig
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalRuntimeOptions
import dev.mazewall.portal.PortalServiceId
import java.io.IOException
import java.lang.ref.Reference
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

fun main(args: Array<String>) {
    val groups = args[3].toInt()
    val workersPerGroup = args[2].toInt()
    val output = Files.createTempDirectory(Path.of(args[0]), "memory-")
    val config = memoryConfig(output, workersPerGroup, groups)
    val measurements = DigestMemorySamples()
    val input = ByteArray(4096) { (it % 251).toByte() }
    val expected = MessageDigest.getInstance("SHA-256").digest(input)
    val primary = PortalServiceId("digest")
    measurements.record("host_only")
    if (workersPerGroup == 1 && groups == 1) {
        repeat(16) { check(expected.contentEquals(MessageDigest.getInstance("SHA-256").digest(input))) }
        measurements.record("direct_warm_idle")
        Executors.newSingleThreadExecutor().use { executor ->
            repeat(16) {
                val value = executor.submit<ByteArray> { MessageDigest.getInstance("SHA-256").digest(input) }
                check(expected.contentEquals(value.get(5, TimeUnit.SECONDS)))
            }
            measurements.record("executor_warm_idle")
        }
    }
    val workers = linkedSetOf<ProcessHandle>()
    PortalRuntime
        .open(
            config,
            PortalRuntimeOptions(restartBudget = PortalRestartBudget(1, Duration.ofMinutes(1))),
        ).use { runtime ->
        workers += activeWorkers(runtime)
        check(workers.size == workersPerGroup * groups)
        val digest = runtime.bind(DigestPortalStub.SHA256_OPERATION, primary)
        measurements.record("portal_cold_idle", workers)
        for (manifest in config.manifests) {
            val service = runtime.bind(DigestPortalStub.SHA256_OPERATION, manifest.serviceId)
            repeat(8) { check(expected.contentEquals(await(service.submit(input)))) }
        }
        measurements.record("portal_warm_idle", workers)
        val cacheCalls = config.manifests.map { runtime.bind(DigestPortalStub.WARMCACHE_OPERATION, it.serviceId) }
        val expectedPids = workers.map(ProcessHandle::pid).toSet()
        val locality = mutableListOf("phase\tpid\telapsedNanos")
        fun measureCachePass(phase: String) {
            val pids = cacheCalls.flatMap { cache ->
                List(workersPerGroup) {
                    val start = System.nanoTime()
                    val pid = await(cache.submit(input))
                    locality += "$phase\t$pid\t${System.nanoTime() - start}"
                    pid
                }
            }
            check(pids.size == expectedPids.size && pids.toSet() == expectedPids) { "$phase must visit each worker cache once" }
        }
        measureCachePass("initialize")
        measurements.record("portal_worker_caches", workers)
        measureCachePass("reuse")
        Files.write(output.resolve("cache-locality.tsv"), locality)
        sampleBusy(measurements, workers, { digest.submit(input) }, expected)
        sampleHeldQueue(runtime, primary, workersPerGroup, input, expected, workers, measurements)
        val echo = runtime.bind(DigestPortalStub.ECHONESTED_OPERATION, primary)
        val inputDto = Digest.Envelope(Digest.Payload(input))
        repeat(128) { check(input.contentEquals(await(echo.submit(inputDto)).payload().content())) }
        measurements.record("portal_results_consumed", workers)
        val retained = List(128) { echo.submit(inputDto).also { check(input.contentEquals(await(it).payload().content())) } }
        measurements.record("portal_results_retained", workers, retained.size.toLong() * input.size)
        Reference.reachabilityFence(retained)
        if (workersPerGroup == 1 && groups == 1) {
            val old = workers.single()
            check(old.destroyForcibly())
            JavaDigestConsumer.requireRetired(old)
            val lost = runCatching { await(digest.submit(input)) }.exceptionOrNull()
            check(lost is java.util.concurrent.ExecutionException) { "expected a failed call after observed child exit" }
            val fresh = awaitReplacement(runtime, old)
            workers += fresh
            check(expected.contentEquals(await(digest.submit(input))))
            measurements.record("portal_replacement", listOf(fresh))
        }
    }
    workers.forEach(JavaDigestConsumer::requireRetired)
    measurements.record("portal_closed")
    if (workersPerGroup == 1 && groups == 1) {
        lateinit var child: ProcessHandle
        PersistentDigestHttp.start(output).use { http ->
            child = ProcessHandle.of(http.pid()).orElseThrow()
            measurements.record("http_cold_idle", listOf(child))
            repeat(16) { check(expected.contentEquals(http.digest(input))) }
            measurements.record("http_warm_idle", listOf(child))
        }
        JavaDigestConsumer.requireRetired(child)
        measurements.record("http_closed")
    }
    measurements.write(output)
    Files.writeString(
        output.resolve("environment.txt"),
        "artifactVersion=${args[1]}\njava=${Runtime.version()}\nkernel=${System.getProperty("os.version")}\n" +
            "groups=$groups\nworkersPerGroup=$workersPerGroup\nmaxAdmissions=${config.limits.maxAdmissions}\n" +
            "maxRequestBytes=${config.limits.maxRequestBytes}\nmaxResponseBytes=${config.limits.maxResponseBytes}\n" +
            "portalHeapCapBytes=67108864\nhttpHeapCapBytes=67108864\nsyntheticCacheBytesPerWorker=262144\nallChildrenRetired=true\n",
    )
    println("PORTAL_DIGEST_MEMORY_OK $output")
}

private fun memoryConfig(output: Path, workers: Int, groups: Int): PortalRuntimeConfig {
    val baseline = PortalRuntimeConfig.loadBaseline(
        Digest::class.java.classLoader,
        output.resolve("worker-cache"),
        PortalRuntimeLimits(workers = workers, maxAdmissions = 8, maxRequestBytes = 65536, maxResponseBytes = 65536),
    )
    val manifests = baseline.manifests.sortedBy { it.serviceId.value }.take(groups)
    check(manifests.size == groups) { "enable the memory matrix registrations with -PportalMemoryMatrix" }
    return PortalRuntimeConfig(
        manifests, baseline.workerArtifacts, baseline.workerBundleCache, baseline.workerProfiles,
        baseline.cgroupRoot, baseline.grantRoots, baseline.limits, baseline.launchProfiles, baseline.requiredLaunchProfiles,
    )
}

private fun activeWorkers(runtime: PortalRuntime): Set<ProcessHandle> =
    runtime.warmUp().flatMap { it.workerPids }.map { ProcessHandle.of(it).orElseThrow() }.toSet()

private fun awaitReplacement(runtime: PortalRuntime, old: ProcessHandle): ProcessHandle {
    val start = System.nanoTime()
    while (System.nanoTime() - start < TimeUnit.SECONDS.toNanos(10)) {
        val fresh = runtime.health().flatMap { it.workerPids }.firstOrNull { it != old.pid() }
        if (fresh != null) return ProcessHandle.of(fresh).orElseThrow()
        Thread.sleep(20)
    }
    error("replacement worker did not become ready")
}

private fun sampleBusy(
    measurements: DigestMemorySamples,
    workers: Iterable<ProcessHandle>,
    submit: () -> InvocationHandle<ByteArray>,
    expected: ByteArray,
) {
    val active = AtomicBoolean(true)
    val entered = CountDownLatch(1)
    val work = FutureTask {
        while (active.get()) {
            check(expected.contentEquals(await(submit())))
            entered.countDown()
        }
    }
    Thread.ofVirtual().start(work)
    try {
        check(entered.await(5, TimeUnit.SECONDS))
        measurements.record("portal_busy", workers)
    } finally {
        active.set(false)
        work.get(10, TimeUnit.SECONDS)
    }
}

private fun sampleHeldQueue(
    runtime: PortalRuntime,
    primary: PortalServiceId,
    workersPerGroup: Int,
    input: ByteArray,
    expected: ByteArray,
    workers: Iterable<ProcessHandle>,
    measurements: DigestMemorySamples,
) {
    val entered = CountDownLatch(workersPerGroup)
    val release = CountDownLatch(1)
    val hold = runtime.prepare(Digest::class.java, primary, PortalOperationCall { service: Digest, bytes: ByteArray ->
        entered.countDown()
        check(release.await(5, TimeUnit.SECONDS))
        service.sha256(bytes)
    })
    val blockers = List(workersPerGroup) { hold.submit(input) }
    try {
        check(entered.await(5, TimeUnit.SECONDS))
        val queued = runtime.bind(DigestPortalStub.SHA256_OPERATION, primary).submit(input)
        check(!queued.result().toCompletableFuture().isDone)
        measurements.record("portal_host_dispatch_queued", workers)
        release.countDown()
        check(expected.contentEquals(await(queued)))
    } finally {
        release.countDown()
        blockers.forEach { check(expected.contentEquals(await(it))) }
    }
}

private fun <T> await(handle: InvocationHandle<T>): T {
    val result = handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
    val end = handle.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS)
    check(end is ExecutionEnd.Finished && end.failure == null)
    return result
}

private class DigestMemorySamples {
    private val start = System.nanoTime()
    private val processes = mutableListOf("phase\tsample\tmonotonic_ns\tpid\trole\trss_kib\tpss_kib\tprivate_kib\tretained_payload_bytes")
    private val cgroups = mutableListOf("phase\tsample\tmonotonic_ns\tcgroup\tmemory_current_bytes\tmemory_peak_bytes\tmemory_events")
    private val root = Path.of("/sys/fs/cgroup")

    fun record(phase: String, children: Iterable<ProcessHandle> = emptyList(), retained: Long = 0) {
        val host = ProcessHandle.current()
        repeat(3) { sample ->
            val tick = System.nanoTime() - start
            val observed = (listOf(host) + children).distinct()
            for (process in observed) {
                val status = fields(read(Path.of("/proc/${process.pid()}/smaps_rollup")), ':')
                val rssKiB =
                    status["Rss"]?.substringBefore(' ')
                        ?: fields(read(Path.of("/proc/${process.pid()}/status")), ':')["VmRSS"]?.substringBefore(' ')
                        ?: ""
                val clean = status["Private_Clean"]?.substringBefore(' ')?.toLongOrNull()
                val dirty = status["Private_Dirty"]?.substringBefore(' ')?.toLongOrNull()
                val privateKiB = if (clean != null && dirty != null) (clean + dirty).toString() else ""
                processes += listOf(
                    phase, sample, tick, process.pid(), if (process == host) "host" else "child",
                    rssKiB, status["Pss"]?.substringBefore(' ').orEmpty(), privateKiB, retained,
                ).joinToString("\t")
            }
            val groups = observed.mapNotNull { process ->
                val path = read(Path.of("/proc/${process.pid()}/cgroup"))
                    ?.lineSequence()?.firstOrNull { it.startsWith("0::/") }?.removePrefix("0::/")
                path?.let { root.resolve(it).normalize().takeIf { candidate -> candidate.startsWith(root) } }
            }.distinct()
            for (group in groups) {
                cgroups += listOf(
                    phase, sample, tick, group,
                    read(group.resolve("memory.current"))?.trim().orEmpty(),
                    read(group.resolve("memory.peak"))?.trim().orEmpty(),
                    read(group.resolve("memory.events"))?.lineSequence()?.filter(String::isNotBlank)?.joinToString(";").orEmpty(),
                ).joinToString("\t")
            }
            if (sample < 2) Thread.sleep(20)
        }
    }

    fun write(output: Path) {
        Files.write(output.resolve("process-memory.tsv"), processes)
        Files.write(output.resolve("cgroup-memory.tsv"), cgroups)
    }

    private fun read(path: Path): String? =
        try {
            Files.readString(path)
        } catch (_: IOException) {
            null
        }

    private fun fields(text: String?, separator: Char): Map<String, String> =
        text.orEmpty().lineSequence().filter { separator in it }.associate {
            it.substringBefore(separator) to it.substringAfter(separator).trim()
        }
}
