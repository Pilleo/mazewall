package fixture;

import com.sun.management.ThreadMXBean;
import dev.mazewall.enforcer.api.execution.ExecutionEnd;
import dev.mazewall.enforcer.api.execution.InvocationHandle;
import dev.mazewall.portal.PortalRuntime;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;

/** Closed-loop comparison of in-process baselines and a staged Portal worker. */
public final class PortalDigestComparison {
    private static final int WARMUP_ROUNDS = 100;
    private static final int MEASURED_ROUNDS = 1_000;
    private static final List<Route> ROUTES = List.of(Route.DIRECT, Route.EXECUTOR, Route.COPY, Route.GRANT, Route.HTTP);

    private enum Route { DIRECT, EXECUTOR, COPY, GRANT, HTTP }

    record Sample(int bytes, int round, Route route, long elapsed, long completedAt, long callerAllocated, long executorAllocated) {
        String csv() {
            return bytes + "," + round + "," + route.name().toLowerCase(java.util.Locale.ROOT) + "," + elapsed
                + "," + allocationCell(callerAllocated) + "," + allocationCell(executorAllocated);
        }

        private static String allocationCell(long bytes) {
            return bytes < 0 ? "" : Long.toString(bytes);
        }
    }

    @FunctionalInterface
    private interface Submission {
        InvocationHandle<byte[]> submit() throws Exception;
    }

    private record Routes(Callable<byte[]> digest, ThreadPoolExecutor executor, long executorThread,
                          Submission copied, Submission granted, Callable<byte[]> http) {}

    public static void main(String[] args) throws Exception {
        Path output = Files.createTempDirectory(Path.of(args[0]), "run-");
        Path inputRoot = Files.createDirectory(output.resolve("input"));
        int fork = Integer.parseInt(args[2]);
        var rows = new ArrayList<Sample>();
        var startup = new ArrayList<>(List.of("route,phase,input_bytes,elapsed_ns"));
        var offeredLoad = new DigestOfferedLoad();
        var allocation = allocationCounter();
        long portalStart = System.nanoTime();
        var config = JavaDigestConsumer.withGrants(inputRoot, output.resolve("worker-cache"));
        ProcessHandle worker;
        long httpPid;
        try (var runtime = PortalRuntime.open(config)) {
            worker = JavaDigestConsumer.readyWorker(runtime);
            startup.add("portal,startup,," + (System.nanoTime() - portalStart));
            long executorStart = System.nanoTime();
            try (var executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(1))) {
                executor.prestartCoreThread();
                long executorThread = executor.submit(() -> Thread.currentThread().threadId()).get(5, TimeUnit.SECONDS);
                startup.add("executor,startup,," + (System.nanoTime() - executorStart));
                long httpStart = System.nanoTime();
                try (var http = PersistentDigestHttp.start(output)) {
                    startup.add("http,startup,," + (System.nanoTime() - httpStart));
                    httpPid = http.pid();
                    if (httpPid == worker.pid() || httpPid == ProcessHandle.current().pid()) {
                        throw new AssertionError("HTTP digest must run in its own child process");
                    }
                    int large = JavaDigestConsumer.MAX_INPUT_BYTES;
                    int[] sizes = fork % 2 == 0 ? new int[]{large, 64} : new int[]{64, large};
                    var httpProcess = ProcessHandle.of(httpPid).orElseThrow();
                    for (int size : sizes) {
                        compare(runtime, inputRoot, size, fork, allocation, executor, executorThread, http, rows,
                            size == sizes[0] ? startup : null, offeredLoad, worker, httpProcess);
                    }
                }
            }
            if (!runtime.warmUp().getFirst().getWorkerPids().equals(List.of(worker.pid()))) {
                throw new AssertionError("digest worker changed during the comparison");
            }
        }
        JavaDigestConsumer.requireRetired(worker);

        Files.writeString(output.resolve("environment.txt"), String.join("\n",
            "artifactVersion=" + args[1], "fork=" + fork, "osName=" + System.getProperty("os.name"),
            "java=" + Runtime.version(), "javaVersion=" + System.getProperty("java.version"),
            "vm=" + System.getProperty("java.vm.name"), "vmVersion=" + System.getProperty("java.vm.version"),
            "kernel=" + System.getProperty("os.version"), "arch=" + System.getProperty("os.arch"),
            "availableProcessors=" + Runtime.getRuntime().availableProcessors(),
            "cpuModel=" + readCpuModel(),
            "hostPid=" + ProcessHandle.current().pid(), "workerPid=" + worker.pid(), "workerRetired=true",
            "httpPid=" + httpPid, "httpRetired=true", "httpConnectionReused=true",
            "workers=" + config.getLimits().getWorkers(), "executorWorkers=1", "warmupRounds=" + WARMUP_ROUNDS,
            "measuredRounds=" + MEASURED_ROUNDS, "threadAllocationAvailable=" + (allocation != null), ""));
        var csv = new ArrayList<String>(rows.size() + 1);
        csv.add("bytes,round,route,elapsed_ns,caller_allocated_bytes,executor_allocated_bytes");
        rows.forEach(row -> csv.add(row.csv()));
        Files.write(output.resolve("samples.csv"), csv);
        Files.write(output.resolve("summary.csv"), buildSummaryCsv(rows));
        Files.write(output.resolve("startup.csv"), startup);
        offeredLoad.write(output);
        System.out.println("PORTAL_DIGEST_COMPARISON_OK " + output.toAbsolutePath());
    }

    private static List<String> buildSummaryCsv(List<Sample> rows) {
        var grouped = new java.util.TreeMap<String, List<Long>>();
        for (var row : rows) {
            String key = row.route().name().toLowerCase(java.util.Locale.ROOT) + "," + row.bytes();
            grouped.computeIfAbsent(key, ignored -> new ArrayList<>()).add(row.elapsed());
        }
        var out = new ArrayList<String>(grouped.size() + 1);
        out.add("route,input_bytes,samples,p50_ns,p95_ns,p99_ns");
        for (var entry : grouped.entrySet()) {
            var values = entry.getValue();
            values.sort(Long::compareTo);
            out.add(entry.getKey() + "," + values.size()
                + "," + percentile(values, 50)
                + "," + percentile(values, 95)
                + "," + percentile(values, 99));
        }
        return out;
    }

    private static long percentile(List<Long> sorted, int pct) {
        int index = (int) Math.ceil((pct / 100.0) * sorted.size()) - 1;
        return sorted.get(Math.max(0, Math.min(index, sorted.size() - 1)));
    }

    private static String readCpuModel() {
        try {
            for (var line : Files.readAllLines(Path.of("/proc/cpuinfo"))) {
                if (line.startsWith("model name")) {
                    int colon = line.indexOf(':');
                    if (colon >= 0) return line.substring(colon + 1).trim();
                }
            }
        } catch (Exception ignored) {
            // Fall through to unknown on non-Linux or restricted procfs.
        }
        return "unknown";
    }

    private static void compare(PortalRuntime runtime, Path inputRoot, int size, int fork,
                                ThreadMXBean allocation, ThreadPoolExecutor executor,
                                long executorThread, PersistentDigestHttp http, List<Sample> rows,
                                List<String> startup, DigestOfferedLoad offeredLoad, ProcessHandle worker,
                                ProcessHandle httpProcess) throws Exception {
        var input = new byte[size];
        for (int index = 0; index < input.length; index++) input[index] = (byte) (index % 251);
        Files.write(inputRoot.resolve("input"), input);
        var expected = expectedDigest(size);
        var bytes = runtime.bind(DigestPortalStub.SHA256_OPERATION);
        var file = runtime.bind(DigestPortalStub.SHA256FILE_OPERATION);
        Submission copied = () -> bytes.submit(input);
        Submission granted = () -> {
            try (var original = JavaDigestConsumer.grant(runtime)) {
                return file.submit(original);
            }
        };

        var routes = new Routes(() -> MessageDigest.getInstance("SHA-256").digest(input),
            executor, executorThread, copied, granted, () -> http.digest(input));
        for (int round = -WARMUP_ROUNDS; round < MEASURED_ROUNDS; round++) {
            for (int index = 0; index < ROUTES.size(); index++) {
                var route = ROUTES.get(Math.floorMod(round + fork + index, ROUTES.size()));
                Sample sample = measure(routes, expected, size, round, route, allocation, true);
                if (startup != null && round == -WARMUP_ROUNDS) {
                    startup.add(route.name().toLowerCase(java.util.Locale.ROOT) + ",first_call," + size + "," + sample.elapsed());
                }
                if (round >= 0) rows.add(sample);
            }
        }
        try (var pooledHttp = PersistentDigestHttp.newClient()) {
            var concurrentRoutes = new Routes(routes.digest(), executor, executorThread, copied, granted,
                () -> http.digest(pooledHttp, input));
            if (!Arrays.equals(expected, concurrentRoutes.http().call())) {
                throw new AssertionError("incorrect HTTP pool warm-up digest");
            }
            for (var route : ROUTES) {
                offeredLoad.compare(size, route.name().toLowerCase(java.util.Locale.ROOT),
                    () -> measure(concurrentRoutes, expected, size, 0, route, allocation, false), worker, httpProcess);
            }
        }
    }

    private static Sample measure(Routes routes, byte[] expected, int size, int round,
                                  Route route, ThreadMXBean allocation, boolean measureExecutor) throws Exception {
        long callerThread = Thread.currentThread().threadId();
        boolean executorAllocation = measureExecutor && route == Route.EXECUTOR;
        long executorBefore = executorAllocation ? allocated(allocation, routes.executorThread()) : -1;
        long before = allocated(allocation, callerThread);
        long start = System.nanoTime();
        ExecutionEnd end = null;
        byte[] digest = switch (route) {
            case DIRECT -> routes.digest().call();
            case EXECUTOR -> routes.executor().submit(routes.digest()).get(5, TimeUnit.SECONDS);
            case HTTP -> routes.http().call();
            case COPY, GRANT -> {
                var invocation = (route == Route.COPY ? routes.copied() : routes.granted()).submit();
                try {
                    byte[] result = invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS);
                    end = invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS);
                    yield result;
                } catch (ExecutionException | TimeoutException failure) {
                    if (failure instanceof TimeoutException) invocation.requestCancellation();
                    try {
                        invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS);
                    } catch (ExecutionException | TimeoutException cleanup) {
                        failure.addSuppressed(cleanup);
                        throw new AssertionError("Portal execution did not retire before the next benchmark operation", failure);
                    }
                    throw failure;
                }
            }
        };
        long completedAt = System.nanoTime();
        long elapsed = completedAt - start;
        long after = allocated(allocation, callerThread);
        long executorAfter = executorAllocation ? allocated(allocation, routes.executorThread()) : -1;
        // Keep the independent digest and outcome checks outside the timing interval.
        if ((end != null && (!(end instanceof ExecutionEnd.Finished finished) || finished.getFailure() != null))
            || !Arrays.equals(expected, digest)) {
            throw new AssertionError("invalid digest or retirement for " + route + " at " + size + " bytes: " + end);
        }
        return new Sample(size, round, route, elapsed, completedAt,
            delta(before, after), delta(executorBefore, executorAfter));
    }

    private static ThreadMXBean allocationCounter() {
        var bean = ManagementFactory.getThreadMXBean();
        return bean instanceof ThreadMXBean allocation && allocation.isThreadAllocatedMemoryEnabled() ? allocation : null;
    }

    private static byte[] expectedDigest(int size) {
        return HexFormat.of().parseHex(switch (size) {
            case 64 -> "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108";
            case 4096 -> "d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca";
            default -> throw new IllegalArgumentException("missing digest oracle for " + size);
        });
    }

    private static long allocated(ThreadMXBean allocation, long thread) {
        return allocation == null ? -1 : allocation.getThreadAllocatedBytes(thread);
    }

    private static long delta(long before, long after) {
        return before < 0 || after < 0 ? -1 : after - before;
    }

    private PortalDigestComparison() {}
}
