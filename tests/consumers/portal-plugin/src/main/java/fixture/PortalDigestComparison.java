package fixture;

import com.sun.management.ThreadMXBean;
import io.mazewall.enforcer.api.execution.ExecutionEnd;
import io.mazewall.enforcer.api.execution.InvocationHandle;
import io.mazewall.portal.PortalRuntime;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Closed-loop comparison of in-process baselines and a staged Portal worker. */
public final class PortalDigestComparison {
    private static final int WARMUP_ROUNDS = 40;
    private static final int MEASURED_ROUNDS = 200;
    private static final List<Route> ROUTES = List.of(Route.DIRECT, Route.EXECUTOR, Route.COPY, Route.GRANT, Route.HTTP);

    private enum Route { DIRECT, EXECUTOR, COPY, GRANT, HTTP }

    private record Sample(int bytes, int round, Route route, long elapsed, long callerAllocated, long executorAllocated) {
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
        var allocation = allocationCounter();
        var config = JavaDigestConsumer.withGrants(inputRoot);
        ProcessHandle worker;
        long httpPid;
        try (var executor = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(1));
             var runtime = PortalRuntime.open(config);
             var http = PersistentDigestHttp.start(output)) {
            executor.prestartCoreThread();
            long executorThread = executor.submit(() -> Thread.currentThread().threadId()).get(5, TimeUnit.SECONDS);
            worker = JavaDigestConsumer.readyWorker(runtime);
            httpPid = http.pid();
            if (httpPid == worker.pid() || httpPid == ProcessHandle.current().pid()) {
                throw new AssertionError("HTTP digest must run in its own child process");
            }
            int large = JavaDigestConsumer.MAX_INPUT_BYTES;
            int[] sizes = fork % 2 == 0 ? new int[]{large, 64} : new int[]{64, large};
            for (int size : sizes) {
                compare(runtime, inputRoot, size, fork, allocation, executor, executorThread, http, rows);
            }
            if (!runtime.warmUp().getFirst().getWorkerPids().equals(List.of(worker.pid()))) {
                throw new AssertionError("digest worker changed during the comparison");
            }
        }
        JavaDigestConsumer.requireRetired(worker);

        Files.writeString(output.resolve("environment.txt"), String.join("\n",
            "artifactVersion=" + args[1], "fork=" + fork, "java=" + Runtime.version(),
            "vm=" + System.getProperty("java.vm.name"), "kernel=" + System.getProperty("os.version"),
            "arch=" + System.getProperty("os.arch"), "availableProcessors=" + Runtime.getRuntime().availableProcessors(),
            "hostPid=" + ProcessHandle.current().pid(), "workerPid=" + worker.pid(), "workerRetired=true",
            "httpPid=" + httpPid, "httpRetired=true", "httpConnectionReused=true",
            "workers=" + config.getLimits().getWorkers(), "executorWorkers=1", "warmupRounds=" + WARMUP_ROUNDS,
            "measuredRounds=" + MEASURED_ROUNDS, "threadAllocationAvailable=" + (allocation != null), ""));
        var csv = new ArrayList<String>(rows.size() + 1);
        csv.add("bytes,round,route,elapsed_ns,caller_allocated_bytes,executor_allocated_bytes");
        rows.forEach(row -> csv.add(row.csv()));
        Files.write(output.resolve("samples.csv"), csv);
        System.out.println("PORTAL_DIGEST_COMPARISON_OK " + output.toAbsolutePath());
    }

    private static void compare(PortalRuntime runtime, Path inputRoot, int size, int fork,
                                ThreadMXBean allocation, ThreadPoolExecutor executor,
                                long executorThread, PersistentDigestHttp http, List<Sample> rows) throws Exception {
        var input = new byte[size];
        for (int index = 0; index < input.length; index++) input[index] = (byte) (index % 251);
        Files.write(inputRoot.resolve("input"), input);
        var expected = MessageDigest.getInstance("SHA-256").digest(input);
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
                Sample sample = measure(routes, expected, size, round, route, allocation);
                if (round >= 0) rows.add(sample);
            }
        }
    }

    private static Sample measure(Routes routes, byte[] expected, int size, int round,
                                  Route route, ThreadMXBean allocation) throws Exception {
        long callerThread = Thread.currentThread().threadId();
        long executorBefore = route == Route.EXECUTOR ? allocated(allocation, routes.executorThread()) : -1;
        long before = allocated(allocation, callerThread);
        long start = System.nanoTime();
        ExecutionEnd end = null;
        byte[] digest = switch (route) {
            case DIRECT -> routes.digest().call();
            case EXECUTOR -> routes.executor().submit(routes.digest()).get(5, TimeUnit.SECONDS);
            case HTTP -> routes.http().call();
            case COPY, GRANT -> {
                var invocation = (route == Route.COPY ? routes.copied() : routes.granted()).submit();
                byte[] result = invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS);
                end = invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS);
                yield result;
            }
        };
        long elapsed = System.nanoTime() - start;
        long after = allocated(allocation, callerThread);
        long executorAfter = route == Route.EXECUTOR ? allocated(allocation, routes.executorThread()) : -1;
        // Keep the independent digest and outcome checks outside the timing interval.
        if ((end != null && (!(end instanceof ExecutionEnd.Finished finished) || finished.getFailure() != null))
            || !Arrays.equals(expected, digest)) {
            throw new AssertionError("invalid digest or retirement for " + route + " at " + size + " bytes: " + end);
        }
        return new Sample(size, round, route, elapsed,
            delta(before, after), delta(executorBefore, executorAfter));
    }

    private static ThreadMXBean allocationCounter() {
        var bean = ManagementFactory.getThreadMXBean();
        return bean instanceof ThreadMXBean allocation && allocation.isThreadAllocatedMemoryEnabled() ? allocation : null;
    }

    private static long allocated(ThreadMXBean allocation, long thread) {
        return allocation == null ? -1 : allocation.getThreadAllocatedBytes(thread);
    }

    private static long delta(long before, long after) {
        return before < 0 || after < 0 ? -1 : after - before;
    }

    private PortalDigestComparison() {}
}
