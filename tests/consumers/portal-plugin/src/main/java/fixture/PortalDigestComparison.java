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
import java.util.concurrent.TimeUnit;

/** Closed-loop comparison of two routes into the same staged worker. */
public final class PortalDigestComparison {
    private static final int WARMUP_PAIRS = 40;
    private static final int MEASURED_PAIRS = 200;

    private record Sample(int bytes, int pair, String route, long elapsed, long allocated) {
        String csv() {
            return bytes + "," + pair + "," + route + "," + elapsed + "," + (allocated < 0 ? "" : allocated);
        }
    }

    @FunctionalInterface
    private interface Submission {
        InvocationHandle<byte[]> submit() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        Path output = Files.createTempDirectory(Path.of(args[0]), "run-");
        Path inputRoot = Files.createDirectory(output.resolve("input"));
        int fork = Integer.parseInt(args[2]);
        var rows = new ArrayList<Sample>();
        var allocation = allocationCounter();
        var config = JavaDigestConsumer.withGrants(inputRoot);
        ProcessHandle worker;
        try (var runtime = PortalRuntime.open(config)) {
            worker = JavaDigestConsumer.readyWorker(runtime);
            for (int size : new int[]{64, JavaDigestConsumer.MAX_INPUT_BYTES}) {
                compare(runtime, inputRoot, size, fork, allocation, rows);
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
            "workers=" + config.getLimits().getWorkers(), "warmupPairs=" + WARMUP_PAIRS,
            "measuredPairs=" + MEASURED_PAIRS, "callerAllocationAvailable=" + (allocation != null), ""));
        var csv = new ArrayList<String>(rows.size() + 1);
        csv.add("bytes,pair,route,elapsed_ns,caller_allocated_bytes");
        rows.forEach(row -> csv.add(row.csv()));
        Files.write(output.resolve("samples.csv"), csv);
        System.out.println("PORTAL_DIGEST_COMPARISON_OK " + output.toAbsolutePath());
    }

    private static void compare(PortalRuntime runtime, Path inputRoot, int size, int fork,
                                ThreadMXBean allocation, List<Sample> rows) throws Exception {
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

        for (int pair = -WARMUP_PAIRS; pair < MEASURED_PAIRS; pair++) {
            boolean fileFirst = ((pair + fork) & 1) != 0;
            Sample first = measure(fileFirst ? granted : copied, expected, size, pair,
                fileFirst ? "grant" : "copy", allocation);
            Sample second = measure(fileFirst ? copied : granted, expected, size, pair,
                fileFirst ? "copy" : "grant", allocation);
            if (pair >= 0) {
                rows.add(first);
                rows.add(second);
            }
        }
    }

    private static Sample measure(Submission submission, byte[] expected, int size, int pair,
                                  String route, ThreadMXBean allocation) throws Exception {
        long before = allocated(allocation);
        long start = System.nanoTime();
        var invocation = submission.submit();
        byte[] digest = invocation.result().toCompletableFuture().get(5, TimeUnit.SECONDS);
        var end = invocation.executionEnd().toCompletableFuture().get(5, TimeUnit.SECONDS);
        long elapsed = System.nanoTime() - start;
        long after = allocated(allocation);
        // Keep the independent digest and outcome checks outside the timing interval.
        if (!(end instanceof ExecutionEnd.Finished finished) || finished.getFailure() != null
            || !Arrays.equals(expected, digest)) {
            throw new AssertionError("invalid digest or retirement for " + route + " at " + size + " bytes: " + end);
        }
        return new Sample(size, pair, route, elapsed, before < 0 || after < 0 ? -1 : after - before);
    }

    private static ThreadMXBean allocationCounter() {
        var bean = ManagementFactory.getThreadMXBean();
        return bean instanceof ThreadMXBean allocation && allocation.isThreadAllocatedMemoryEnabled() ? allocation : null;
    }

    private static long allocated(ThreadMXBean allocation) {
        return allocation == null ? -1 : allocation.getThreadAllocatedBytes(Thread.currentThread().threadId());
    }

    private PortalDigestComparison() {}
}
