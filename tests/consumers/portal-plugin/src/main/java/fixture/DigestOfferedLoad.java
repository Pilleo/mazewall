package fixture;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.LockSupport;

final class DigestOfferedLoad {
    private static final int ARRIVALS = 48;
    private static final int[] RATES = {200, 2000};
    private static final int[] WINDOWS = {1, 4};
    private final List<String> rows = new ArrayList<>(List.of(
        "bytes,route,rate_per_second,window,arrival,scheduled_ns,offered_ns,started_ns,completed_ns,status,service_ns,caller_allocated_bytes,executor_allocated_bytes"));
    private final List<String> cpu = new ArrayList<>(List.of(
        "bytes,route,rate_per_second,window,host_cpu_ns,portal_cpu_ns,http_cpu_ns"));
    private final List<String> cohorts = new ArrayList<>(List.of(
        "bytes,route,rate_per_second,window,offered,admitted,completed,admission_rejected,execution_rejected,not_started,timeout,failed," +
        "duration_ns,completed_per_second,p50_schedule_to_result_ns,p95_schedule_to_result_ns"));

    @FunctionalInterface
    interface Operation {
        PortalDigestComparison.Sample invoke() throws Exception;
    }

    private record Arrival(long scheduled, long offered, long started, long completed, String status,
                           PortalDigestComparison.Sample sample, Exception failure) {}

    void compare(int bytes, String route, Operation operation, ProcessHandle worker, ProcessHandle http) throws Exception {
        for (int rate : RATES) {
            for (int window : WINDOWS) measure(bytes, route, rate, window, operation, worker, http);
        }
    }

    private void measure(int bytes, String route, int rate, int window, Operation operation,
                         ProcessHandle worker, ProcessHandle http) throws Exception {
        var host = ProcessHandle.current();
        long hostBefore = cpu(host);
        long workerBefore = cpu(worker);
        long httpBefore = cpu(http);
        var results = new Arrival[ARRIVALS];
        var permits = new Semaphore(window);
        try (var lane = new ThreadPoolExecutor(window, window, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(window))) {
            lane.prestartAllCoreThreads();
            long start = System.nanoTime();
            for (int i = 0; i < ARRIVALS; i++) {
                int index = i;
                long scheduled = (long) i * 1_000_000_000L / rate;
                long sleep;
                while ((sleep = start + scheduled - System.nanoTime()) > 0) {
                    LockSupport.parkNanos(sleep);
                    if (Thread.interrupted()) throw new InterruptedException();
                }
                long offered = System.nanoTime() - start;
                if (!permits.tryAcquire()) {
                    results[i] = new Arrival(scheduled, offered, -1, -1, "rejected", null, null);
                    continue;
                }
                lane.execute(() -> {
                    long started = System.nanoTime() - start;
                    try {
                        var sample = operation.invoke();
                        results[index] = new Arrival(scheduled, offered, started, sample.completedAt() - start, "completed", sample, null);
                    } catch (Exception failure) {
                        String status = disposition(failure);
                        results[index] = new Arrival(scheduled, offered, started, System.nanoTime() - start, status, null, failure);
                    } finally {
                        permits.release();
                    }
                });
            }
            lane.shutdown();
            if (!lane.awaitTermination(25, TimeUnit.SECONDS)) {
                lane.shutdownNow();
                throw new IllegalStateException("offered-load lane did not drain");
            }
        }
        String cohort = bytes + "," + route + "," + rate + "," + window;
        cpu.add(cohort + "," + delta(hostBefore, cpu(host)) + "," + delta(workerBefore, cpu(worker)) + "," + delta(httpBefore, cpu(http)));
        var counts = new java.util.HashMap<String, Integer>();
        var successfulLatencies = new ArrayList<Long>();
        long finished = 0;
        for (int i = 0; i < results.length; i++) {
            var result = results[i];
            if (result == null) throw new AssertionError("offered arrival has no outcome: " + i);
            var sample = result.sample();
            counts.merge(result.status(), 1, Integer::sum);
            finished = Math.max(finished, Math.max(result.offered(), result.completed()));
            if (sample != null) successfulLatencies.add(result.completed() - result.scheduled());
            rows.add(cohort + "," + i + "," + result.scheduled() + "," + result.offered() + ","
                + cell(result.started()) + "," + cell(result.completed()) + "," + result.status() + ","
                + (sample == null ? ",," : sample.elapsed() + "," + cell(sample.callerAllocated()) + "," + cell(sample.executorAllocated())));
        }
        int successes = successfulLatencies.size();
        if (successes == 0) {
            throw new IllegalStateException("offered-load cohort completed no work: " + cohort, results[0].failure());
        }
        successfulLatencies.sort(Long::compareTo);
        int rejected = counts.getOrDefault("rejected", 0);
        cohorts.add(cohort + "," + ARRIVALS + "," + (ARRIVALS - rejected) + "," + successes + "," + rejected + ","
            + counts.getOrDefault("execution_rejected", 0) + "," + counts.getOrDefault("not_started", 0) + ","
            + counts.getOrDefault("timeout", 0) + "," + counts.getOrDefault("failed", 0) + ","
            + finished + "," + (successes * 1_000_000_000.0 / finished) + ","
            + percentile(successfulLatencies, 0.50) + "," + percentile(successfulLatencies, 0.95));
    }

    private static long percentile(List<Long> sorted, double fraction) {
        return sorted.get((int) Math.ceil(fraction * sorted.size()) - 1);
    }

    private static String disposition(Exception failure) {
        var cause = failure instanceof ExecutionException ? failure.getCause() : failure;
        if (cause instanceof TimeoutException || cause instanceof java.net.http.HttpTimeoutException) return "timeout";
        if (cause instanceof RejectedExecutionException) return "execution_rejected";
        if (cause instanceof dev.mazewall.portal.PortalCallException portal
            && portal.getEvidence() == dev.mazewall.portal.PortalInvocationEvidence.NOT_STARTED) return "not_started";
        return "failed";
    }

    void write(Path output) throws Exception {
        Files.write(output.resolve("offered-load.csv"), rows);
        Files.write(output.resolve("cpu.csv"), cpu);
        Files.write(output.resolve("cohorts.csv"), cohorts);
    }

    private static long cpu(ProcessHandle process) {
        return process.info().totalCpuDuration().map(java.time.Duration::toNanos).orElse(-1L);
    }

    private static String delta(long before, long after) {
        return before < 0 || after < 0 ? "" : cell(after - before);
    }

    private static String cell(long number) {
        return number < 0 ? "" : Long.toString(number);
    }
}
