package fixture;

import dev.mazewall.portal.PortalCallException;
import dev.mazewall.portal.PortalGrantRoot;
import dev.mazewall.portal.PortalGrantRootId;
import dev.mazewall.portal.PortalGrantRoots;
import dev.mazewall.portal.PortalInvocationEvidence;
import dev.mazewall.portal.PortalRemoteCallException;
import dev.mazewall.portal.PortalRuntime;
import dev.mazewall.portal.PortalRuntimeConfig;
import dev.mazewall.portal.PortalRuntimeLimits;
import dev.mazewall.portal.PortalServiceId;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public final class JavaDigestConsumer {
    static final int MAX_INPUT_BYTES = 4096;
    static final String ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static final PortalServiceId DIGEST_ID = new PortalServiceId("digest");
    static final PortalGrantRootId INPUTS = new PortalGrantRootId("inputs");

    public static void main(String[] args) throws Exception {
        var emptyConfig = PortalRuntimeConfig.builder()
            .manifests(List.of())
            .workerArtifacts(Map.of())
            .workerBundleCache(Path.of("unused-cache"))
            .workerProfiles(Map.of())
            .grantRoots(PortalGrantRoots.empty())
            .limits(new PortalRuntimeLimits())
            .build();
        if (!emptyConfig.capacityPlan().getGroups().isEmpty()) throw new AssertionError("unexpected empty capacity");
        ProcessHandle worker;
        try (var runtime = PortalRuntime.open(configuration())) {
            worker = readyWorker(runtime);
            var service = runtime.get(Digest.class);
            var digest = HexFormat.of().formatHex(service.sha256("abc".getBytes(StandardCharsets.US_ASCII)));
            if (!ABC_SHA256.equals(digest)) throw new AssertionError(digest);
            var input = "abc".getBytes(StandardCharsets.US_ASCII);
            var handle = runtime.bind(DigestPortalStub.SHA256_OPERATION, new PortalServiceId("digest")).submit(input, Duration.ofSeconds(5));
            java.util.Arrays.fill(input, (byte) 0);
            var snapshotDigest = HexFormat.of().formatHex(handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS));
            if (!ABC_SHA256.equals(snapshotDigest)) throw new AssertionError(snapshotDigest);
            try {
                runtime.bind(DigestPortalStub.REJECT_OPERATION).submit(kotlin.Unit.INSTANCE)
                    .result().toCompletableFuture().get(5, TimeUnit.SECONDS);
                throw new AssertionError("expected declared worker rejection");
            } catch (java.util.concurrent.ExecutionException rejection) {
                if (!(rejection.getCause() instanceof PortalRemoteCallException failure)
                    || failure.getEvidence() != PortalInvocationEvidence.COMPLETED
                    || !java.io.IOException.class.getName().equals(failure.getRemoteType())
                    || !"fixture rejection".equals(failure.getRemoteMessage())) throw rejection;
            }
            try {
                service.sha256(new byte[MAX_INPUT_BYTES + 1]);
                throw new AssertionError("oversized input entered the worker");
            } catch (PortalCallException rejected) {
                if (rejected.getEvidence() != PortalInvocationEvidence.NOT_STARTED) throw rejected;
            }
        }
        requireRetired(worker);
        System.out.println("JAVA_DIGEST_WORKER_OK");
    }

    static PortalRuntimeConfig configuration() {
        return PortalRuntimeConfig.loadBaseline(
            Digest.class.getClassLoader(), Path.of("worker-cache"),
            PortalRuntimeLimits.builder()
                .workers(1)
                .maxAdmissions(3)
                .callTimeout(java.time.Duration.ofSeconds(5))
                .startupTimeout(java.time.Duration.ofSeconds(30))
                .closeTimeout(java.time.Duration.ofSeconds(15))
                .maxRequestBytes(MAX_INPUT_BYTES + 4)
                .maxResponseBytes(512)
                .maxCapabilities(0)
                .build()
        );
    }

    static PortalRuntimeConfig withGrants(Path directory) {
        return withGrants(directory, Path.of("worker-cache"));
    }

    static PortalRuntimeConfig withGrants(Path directory, Path cache) {
        return PortalRuntimeConfig.loadBaseline(
            Digest.class.getClassLoader(), cache,
            PortalRuntimeLimits.builder()
                .workers(1)
                .maxAdmissions(3)
                .callTimeout(java.time.Duration.ofSeconds(5))
                .startupTimeout(java.time.Duration.ofSeconds(30))
                .closeTimeout(java.time.Duration.ofSeconds(15))
                .maxRequestBytes(MAX_INPUT_BYTES + 4)
                .maxResponseBytes(36)
                .maxCapabilities(1)
                .build(),
            PortalGrantRoots.of(new PortalGrantRoot(INPUTS, directory))
        );
    }

    static dev.mazewall.portal.Capability.ReadFd grant(PortalRuntime runtime) {
        return runtime.openReadOnly(DIGEST_ID, INPUTS, "input");
    }

    static ProcessHandle readyWorker(PortalRuntime runtime) throws java.io.IOException {
        try {
            Class.forName("fixture.DigestWorker", false, Digest.class.getClassLoader());
            throw new AssertionError("guest implementation is on the host classpath");
        } catch (ClassNotFoundException expected) {
            // The implementation is available only through the verified worker artifact.
        }
        long pid = runtime.warmUp().getFirst().getWorkerPids().getFirst();
        if (pid == ProcessHandle.current().pid()) throw new AssertionError("digest shares the host process");
        var worker = ProcessHandle.of(pid).orElseThrow();
        verifyWorkerPolicy(worker);
        return worker;
    }

    private static void verifyWorkerPolicy(ProcessHandle worker) throws java.io.IOException {
        var root = Path.of("/proc", Long.toString(worker.pid()));
        var host = readStatus(Path.of("/proc/self/status"));
        var leader = readStatus(root.resolve("status"));
        if (worker.parent().orElseThrow().pid() != ProcessHandle.current().pid()) {
            throw new AssertionError("worker is not a direct child of the host");
        }
        int filters = Integer.parseInt(leader.get("Seccomp_filters"));
        if (filters <= Integer.parseInt(host.get("Seccomp_filters"))) {
            throw new AssertionError("worker filter depth did not increase");
        }
        int observed = 0;
        try (var tasks = Files.list(root.resolve("task"))) {
            for (var task : tasks.toList()) {
                Map<String, String> status;
                try {
                    status = readStatus(task.resolve("status"));
                } catch (NoSuchFileException exited) {
                    continue;
                }
                if (!"1".equals(status.get("NoNewPrivs"))
                    || !"2".equals(status.get("Seccomp"))
                    || !Integer.toString(filters).equals(status.get("Seccomp_filters"))) {
                    throw new AssertionError("inconsistent worker policy in " + task);
                }
                observed++;
            }
        }
        if (observed < 2) throw new AssertionError("expected a multithreaded worker");
    }

    private static Map<String, String> readStatus(Path file) throws java.io.IOException {
        var fields = new HashMap<String, String>();
        for (String line : Files.readAllLines(file)) {
            int colon = line.indexOf(':');
            if (colon >= 0) fields.put(line.substring(0, colon), line.substring(colon + 1).strip());
        }
        return fields;
    }

    static void requireRetired(ProcessHandle worker) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        worker.onExit().get(5, TimeUnit.SECONDS);
        while (worker.isAlive() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        if (worker.isAlive()) throw new AssertionError("digest worker still alive after close");
    }

    private JavaDigestConsumer() {}
}
