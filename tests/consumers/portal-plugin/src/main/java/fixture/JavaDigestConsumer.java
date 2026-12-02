package fixture;

import io.mazewall.portal.PortalCallException;
import io.mazewall.portal.PortalInvocationEvidence;
import io.mazewall.portal.PortalRuntime;
import io.mazewall.portal.PortalRuntimeConfig;
import io.mazewall.portal.PortalRuntimeLimits;
import io.mazewall.portal.PortalServiceId;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

public final class JavaDigestConsumer {
    static final int MAX_INPUT_BYTES = 4096;
    static final String ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    public static void main(String[] args) throws Exception {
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
            new PortalRuntimeLimits(1, 3, 5_000, 30_000, 15_000, MAX_INPUT_BYTES + 4, 36, 0)
        );
    }

    static ProcessHandle readyWorker(PortalRuntime runtime) {
        try {
            Class.forName("fixture.DigestWorker", false, Digest.class.getClassLoader());
            throw new AssertionError("guest implementation is on the host classpath");
        } catch (ClassNotFoundException expected) {
            // The implementation is available only through the verified worker artifact.
        }
        long pid = runtime.warmUp().getFirst().getWorkerPids().getFirst();
        if (pid == ProcessHandle.current().pid()) throw new AssertionError("digest shares the host process");
        return ProcessHandle.of(pid).orElseThrow();
    }

    static void requireRetired(ProcessHandle worker) throws Exception {
        worker.onExit().get(5, TimeUnit.SECONDS);
        if (worker.isAlive()) throw new AssertionError("digest worker still alive after close");
    }

    private JavaDigestConsumer() {}
}
