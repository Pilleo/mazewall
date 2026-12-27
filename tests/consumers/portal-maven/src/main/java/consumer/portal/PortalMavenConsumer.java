package consumer.portal;

import io.mazewall.portal.IsolatedPortal;
import io.mazewall.portal.PortalBlob;
import io.mazewall.portal.PortalIsolateConfig;
import io.mazewall.portal.PortalServiceHealth;
import io.mazewall.portal.Portals;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

public final class PortalMavenConsumer {
    private PortalMavenConsumer() {}

    public static void main(String[] args) throws Exception {
        String rawClasspath = System.getProperty("portal.maven.workerClasspath", "");
        if (rawClasspath.isBlank()) {
            throw new IllegalStateException("Missing -Dportal.maven.workerClasspath");
        }
        List<Path> workerClasspath =
                Arrays.stream(rawClasspath.split(File.pathSeparator))
                        .filter(entry -> !entry.isBlank())
                        .map(Path::of)
                        .toList();
        byte[] bytes = "mazewall-portal-maven-smoke".getBytes(StandardCharsets.UTF_8);
        String expected =
                "smoke:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        List<Long> workerPids;
        try (IsolatedPortal<DigestContract> portal =
                Portals.isolate(
                        DigestContract.class,
                        "consumer.portal.DigestWorkerImpl",
                        new PortalIsolateConfig(workerClasspath))) {
            PortalServiceHealth warmed = portal.warmUp();
            workerPids = warmed.getWorkerPids();
            if (workerPids.isEmpty()) {
                throw new IllegalStateException("Expected at least one ready worker PID");
            }
            try (PortalBlob blob = PortalBlob.fromBytes(bytes)) {
                String actual = portal.getService().sha256Hex(new DigestRequest("smoke"), blob);
                if (!expected.equals(actual)) {
                    throw new AssertionError("Expected " + expected + " but got " + actual);
                }
            }
            if (portal.health().getSpawnCount() < 1L) {
                throw new AssertionError("Expected spawnCount >= 1");
            }
        }
        for (long pid : workerPids) {
            boolean alive = ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false);
            if (alive) {
                throw new AssertionError("Worker PID " + pid + " survived close");
            }
        }
        System.out.println("PORTAL_MAVEN_CONSUMER_OK");
    }
}
