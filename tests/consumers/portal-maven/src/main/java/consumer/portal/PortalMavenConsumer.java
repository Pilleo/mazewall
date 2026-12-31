package consumer.portal;

import dev.mazewall.portal.IsolatedPortal;
import dev.mazewall.portal.PortalBlob;
import dev.mazewall.portal.PortalIsolateConfig;
import dev.mazewall.portal.PortalServiceHealth;
import dev.mazewall.portal.Portals;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

public final class PortalMavenConsumer {
    private PortalMavenConsumer() {}

    public static void main(String[] args) throws Exception {
        byte[] bytes = "mazewall-portal-maven-smoke".getBytes(StandardCharsets.UTF_8);
        String expected =
                "smoke:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        List<Long> workerPids;
        try (IsolatedPortal<DigestContract> portal =
                Portals.isolate(
                        DigestContract.class,
                        "consumer.portal.DigestWorkerImpl",
                        PortalIsolateConfig.defaults())) {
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
