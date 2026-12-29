package demo.portal.parser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;

class DocumentParserDemoTest {
    @Test
    void parsesValidPngRejectsMalformedBlocksEscapeRecoversFromCrashAndTimeout() throws Exception {
        byte[] png = samplePng();
        String expectedSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(png));
        List<Long> pidsAfterClose;

        try (DocumentParserServer server =
                new DocumentParserServer(
                        0,
                        DocumentParserServer.resolveWorkerClasspath(),
                        64 * 1024,
                        2);
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
            // 1. Valid PNG succeeds using ephemeral scratch dir and PortalBlob.
            HttpResponse<String> ok = post(client, server, png);
            assertEquals(200, ok.statusCode(), ok.body());
            assertTrue(ok.body().contains("\"format\":\"png\""), ok.body());
            assertTrue(ok.body().contains("\"width\":16"), ok.body());
            assertTrue(ok.body().contains("\"height\":16"), ok.body());
            assertTrue(ok.body().contains("\"sha256Hex\":\"" + expectedSha + "\""), ok.body());
            assertTrue(ok.body().contains("\"scratchBytesWritten\":" + png.length), ok.body());

            // 2. Malformed bytes fail cleanly with 422 without crashing worker.
            HttpResponse<String> corrupt = post(client, server, "not-a-valid-image".getBytes(StandardCharsets.UTF_8));
            assertEquals(422, corrupt.statusCode(), corrupt.body());
            assertEquals(0L, server.health().getCrashCount());

            // 3. Escape attempt proves Landlock + Seccomp block /etc/passwd and outbound sockets.
            HttpResponse<String> escape = post(client, server, "MAZEWALL-ESCAPE-DEMO".getBytes(StandardCharsets.UTF_8));
            assertEquals(422, escape.statusCode(), escape.body());
            assertTrue(escape.body().contains("Containment blocked escape"), escape.body());

            // 4. Hard worker crash returns 502, records crashCount, and next PNG succeeds cleanly.
            HttpResponse<String> crash = post(client, server, "MAZEWALL-CRASH-DEMO".getBytes(StandardCharsets.UTF_8));
            assertEquals(502, crash.statusCode(), crash.body());
            HttpResponse<String> afterCrash = post(client, server, png);
            assertEquals(200, afterCrash.statusCode(), afterCrash.body());
            assertTrue(server.health().getCrashCount() >= 1L, "expected crashCount >= 1");

            // 5. Hung worker triggers monotonic callTimeout -> 504 and next PNG succeeds.
            HttpResponse<String> timeout = post(client, server, "MAZEWALL-TIMEOUT-DEMO".getBytes(StandardCharsets.UTF_8));
            assertEquals(504, timeout.statusCode(), timeout.body());
            HttpResponse<String> afterTimeout = post(client, server, png);
            assertEquals(200, afterTimeout.statusCode(), afterTimeout.body());

            // 6. Oversized body rejected before touching Portal.
            HttpResponse<String> tooLarge = post(client, server, new byte[65 * 1024]);
            assertEquals(413, tooLarge.statusCode(), tooLarge.body());

            // 7. Health endpoint returns JSON counters.
            HttpResponse<String> health =
                    client.send(
                            HttpRequest.newBuilder(server.baseUri().resolve("/health")).GET().build(),
                            HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode(), health.body());
            assertTrue(health.body().contains("\"spawnCount\":"), health.body());
            assertTrue(health.body().contains("\"crashCount\":"), health.body());

            pidsAfterClose = server.health().getWorkerPids();
        }

        // 8. Close physically retires every worker PID.
        for (long pid : pidsAfterClose) {
            boolean alive = ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false);
            assertFalse(alive, "Worker PID " + pid + " survived server close");
        }
    }

    @Test
    void enforcesHttpConcurrencyCapWith429() throws Exception {
        try (DocumentParserServer server =
                new DocumentParserServer(
                        0,
                        DocumentParserServer.resolveWorkerClasspath(),
                        64 * 1024,
                        1);
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
            CompletableFuture<HttpResponse<String>> hanging =
                    client.sendAsync(
                            HttpRequest.newBuilder(server.baseUri().resolve("/parse"))
                                    .POST(HttpRequest.BodyPublishers.ofByteArray(
                                            "MAZEWALL-TIMEOUT-DEMO".getBytes(StandardCharsets.UTF_8)))
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (server.availableConcurrencyPermits() != 0) {
                assertFalse(hanging.isDone(), () -> describeUnexpectedCompletion(hanging));
                assertTrue(
                        System.nanoTime() < deadline,
                        "timed out waiting for single concurrency slot to be held");
                Thread.sleep(10);
            }
            HttpResponse<String> saturated = post(client, server, samplePng());
            assertEquals(429, saturated.statusCode(), saturated.body());
            assertEquals(504, hanging.get(10, TimeUnit.SECONDS).statusCode());
        }
    }

    @Test
    void failedHttpBindClosesPortalAndReapsAllSpawnedWorkers() throws Exception {
        Set<Long> childrenBefore = liveDescendantPids();
        try (ServerSocket blocker = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int occupiedPort = blocker.getLocalPort();
            IOException failure =
                    assertThrows(
                            IOException.class,
                            () -> {
                                try (DocumentParserServer unexpected =
                                        new DocumentParserServer(
                                                occupiedPort,
                                                DocumentParserServer.resolveWorkerClasspath(),
                                                64 * 1024,
                                                2)) {
                                    throw new AssertionError(
                                            "expected HttpServer bind failure on port " + unexpected.port());
                                }
                            });
            assertTrue(
                    failure instanceof BindException,
                    "expected BindException on occupied port, got: " + failure);
        }
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        Set<Long> surviving = newlySpawnedAliveDescendants(childrenBefore);
        while (!surviving.isEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(25);
            surviving = newlySpawnedAliveDescendants(childrenBefore);
        }
        assertTrue(
                surviving.isEmpty(),
                "newly spawned worker JVM processes survived failed DocumentParserServer construction: " + surviving);
    }

    private static Set<Long> liveDescendantPids() {
        return ProcessHandle.current()
                .descendants()
                .filter(ProcessHandle::isAlive)
                .map(ProcessHandle::pid)
                .collect(Collectors.toSet());
    }

    private static Set<Long> newlySpawnedAliveDescendants(Set<Long> baseline) {
        return ProcessHandle.current()
                .descendants()
                .filter(ProcessHandle::isAlive)
                .map(ProcessHandle::pid)
                .filter(pid -> !baseline.contains(pid))
                .collect(Collectors.toSet());
    }

    private static String describeUnexpectedCompletion(CompletableFuture<HttpResponse<String>> hanging) {
        if (hanging.isCompletedExceptionally()) {
            try {
                hanging.join();
            } catch (RuntimeException ex) {
                return "hanging request failed before concurrency slot was observed held: " + ex;
            }
        }
        HttpResponse<String> response = hanging.join();
        return "hanging request finished before concurrency slot was observed held: status="
                + response.statusCode()
                + " body="
                + response.body();
    }

    private static HttpResponse<String> post(HttpClient client, DocumentParserServer server, byte[] body)
            throws IOException, InterruptedException {
        return client.send(
                HttpRequest.newBuilder(server.baseUri().resolve("/parse"))
                        .timeout(Duration.ofSeconds(15))
                        .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] samplePng() throws IOException {
        BufferedImage img = new BufferedImage(16, 16, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setColor(Color.BLUE);
        g.fillRect(0, 0, 16, 16);
        g.dispose();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertTrue(ImageIO.write(img, "png", out));
        return out.toByteArray();
    }
}
