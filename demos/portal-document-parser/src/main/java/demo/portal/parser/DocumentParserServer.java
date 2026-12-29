package demo.portal.parser;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.mazewall.portal.IsolatedPortal;
import io.mazewall.portal.PortalBlob;
import io.mazewall.portal.PortalCallException;
import io.mazewall.portal.PortalGrantRoots;
import io.mazewall.portal.PortalInvocationEvidence;
import io.mazewall.portal.PortalIsolateConfig;
import io.mazewall.portal.PortalLaunchProfile;
import io.mazewall.portal.PortalRecyclePolicy;
import io.mazewall.portal.PortalRemoteCallException;
import io.mazewall.portal.PortalRestartBudget;
import io.mazewall.portal.PortalRuntimeLimits;
import io.mazewall.portal.PortalRuntimeOptions;
import io.mazewall.portal.PortalScratchPolicy;
import io.mazewall.portal.PortalServiceHealth;
import io.mazewall.portal.PortalTimeoutException;
import io.mazewall.portal.PortalWorkerProfile;
import io.mazewall.portal.Portals;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

/**
 * Plain JDK {@link HttpServer} demo isolating {@code ImageIO} document parsing behind
 * {@link Portals#isolate}, {@link PortalBlob}, and {@link PortalScratchPolicy.EphemeralDir}.
 */
public final class DocumentParserServer implements AutoCloseable {
    public static final int DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;
    public static final int DEFAULT_MAX_CONCURRENT_REQUESTS = 8;

    private final HttpServer server;
    private final ExecutorService executor;
    private final IsolatedPortal<DocumentParser> portal;
    private final Semaphore concurrency;
    private final int maxBodyBytes;

    public DocumentParserServer(
            int port,
            List<Path> workerClasspath,
            int maxBodyBytes,
            int maxConcurrentRequests)
            throws IOException {
        this.maxBodyBytes = maxBodyBytes;
        this.concurrency = new Semaphore(maxConcurrentRequests, true);
        PortalRuntimeLimits limits =
                PortalRuntimeLimits.builder()
                        .workers(2)
                        .maxAdmissions(16)
                        .callTimeout(Duration.ofSeconds(2))
                        .startupTimeout(Duration.ofSeconds(30))
                        .closeTimeout(Duration.ofSeconds(5))
                        .maxRequestBytes(256 * 1024)
                        .maxResponseBytes(256 * 1024)
                        .maxCapabilities(8)
                        .recyclePolicy(new PortalRecyclePolicy.MaxCalls(100))
                        .standbyWorkers(1)
                        .build();
        PortalRuntimeOptions options =
                PortalRuntimeOptions.builder()
                        .restartBudget(new PortalRestartBudget(10, Duration.ofMinutes(1)))
                        .build();
        PortalIsolateConfig config =
                PortalIsolateConfig.builder()
                        .workerClasspath(workerClasspath)
                        .workerProfile(PortalWorkerProfile.builder().maxHeapBytes(64L * 1024 * 1024).build())
                        .limits(limits)
                        .options(options)
                        .scratch(new PortalScratchPolicy.EphemeralDir())
                        .build();
        IsolatedPortal<DocumentParser> createdPortal = null;
        ExecutorService createdExecutor = null;
        HttpServer createdServer = null;
        try {
            createdPortal = Portals.isolate(DocumentParser.class, "demo.portal.parser.DocumentParserWorker", config);
            createdPortal.warmUp();
            createdExecutor = Executors.newVirtualThreadPerTaskExecutor();
            createdServer = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
            createdServer.setExecutor(createdExecutor);
            createdServer.createContext("/parse", this::handleParse);
            createdServer.createContext("/health", this::handleHealth);
            createdServer.start();
        } catch (Throwable failure) {
            if (createdServer != null) {
                try {
                    createdServer.stop(0);
                } catch (Throwable cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
            }
            if (createdExecutor != null) {
                try {
                    shutdownExecutor(createdExecutor);
                } catch (Throwable cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
            }
            if (createdPortal != null) {
                try {
                    createdPortal.close();
                } catch (Throwable cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
            }
            throw failure;
        }
        this.portal = createdPortal;
        this.executor = createdExecutor;
        this.server = createdServer;
    }

    public int port() {
        return server.getAddress().getPort();
    }

    public URI baseUri() {
        return URI.create("http://127.0.0.1:" + port());
    }

    public PortalServiceHealth health() {
        return portal.health();
    }

    int availableConcurrencyPermits() {
        return concurrency.availablePermits();
    }

    private void handleParse(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"method not allowed\"}");
                return;
            }
            if (!concurrency.tryAcquire()) {
                sendJson(exchange, 429, "{\"error\":\"concurrency limit reached\"}");
                return;
            }
            try {
                byte[] body = readBoundedBody(exchange, maxBodyBytes);
                if (body == null) {
                    sendJson(exchange, 413, "{\"error\":\"request body exceeds limit\"}");
                    return;
                }
                try (PortalBlob blob = PortalBlob.fromBytes(body)) {
                    ParsedDocument parsed = portal.getService().parseImage(blob);
                    sendJson(
                            exchange,
                            200,
                            "{\"format\":\"" + escapeJson(parsed.format())
                                    + "\",\"width\":" + parsed.width()
                                    + ",\"height\":" + parsed.height()
                                    + ",\"sha256Hex\":\"" + escapeJson(parsed.sha256Hex())
                                    + "\",\"scratchBytesWritten\":" + parsed.scratchBytesWritten() + "}");
                } catch (PortalRemoteCallException remote) {
                    sendJson(
                            exchange,
                            422,
                            "{\"error\":\"" + escapeJson(remote.getRemoteMessage())
                                    + "\",\"remoteType\":\"" + escapeJson(remote.getRemoteType()) + "\"}");
                } catch (PortalCallException callFailure) {
                    int status = mapPortalFailureStatus(callFailure);
                    sendJson(
                            exchange,
                            status,
                            "{\"error\":\"" + escapeJson(callFailure.getMessage())
                                    + "\",\"evidence\":\"" + callFailure.getEvidence().name() + "\"}");
                }
            } finally {
                concurrency.release();
            }
        }
    }

    private void handleHealth(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"method not allowed\"}");
                return;
            }
            PortalServiceHealth h = portal.health();
            String pids = h.getWorkerPids().stream().map(String::valueOf).collect(Collectors.joining(","));
            String recycles =
                    h.getDeterministicRecycleCounts().entrySet().stream()
                            .sorted(Map.Entry.comparingByKey())
                            .map(e -> "\"" + e.getKey().name() + "\":" + e.getValue())
                            .collect(Collectors.joining(","));
            String json =
                    "{\"state\":\"" + h.getState().name()
                            + "\",\"workerPids\":[" + pids + "]"
                            + ",\"spawnCount\":" + h.getSpawnCount()
                            + ",\"retirementCount\":" + h.getRetirementCount()
                            + ",\"crashCount\":" + h.getCrashCount()
                            + ",\"standbyHitCount\":" + h.getStandbyHitCount()
                            + ",\"standbyMissCount\":" + h.getStandbyMissCount()
                            + ",\"scaleFromZeroSpawnCount\":" + h.getScaleFromZeroSpawnCount()
                            + ",\"deterministicRecycleCounts\":{" + recycles + "}}";
            sendJson(exchange, 200, json);
        }
    }

    private static int mapPortalFailureStatus(PortalCallException failure) {
        if (failure.getWorkerCrash() != null) {
            return 502;
        }
        if (failure instanceof PortalTimeoutException || isTimeoutFailure(failure)) {
            return 504;
        }
        if (failure.getEvidence() == PortalInvocationEvidence.UNKNOWN_COMPLETION) {
            return 502;
        }
        if (failure.getEvidence() == PortalInvocationEvidence.NOT_STARTED) {
            return 503;
        }
        return 502;
    }

    private static boolean isTimeoutFailure(Throwable failure) {
        Throwable current = failure;
        int depth = 0;
        while (current != null && depth++ < 16) {
            String simpleName = current.getClass().getSimpleName().toLowerCase(Locale.ROOT);
            String msg = current.getMessage() == null ? "" : current.getMessage().toLowerCase(Locale.ROOT);
            if (current instanceof TimeoutException
                    || simpleName.contains("timeout")
                    || msg.contains("timed out")
                    || msg.contains("timeout")) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private static byte[] readBoundedBody(HttpExchange exchange, int limit) throws IOException {
        String header = exchange.getRequestHeaders().getFirst("Content-Length");
        if (header != null) {
            try {
                long declared = Long.parseLong(header.trim());
                if (declared > limit) {
                    return null;
                }
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        try (InputStream in = exchange.getRequestBody();
                ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8_192];
            int total = 0;
            int read;
            while ((read = in.read(buf)) >= 0) {
                total += read;
                if (total > limit) {
                    return null;
                }
                out.write(buf, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String escapeJson(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    public static List<Path> resolveWorkerClasspath() {
        String prop = System.getProperty("demo.portal.workerClasspath", "");
        if (prop.isBlank()) {
            throw new IllegalStateException("Missing -Ddemo.portal.workerClasspath");
        }
        return Arrays.stream(prop.split(File.pathSeparator))
                .filter(s -> !s.isBlank())
                .map(Path::of)
                .toList();
    }

    @Override
    public void close() {
        server.stop(0);
        shutdownExecutor(executor);
        portal.close();
    }

    private static void shutdownExecutor(ExecutorService target) {
        target.shutdown();
        try {
            if (!target.awaitTermination(5, TimeUnit.SECONDS)) {
                target.shutdownNow();
            }
        } catch (InterruptedException interrupted) {
            target.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    public static void main(String[] args) throws Exception {
        boolean demoOnce = false;
        int port = 8080;
        for (int i = 0; i < args.length; i++) {
            if ("--demo-once".equals(args[i])) {
                demoOnce = true;
                port = 0;
            } else if ("--port".equals(args[i]) && i + 1 < args.length) {
                port = Integer.parseInt(args[++i]);
            }
        }
        try (DocumentParserServer server =
                new DocumentParserServer(
                        port,
                        resolveWorkerClasspath(),
                        DEFAULT_MAX_BODY_BYTES,
                        DEFAULT_MAX_CONCURRENT_REQUESTS)) {
            if (demoOnce) {
                runDemoOnce(server);
            } else {
                System.out.println("PORTAL_DOCUMENT_PARSER_LISTENING " + server.baseUri());
                Thread.currentThread().join();
            }
        }
    }

    private static void runDemoOnce(DocumentParserServer server) throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        byte[] escape = "MAZEWALL-ESCAPE-DEMO".getBytes(StandardCharsets.UTF_8);
        HttpResponse<String> escapeResp =
                client.send(
                        HttpRequest.newBuilder(server.baseUri().resolve("/parse"))
                                .POST(HttpRequest.BodyPublishers.ofByteArray(escape))
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
        System.out.println("escape status=" + escapeResp.statusCode() + " body=" + escapeResp.body());
        HttpResponse<String> healthResp =
                client.send(
                        HttpRequest.newBuilder(server.baseUri().resolve("/health")).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
        System.out.println("health status=" + healthResp.statusCode() + " body=" + healthResp.body());
    }
}
