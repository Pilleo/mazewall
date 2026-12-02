package fixture;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** One loopback-only child JVM and one persistent HTTP/1.1 client per benchmark fork. */
final class PersistentDigestHttp implements AutoCloseable {
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
    private final Process child;
    private final HttpClient client;
    private final URI endpoint;
    private String connection;

    private PersistentDigestHttp(Process child, HttpClient client, URI endpoint) {
        this.child = child;
        this.client = client;
        this.endpoint = endpoint;
    }

    static PersistentDigestHttp start(Path directory) throws Exception {
        Path ready = directory.resolve("http-ready");
        String route = "/digest/" + UUID.randomUUID();
        var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-Xmx64m", "-cp", System.getProperty("java.class.path"),
            PersistentDigestHttp.class.getName(), ready.toString(), route)
            .redirectErrorStream(true).redirectOutput(directory.resolve("http-child.log").toFile()).start();
        try {
            int port = awaitPort(child, ready);
            return new PersistentDigestHttp(child, newClient(), URI.create("http://127.0.0.1:" + port + route));
        } catch (Exception | Error failure) {
            try {
                retire(child);
            } catch (Exception cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    private static int awaitPort(Process child, Path ready) throws IOException, InterruptedException {
        long started = System.nanoTime();
        while (child.isAlive() && System.nanoTime() - started < TimeUnit.SECONDS.toNanos(5)) {
            if (Files.exists(ready)) return Integer.parseInt(Files.readString(ready));
            Thread.sleep(10);
        }
        throw new IOException("HTTP digest child did not publish readiness: " + child.pid());
    }

    byte[] digest(byte[] input) throws IOException, InterruptedException {
        var response = send(client, input);
        String peer = response.headers().firstValue("X-Digest-Peer-Port")
            .orElseThrow(() -> new IOException("missing HTTP digest connection identity"));
        if (connection == null) connection = peer;
        if (!connection.equals(peer)) throw new IOException("HTTP digest client did not reuse its connection");
        return response.body();
    }

    static HttpClient newClient() {
        return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .proxy(HttpClient.Builder.NO_PROXY).connectTimeout(REQUEST_TIMEOUT).build();
    }

    byte[] digest(HttpClient pooledClient, byte[] input) throws IOException, InterruptedException {
        return send(pooledClient, input).body();
    }

    private HttpResponse<byte[]> send(HttpClient transport, byte[] input) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(endpoint).timeout(REQUEST_TIMEOUT)
            .header("Content-Type", "application/octet-stream")
            .POST(HttpRequest.BodyPublishers.ofByteArray(input)).build();
        var response = transport.send(request, HttpResponse.BodyHandlers.ofByteArray());
        var headers = response.headers();
        if (response.statusCode() != 200 || response.version() != HttpClient.Version.HTTP_1_1
            || !headers.firstValue("X-Digest-Pid").orElse("").equals(Long.toString(child.pid()))) {
            throw new IOException("invalid HTTP digest child reply");
        }
        return response;
    }

    long pid() {
        return child.pid();
    }

    @Override
    public void close() throws Exception {
        try {
            client.shutdownNow();
            if (!client.awaitTermination(REQUEST_TIMEOUT)) throw new IOException("HTTP digest client did not terminate");
        } finally {
            retire(child);
        }
    }

    private static void retire(Process child) throws IOException, InterruptedException {
        try {
            child.getOutputStream().close();
            if (!child.waitFor(5, TimeUnit.SECONDS)) throw new IOException("HTTP digest child did not exit after EOF");
            if (child.exitValue() != 0) throw new IOException("HTTP digest child exited with " + child.exitValue());
        } finally {
            if (child.isAlive()) {
                child.destroyForcibly();
                if (!child.waitFor(5, TimeUnit.SECONDS)) throw new IOException("HTTP digest child is still alive");
            }
        }
    }

    public static void main(String[] args) throws Exception {
        Path ready = Path.of(args[0]);
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 1);
        try {
            // HttpServer's default executor runs handlers serially on its background thread.
            server.createContext(args[1], exchange -> serve(exchange, args[1]));
            server.start();
            Path unpublished = ready.resolveSibling("http-ready.tmp");
            Files.writeString(unpublished, Integer.toString(server.getAddress().getPort()));
            Files.move(unpublished, ready, StandardCopyOption.ATOMIC_MOVE);
            while (System.in.read() != -1) {
                // The parent owns the child's lifetime through this pipe.
            }
        } finally {
            server.stop(0);
        }
    }

    private static void serve(HttpExchange exchange, String route) throws IOException {
        try (exchange) {
            if (!exchange.getRequestURI().getPath().equals(route) || !exchange.getRequestMethod().equals("POST")) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            byte[] input = exchange.getRequestBody().readNBytes(JavaDigestConsumer.MAX_INPUT_BYTES + 1);
            if (input.length > JavaDigestConsumer.MAX_INPUT_BYTES) {
                exchange.sendResponseHeaders(413, -1);
                return;
            }
            byte[] digest;
            try {
                digest = MessageDigest.getInstance("SHA-256").digest(input);
            } catch (NoSuchAlgorithmException missing) {
                throw new IOException("SHA-256 unavailable", missing);
            }
            exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
            exchange.getResponseHeaders().set("X-Digest-Pid", Long.toString(ProcessHandle.current().pid()));
            exchange.getResponseHeaders().set("X-Digest-Peer-Port", Integer.toString(exchange.getRemoteAddress().getPort()));
            exchange.sendResponseHeaders(200, digest.length);
            exchange.getResponseBody().write(digest);
        }
    }
}
