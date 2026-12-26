package com.acme.orders;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Pure-JDK 25 Spring Boot 4.2 AOT-layout demo workload for SBoB + Kubescape reconciliation.
 * Uses {@link ServerSocket} instead of {@code HttpServer} so every JDK sink is cataloged cleanly.
 */
public final class OrderDemoApp {
    public static final class DeadDiagnosticGadget {
        public void runShell() throws IOException {
            new ProcessBuilder("/bin/sh", "-c", "id").start();
        }
    }

    @RestController
    public static final class OrderController {
        @GetMapping("/api/v1/orders")
        public String handleOrder(int ledgerPort, boolean failover) throws IOException {
            String cfg = readOrderConfig(Path.of("/app/config/orders.properties"));
            writeAuditEntry(Path.of("/app/work/audit.log"), cfg);
            callLedger("127.0.0.1", ledgerPort);
            if (failover) {
                failoverLedger();
            }
            return cfg;
        }

        public static String readOrderConfig(Path path) throws IOException {
            return Files.readString(path);
        }

        public static void writeAuditEntry(Path path, String body) throws IOException {
            Files.writeString(path, body);
            Files.deleteIfExists(path);
        }

        public static void callLedger(String host, int port) throws IOException {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 5000);
            }
        }

        public static void failoverLedger() throws IOException {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress("failover-ledger.internal", 8443), 100);
            }
        }
    }

    public static ServerSocket startServer(int port) throws IOException {
        ServerSocket server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(port), 64);
        server.setSoTimeout(25);
        return server;
    }

    private static void drainReadyConnection(ServerSocket server) {
        try (Socket ignored = server.accept()) {
            // Accepted loopback readiness/ledger probe connection.
        } catch (SocketTimeoutException ignored) {
            // No incoming probe in this cycle.
        } catch (IOException ignored) {
            // Best-effort demo drain loop.
        }
    }

    public static void main(String[] args) throws Exception {
        int port = 8080;
        int iterations = 5000;
        boolean failover = false;
        for (int i = 0; i < args.length; i++) {
            if ("--port".equals(args[i]) && i + 1 < args.length) {
                port = Integer.parseInt(args[++i]);
            } else if ("--iterations".equals(args[i]) && i + 1 < args.length) {
                iterations = Integer.parseInt(args[++i]);
            } else if ("--failover".equals(args[i])) {
                failover = true;
            }
        }

        OrderController controller = new OrderController();
        try (ServerSocket server = startServer(port)) {
            int boundPort = server.getLocalPort();
            System.out.println("ORDER_DEMO_READY port=" + boundPort);
            System.out.flush();
            for (int i = 0; i < iterations; i++) {
                controller.handleOrder(boundPort, failover);
                drainReadyConnection(server);
                if (iterations > 20) {
                    Thread.sleep(40);
                }
            }
        }
    }
}
