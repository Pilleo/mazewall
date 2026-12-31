package dev.mazewall.sbob.maven.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;
import org.apache.maven.execution.DefaultMavenExecutionRequest;
import org.apache.maven.execution.DefaultMavenExecutionResult;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.logging.Log;
import org.apache.maven.project.MavenProject;
import org.apache.maven.toolchain.Toolchain;
import org.apache.maven.toolchain.ToolchainManager;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.resolution.ArtifactRequest;
import org.eclipse.aether.resolution.ArtifactResolutionException;
import org.eclipse.aether.resolution.ArtifactResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SbobCliRuntimeResolverTest {
    @TempDir
    Path tempDir;

    @Test
    void normalizesPlatformsAndParsesVersions() {
        assertEquals("linux-x64", SbobCliRuntimeResolver.resolvePlatform("Linux", "amd64"));
        assertEquals("linux-x64", SbobCliRuntimeResolver.resolvePlatform("Linux", "x86_64"));
        assertEquals("darwin-aarch64", SbobCliRuntimeResolver.resolvePlatform("Mac OS X", "arm64"));
        assertEquals("windows-x64", SbobCliRuntimeResolver.resolvePlatform("Windows 11", "amd64"));
        assertEquals("linux-riscv64", SbobCliRuntimeResolver.resolvePlatform("FreeBSD", "riscv64"));
        assertFalse(SbobCliRuntimeResolver.readBundledPluginVersion().isBlank());

        assertEquals(25, SbobCliRuntimeResolver.parseMajorFeature("25.0.5.1"));
        assertEquals(17, SbobCliRuntimeResolver.parseMajorFeature("17"));
        assertEquals(8, SbobCliRuntimeResolver.parseMajorFeature("1.8.0_402"));
        assertEquals(-1, SbobCliRuntimeResolver.parseMajorFeature(""));
        assertEquals(-1, SbobCliRuntimeResolver.parseMajorFeature("abc"));
    }

    @Test
    void probesJdkReleaseFile() throws IOException {
        Path jdk25 = createFakeJdk("jdk25", "25.0.2");
        Path jdk21 = createFakeJdk("jdk21", "21.0.4");
        assertEquals(25, SbobCliRuntimeResolver.probeJdkFeatureVersion(jdk25));
        assertEquals(21, SbobCliRuntimeResolver.probeJdkFeatureVersion(jdk21));
        assertEquals(-1, SbobCliRuntimeResolver.probeJdkFeatureVersion(tempDir.resolve("missing")));
    }

    @Test
    void tier1ResolvesExecutableAndValidatesConstraints() throws Exception {
        Path exe = tempDir.resolve("sbob");
        Files.writeString(exe, "#!/bin/sh\n");
        exe.toFile().setExecutable(true);
        Path nonExec = tempDir.resolve("sbob-noexec");
        Files.writeString(nonExec, "x");
        nonExec.toFile().setExecutable(false);
        Path link = tempDir.resolve("sbob-link");
        Files.createSymbolicLink(link, exe);

        SbobCliRuntimeResolver resolver = testResolver(Map.of(), 21);
        SbobCliRuntimeResolver.ResolvedCliCommand cmd = resolver.resolve(baseConfig(exe.toString(), null, null, null, null, null, false, null, null));
        assertEquals(List.of(exe.toAbsolutePath().toString()), cmd.commandPrefix());

        assertThrows(MojoExecutionException.class,
                () -> resolver.resolve(baseConfig(exe.toString(), nonExec.toFile(), null, null, null, null, false, null, null)));
        assertThrows(MojoExecutionException.class,
                () -> resolver.resolve(baseConfig(link.toString(), null, null, null, null, null, false, null, null)));
        assertThrows(MojoExecutionException.class,
                () -> resolver.resolve(baseConfig(nonExec.toString(), null, null, null, null, null, false, null, null)));
    }

    @Test
    void tier1ResolvesCliJarWithDigestAndRejectsBadInputs() throws Exception {
        Path jar = tempDir.resolve("sbob-cli-all.jar");
        Files.writeString(jar, "fake-jar-bytes");
        String sha = sha256Hex(jar);
        Path jdk25 = createFakeJdk("jdk25-t1", "25.0.1");
        Path jdk21 = createFakeJdk("jdk21-t1", "21.0.1");

        SbobCliRuntimeResolver resolver = testResolver(Map.of(), 21);
        SbobCliRuntimeResolver.ResolvedCliCommand ok = resolver.resolve(
                baseConfig(null, jar.toFile(), sha, jdk25.toString(), null, null, false, null, null));
        assertEquals(jdk25.resolve("bin/java").toAbsolutePath().toString(), ok.commandPrefix().get(0));
        assertTrue(ok.commandPrefix().contains("--enable-native-access=ALL-UNNAMED"));
        assertEquals(jar.toAbsolutePath().toString(), ok.commandPrefix().get(ok.commandPrefix().size() - 1));

        assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                baseConfig(null, jar.toFile(), "0".repeat(64), jdk25.toString(), null, null, false, null, null)));
        assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                baseConfig(null, jar.toFile(), "NOTHEX", jdk25.toString(), null, null, false, null, null)));
        assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                baseConfig(null, jar.toFile(), sha, jdk21.toString(), null, null, false, null, null)));
        assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                baseConfig(null, jar.toFile(), sha, null, null, null, false, null, null)));
    }

    @Test
    void tier2ResolvesViaRepositorySystemWithToolchainEnvAndCurrentJvm() throws Exception {
        Path resolvedJar = tempDir.resolve("resolved-cli-all.jar");
        Files.writeString(resolvedJar, "resolved-jar");
        Path jdk25 = createFakeJdk("jdk25-t2", "25.0.3");
        RepositorySystem repoSystem = mockRepositorySystem(resolvedJar, false);
        ToolchainManager tcManager = mockToolchainManager(jdk25);

        // Via JAVA_25_HOME
        SbobCliRuntimeResolver envResolver = testResolver(Map.of("JAVA_25_HOME", jdk25.toString()), 21);
        SbobCliRuntimeResolver.ResolvedCliCommand fromEnv = envResolver.resolve(
                baseConfig(null, null, null, null, null, null, false, repoSystem, null));
        assertEquals(resolvedJar.toAbsolutePath().toString(), fromEnv.commandPrefix().get(fromEnv.commandPrefix().size() - 1));

        // Via ToolchainManager
        SbobCliRuntimeResolver tcResolver = testResolver(Map.of(), 21);
        SbobCliRuntimeResolver.ResolvedCliCommand fromTc = tcResolver.resolve(
                baseConfig(null, null, null, null, null, null, false, repoSystem, tcManager));
        assertTrue(fromTc.sourceDescription().startsWith("maven:dev.mazewall:sbob-cli:jar:all:"));

        // Via PATH
        Path pathDir = jdk25.resolve("bin");
        Files.createDirectories(pathDir);
        Path fakeJava = pathDir.resolve("java");
        Files.writeString(fakeJava, "#!/bin/sh\n");
        fakeJava.toFile().setExecutable(true);
        SbobCliRuntimeResolver pathResolver = testResolver(Map.of("PATH", pathDir.toString()), 21);
        SbobCliRuntimeResolver.ResolvedCliCommand fromPath = pathResolver.resolve(
                baseConfig(null, null, null, null, null, null, false, repoSystem, null));
        assertEquals(resolvedJar.toAbsolutePath().toString(), fromPath.commandPrefix().get(fromPath.commandPrefix().size() - 1));

        // Via current JVM >= 25
        SbobCliRuntimeResolver jvmResolver = testResolver(Map.of(), 25);
        SbobCliRuntimeResolver.ResolvedCliCommand fromJvm = jvmResolver.resolve(
                baseConfig(null, null, null, null, null, null, false, repoSystem, null));
        assertEquals(resolvedJar.toAbsolutePath().toString(), fromJvm.commandPrefix().get(fromJvm.commandPrefix().size() - 1));

        // ArtifactResolutionException falls through to Tier 3 and fails cleanly when cliArchiveSha256 missing
        RepositorySystem failingRepo = mockRepositorySystem(resolvedJar, true);
        assertThrows(MojoExecutionException.class, () -> envResolver.resolve(
                baseConfig(null, null, null, null, null, null, false, failingRepo, null)));
    }

    @Test
    void tier3DownloadsVerifiesCachesAndHonorsSecurityChecks() throws Exception {
        byte[] tarPayload = createRuntimeTarGz(true);
        String goodSha = sha256Hex(tarPayload);
        AtomicInteger hits = new AtomicInteger();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port + "/releases";
        server.createContext("/releases/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(200, tarPayload.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(tarPayload);
            }
        });
        server.createContext("/redir/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
            exchange.getResponseHeaders().add("Location", baseUrl + "/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/badredir/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://example.com/evil.tar.gz");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();
        try {
            SbobCliRuntimeResolver resolver = testResolver(Map.of(), 21);

            // Missing / invalid digest rejected
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, "", false, null, null)));
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, "ABCDEF", false, null, null)));

            // Non-loopback HTTP and userinfo rejected
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, "http://example.com/releases", goodSha, false, null, null)));
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, "https://user:pass@github.com/releases", goodSha, false, null, null)));

            // Offline miss fails closed
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, goodSha, true, null, null)));

            // Digest mismatch fails closed
            assertThrows(MojoExecutionException.class, () -> resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, "a".repeat(64), false, null, null)));
            assertEquals(1, hits.get());

            // Valid download + cache reuse + offline cache hit
            SbobCliRuntimeResolver.ResolvedCliCommand first = resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, goodSha, false, null, null));
            assertTrue(first.sourceDescription().startsWith("download:"));
            Path launcher = Path.of(first.commandPrefix().get(0));
            assertTrue(Files.isExecutable(launcher));
            assertEquals(2, hits.get());

            SbobCliRuntimeResolver.ResolvedCliCommand cached = resolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, goodSha, true, null, null));
            assertTrue(cached.sourceDescription().startsWith("cache:"));
            assertEquals(2, hits.get());

            // Redirect checks on fresh repo cache dir
            SbobCliRuntimeResolver freshResolver = new SbobCliRuntimeResolver(
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
                    new SbobArchiveExtractor(),
                    () -> 21,
                    k -> null,
                    SbobCliRuntimeResolver::probeJdkFeatureVersion,
                    () -> "linux-x64",
                    tempDir.resolve("m2-redir"));
            assertThrows(MojoExecutionException.class, () -> freshResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/badredir", goodSha, false, null, null)));
            SbobCliRuntimeResolver.ResolvedCliCommand redirected = freshResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/redir", goodSha, false, null, null));
            assertTrue(Files.isRegularFile(Path.of(redirected.commandPrefix().get(0))));
            assertTrue(redirected.commandPrefix().get(0).contains(goodSha));
            assertEquals(3, hits.get());

            // URL validation including HTTPS -> http:// loopback redirect downgrade bypass
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl("ftp://github.com/a", null, false));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(" ", null, false));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl("https:///nohost", null, false));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl("not a uri", null, false));
            assertTrue(SbobCliRuntimeResolver.validateReleaseUrl("http://localhost:8080/a", null, false).getHost().equals("localhost"));
            assertTrue(SbobCliRuntimeResolver.validateReleaseUrl("http://[::1]:8080/a", null, false).getHost().equals("[::1]"));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://127.0.0.1:9090/a", java.net.URI.create("http://127.0.0.1:8080/b"), false));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://127.0.0.1:8080/a", null, true));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://localhost:8080/a", null, true));
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://[::1]:8080/a", null, true));
            assertEquals("127.0.0.1", SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://127.0.0.1:8080/a", java.net.URI.create("http://127.0.0.1:8080/b"), true).getHost());
            assertThrows(MojoExecutionException.class, () -> SbobCliRuntimeResolver.validateReleaseUrl(
                    "http://127.0.0.1:9090/a", java.net.URI.create("http://127.0.0.1:8080/b"), true));

            // Unsafe pluginVersion values rejected
            for (String badVer : List.of(".", "..", "1.0..2", "1.0%20", "1.0?x=1", "1.0#frag")) {
                SbobCliRuntimeResolver.ResolverConfig cfg = new SbobCliRuntimeResolver.ResolverConfig(
                        null, null, null, null, baseUrl, goodSha, badVer, new MavenProject(),
                        new MavenSession(null, new DefaultRepositorySystemSession(), new DefaultMavenExecutionRequest(), new DefaultMavenExecutionResult()),
                        null, null, noOpLog());
                assertThrows(MojoExecutionException.class, () -> freshResolver.resolve(cfg));
            }

            // Invalid JAVA_25_HOME warns and falls through; HTTP 404, missing Location, and malformed Location fail cleanly
            byte[] flatTar = createRuntimeTarGz(false);
            String flatSha = sha256Hex(flatTar);
            server.createContext("/flat/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
                exchange.sendResponseHeaders(200, flatTar.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(flatTar);
                }
            });
            server.createContext("/missing/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
            });
            server.createContext("/noloc/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
                exchange.sendResponseHeaders(307, -1);
                exchange.close();
            });
            server.createContext("/badloc/v1.0.0/sbob-cli-1.0.0-linux-x64.tar.gz", exchange -> {
                exchange.getResponseHeaders().add("Location", "http://[::1");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            });
            Path jdk21 = createFakeJdk("jdk21-warn", "21.0.1");
            SbobCliRuntimeResolver flatResolver = new SbobCliRuntimeResolver(
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
                    new SbobArchiveExtractor(),
                    () -> 21,
                    k -> "JAVA_25_HOME".equals(k) ? jdk21.toString() : null,
                    SbobCliRuntimeResolver::probeJdkFeatureVersion,
                    () -> "linux-x64",
                    tempDir.resolve("m2-flat"));
            SbobCliRuntimeResolver.ResolvedCliCommand flat = flatResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/flat", flatSha, false, null, null));
            assertTrue(Files.isExecutable(Path.of(flat.commandPrefix().get(0))));
            assertThrows(MojoExecutionException.class, () -> flatResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/missing", "b".repeat(64), false, null, null)));
            assertThrows(MojoExecutionException.class, () -> flatResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/noloc", "c".repeat(64), false, null, null)));
            assertThrows(MojoExecutionException.class, () -> flatResolver.resolve(
                    baseConfig(null, null, null, null, "http://127.0.0.1:" + port + "/badloc", "d".repeat(64), false, null, null)));

            // Concurrent 4-thread resolve on cold cache avoids OverlappingFileLockException
            Path concurrentRepo = tempDir.resolve("m2-concurrent");
            SbobCliRuntimeResolver concurrentResolver = new SbobCliRuntimeResolver(
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
                    new SbobArchiveExtractor(),
                    () -> 21,
                    k -> null,
                    SbobCliRuntimeResolver::probeJdkFeatureVersion,
                    () -> "linux-x64",
                    concurrentRepo);
            java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(4);
            java.util.concurrent.CountDownLatch startGate = new java.util.concurrent.CountDownLatch(1);
            try {
                List<java.util.concurrent.Future<SbobCliRuntimeResolver.ResolvedCliCommand>> futures = new java.util.ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    futures.add(pool.submit(() -> {
                        startGate.await();
                        return concurrentResolver.resolve(
                                baseConfig(null, null, null, null, baseUrl, goodSha, false, null, null));
                    }));
                }
                startGate.countDown();
                String expectedLauncher = null;
                for (java.util.concurrent.Future<SbobCliRuntimeResolver.ResolvedCliCommand> f : futures) {
                    SbobCliRuntimeResolver.ResolvedCliCommand resolved = f.get();
                    assertTrue(Files.isExecutable(Path.of(resolved.commandPrefix().get(0))));
                    if (expectedLauncher == null) {
                        expectedLauncher = resolved.commandPrefix().get(0);
                    } else {
                        assertEquals(expectedLauncher, resolved.commandPrefix().get(0));
                    }
                }
            } finally {
                pool.shutdownNow();
            }
            assertEquals(4, hits.get());

            // Oversized JDK release file returns -1
            Path hugeJdk = tempDir.resolve("huge-jdk");
            Files.createDirectories(hugeJdk.resolve("bin"));
            Files.writeString(hugeJdk.resolve("release"), "JAVA_VERSION=\"25.0.0\"\n" + "X".repeat(70 * 1024));
            assertEquals(-1, SbobCliRuntimeResolver.probeJdkFeatureVersion(hugeJdk));
            // Symlinked lock file fails closed
            Path symLockRepo = tempDir.resolve("m2-symlock");
            Path symCacheRoot = symLockRepo.resolve("dev/mazewall/sbob-cli-runtime");
            Files.createDirectories(symCacheRoot);
            Path targetDummy = tempDir.resolve("dummy-target");
            Files.writeString(targetDummy, "x");
            Files.createSymbolicLink(symCacheRoot.resolve(".1.0.0-linux-x64-" + goodSha + ".lock"), targetDummy);
            SbobCliRuntimeResolver symLockResolver = new SbobCliRuntimeResolver(
                    HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
                    new SbobArchiveExtractor(),
                    () -> 21,
                    k -> null,
                    SbobCliRuntimeResolver::probeJdkFeatureVersion,
                    () -> "linux-x64",
                    symLockRepo);
            assertThrows(MojoExecutionException.class, () -> symLockResolver.resolve(
                    baseConfig(null, null, null, null, baseUrl, goodSha, false, null, null)));
        } finally {
            server.stop(0);
        }
    }

    private SbobCliRuntimeResolver testResolver(Map<String, String> env, int javaFeature) {
        return new SbobCliRuntimeResolver(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
                new SbobArchiveExtractor(),
                () -> javaFeature,
                env::get,
                SbobCliRuntimeResolver::probeJdkFeatureVersion,
                () -> "linux-x64",
                tempDir.resolve("m2"));
    }

    private SbobCliRuntimeResolver.ResolverConfig baseConfig(
            String cliExecutable,
            java.io.File cliJar,
            String cliJarSha256,
            String javaHome,
            String releaseBaseUrl,
            String cliArchiveSha256,
            boolean offline,
            RepositorySystem repoSystem,
            ToolchainManager tcManager) {
        DefaultRepositorySystemSession repoSession = new DefaultRepositorySystemSession();
        repoSession.setLocalRepositoryManager(null);
        DefaultMavenExecutionRequest request = new DefaultMavenExecutionRequest();
        request.setOffline(offline);
        MavenSession session = new MavenSession(null, repoSession, request, new DefaultMavenExecutionResult());
        MavenProject project = new MavenProject();
        return new SbobCliRuntimeResolver.ResolverConfig(
                cliExecutable,
                cliJar,
                cliJarSha256,
                javaHome,
                releaseBaseUrl,
                cliArchiveSha256,
                "1.0.0",
                project,
                session,
                repoSystem,
                tcManager,
                noOpLog());
    }

    private Path createFakeJdk(String name, String javaVersion) throws IOException {
        Path home = tempDir.resolve(name);
        Files.createDirectories(home.resolve("bin"));
        Files.writeString(home.resolve("release"), "JAVA_VERSION=\"" + javaVersion + "\"\n");
        return home;
    }

    private static RepositorySystem mockRepositorySystem(Path resolvedFile, boolean fail) {
        return (RepositorySystem) Proxy.newProxyInstance(
                RepositorySystem.class.getClassLoader(),
                new Class<?>[] { RepositorySystem.class },
                (proxy, method, args) -> {
                    if ("resolveArtifact".equals(method.getName())) {
                        ArtifactRequest req = (ArtifactRequest) args[1];
                        if (fail) {
                            throw new ArtifactResolutionException(List.of(), "missing");
                        }
                        ArtifactResult res = new ArtifactResult(req);
                        res.setArtifact(new DefaultArtifact("dev.mazewall", "sbob-cli", "all", "jar", "1.0.0")
                                .setFile(resolvedFile.toFile()));
                        return res;
                    }
                    throw new UnsupportedOperationException(method.getName());
                });
    }

    private static ToolchainManager mockToolchainManager(Path jdkHome) {
        Toolchain toolchain = (Toolchain) Proxy.newProxyInstance(
                Toolchain.class.getClassLoader(),
                new Class<?>[] { Toolchain.class },
                (proxy, method, args) -> "findTool".equals(method.getName()) ? jdkHome.resolve("bin/java").toString() : null);
        return (ToolchainManager) Proxy.newProxyInstance(
                ToolchainManager.class.getClassLoader(),
                new Class<?>[] { ToolchainManager.class },
                (proxy, method, args) -> {
                    if ("getToolchainFromBuildContext".equals(method.getName())) {
                        return null;
                    }
                    if ("getToolchains".equals(method.getName())) {
                        return List.of(toolchain);
                    }
                    return null;
                });
    }

    private static byte[] createRuntimeTarGz(boolean wrapTopDir) throws IOException {
        String prefix = wrapTopDir ? "sbob-cli-1.0.0-linux-x64/bin" : "bin";
        byte[] script = "#!/bin/sh\necho ok\n".getBytes(StandardCharsets.UTF_8);
        byte[] header = new byte[512];
        byte[] nameBytes = "sbob".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.length);
        byte[] sizeBytes = String.format("%011o\0", script.length).getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(sizeBytes, 0, header, 124, sizeBytes.length);
        for (int i = 148; i < 156; i++) {
            header[i] = ' ';
        }
        header[156] = '0';
        byte[] prefixBytes = prefix.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(prefixBytes, 0, header, 345, prefixBytes.length);
        long csum = 0L;
        for (byte b : header) {
            csum += b & 0xFF;
        }
        byte[] csumBytes = String.format("%06o\0 ", csum).getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(csumBytes, 0, header, 148, csumBytes.length);

        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(raw)) {
            gzos.write(header);
            gzos.write(script);
            int pad = 512 - (script.length % 512);
            if (pad < 512) {
                gzos.write(new byte[pad]);
            }
            gzos.write(new byte[1024]);
        }
        return raw.toByteArray();
    }

    private static String sha256Hex(Path path) throws Exception {
        return sha256Hex(Files.readAllBytes(path));
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    static Log noOpLog() {
        return (Log) Proxy.newProxyInstance(
                Log.class.getClassLoader(),
                new Class<?>[] { Log.class },
                (proxy, method, args) -> {
                    if (method.getReturnType() == boolean.class) {
                        return Boolean.FALSE;
                    }
                    return null;
                });
    }
}
