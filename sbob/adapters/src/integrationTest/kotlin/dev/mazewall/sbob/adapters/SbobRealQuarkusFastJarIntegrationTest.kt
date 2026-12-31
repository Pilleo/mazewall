package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.runtime.ArchiveLayoutDetector
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobWaivers
import io.quarkus.bootstrap.runner.SerializedApplication
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.Duration
import java.time.LocalDate
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class SbobRealQuarkusFastJarIntegrationTest {
    @Test
    fun `enforces authentic Quarkus fast-jar launched via quarkus-run jar and RunnerClassLoader`(
        @TempDir tmp: Path,
    ) {
        val agentJar = RealMicronautAotHarness.requireAgentJar()
        val compileSupportJar = RealMicronautAotHarness.requireCompileSupportJar()
        val fastJarLibs = RealMicronautAotHarness.resolveJars("sbob.quarkus.fastJarClasspath")
        val paths = RealMicronautAotHarness.createFixturePaths(tmp)

        val unsealedApp = buildQuarkusFastJar(tmp, fastJarLibs, compileSupportJar)
        val sealedApp = tmp.resolve("quarkus-app-sealed")
        val options =
            GeneratorOptions(
                packagingLayout = PackagingLayout.CLASSPATH_DIR,
                profileName = "quarkus-orders-fast-jar",
                landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                waivers = quarkusWaivers(),
                referenceDateUtc = LocalDate.of(2026, 12, 25),
                assertVendor = true,
            )
        val result = ClasspathDirSealer.sealClasspathDir(unsealedApp, sealedApp, options)
        val profile = result.jvmProfile
        assertEquals("quarkus", profile.subject.frameworkMetadata["framework"])
        assertFalse("com/acme/quarkus/DeadRceGadget" in result.callGraph.reachableClasses)
        val enclave = profile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertNotNull(enclave, "Expected pure-compute-enclave in scopedEntrypoints")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(enclave).deniedEffects)
        val processExecSecured =
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied ||
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.steadyStatePostStartupDrop
        assertTrue(
            processExecSecured,
            "Expected PROCESS_EXEC denied; required=${profile.processEffects.required}, drops=${profile.processEffects.steadyStatePostStartupDrop}",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in profile.processEffects.steadyStatePostStartupDrop,
            "Expected NET_BIND_LISTEN steady-state drop; required=${profile.processEffects.required}, drops=${profile.processEffects.steadyStatePostStartupDrop}",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_ACCEPT in profile.processEffects.required,
            "Expected NET_ACCEPT required; required=${profile.processEffects.required}",
        )

        val quarkusRunJar = sealedApp.resolve("quarkus-run.jar")
        val (detectedLayout, detectedRoot) = ArchiveLayoutDetector.detectFromClasspath(quarkusRunJar.toString())
        assertEquals(PackagingLayout.CLASSPATH_DIR, detectedLayout)
        assertEquals(sealedApp.toAbsolutePath().normalize(), detectedRoot)

        val caps = RealMicronautAotHarness.assumeKernelReady(requireLandlock = false)
        val useLandlock = caps.landlockSupported && caps.landlockAbiVersion >= 1
        RealMicronautAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                launchArgs = listOf("-jar", quarkusRunJar.toString()),
                paths = paths,
                useLandlockWriteAllowlist = useLandlock,
            ).use { server ->
                assertEquals("QUARKUS_OK", httpGet(server, "/hello"))
                assertEquals("io.quarkus.bootstrap.runner.RunnerClassLoader", httpGet(server, "/loader"))
                val encodedRead = URLEncoder.encode(paths.readableFile.toString(), StandardCharsets.UTF_8)
                assertEquals(
                    "COMPUTE=HELLO|ENCLAVE_READ_BLOCKED|HOST_READ=HOST_CONTEXT_READ_OK",
                    httpGet(server, "/enclave?value=hello&readPath=$encodedRead"),
                )
                assertEquals("EXEC_BLOCKED", httpGet(server, "/probe/exec"))
                val encodedPoison = URLEncoder.encode("com.acme.quarkus.DeadRceGadget", StandardCharsets.UTF_8)
                assertEquals("POISON_BLOCKED", httpGet(server, "/probe/poison?className=$encodedPoison"))
                assertEquals("BIND_BLOCKED", httpGet(server, "/probe/bind-denied"))
                if (useLandlock) {
                    val encodedDenied = URLEncoder.encode(paths.deniedWriteFile.toString(), StandardCharsets.UTF_8)
                    assertEquals("WRITE_BLOCKED", httpGet(server, "/probe/write-denied?path=$encodedDenied"))
                    assertFalse(Files.exists(paths.deniedWriteFile))
                }
            }
    }

    private fun buildQuarkusFastJar(
        tmp: Path,
        fastJarLibs: List<Path>,
        compileSupportJar: Path,
    ): Path {
        val srcDir = Files.createDirectories(tmp.resolve("quarkus-src"))
        val classesDir = Files.createDirectories(tmp.resolve("quarkus-classes"))
        compileSources(srcDir, classesDir, fastJarLibs, compileSupportJar)

        val appRoot = Files.createDirectories(tmp.resolve("quarkus-app"))
        val libBoot = Files.createDirectories(appRoot.resolve("lib/boot"))
        val libMain = Files.createDirectories(appRoot.resolve("lib/main"))
        val appDir = Files.createDirectories(appRoot.resolve("app"))
        val quarkusDir = Files.createDirectories(appRoot.resolve("quarkus"))

        val bootJarPaths = mutableListOf<Path>()
        val mainJarPaths = mutableListOf<Path>()
        for (jar in fastJarLibs) {
            val name = jar.fileName.toString()
            val isMain = name.startsWith("netty-") || name.startsWith("sbob-annotations")
            val destDir = if (isMain) libMain else libBoot
            val dest = destDir.resolve(name)
            Files.copy(jar, dest, StandardCopyOption.REPLACE_EXISTING)
            if (isMain) {
                mainJarPaths.add(dest)
            } else {
                bootJarPaths.add(dest)
            }
        }

        val ordersJar = appDir.resolve("quarkus-orders.jar")
        packageFilteredClasses(classesDir, ordersJar) { rel -> !rel.startsWith("io/quarkus/runner/") }
        val generatedBytecodeJar = quarkusDir.resolve("generated-bytecode.jar")
        packageFilteredClasses(classesDir, generatedBytecodeJar) { rel -> rel.startsWith("io/quarkus/runner/") }

        val appDat = quarkusDir.resolve("quarkus-application.dat")
        Files.newOutputStream(appDat).use { out ->
            SerializedApplication.write(
                out,
                "io.quarkus.runner.GeneratedMain",
                appRoot,
                listOf(generatedBytecodeJar, ordersJar) + mainJarPaths,
                emptyList(),
            )
        }

        val quarkusRunJar = appRoot.resolve("quarkus-run.jar")
        val bootClassPath = bootJarPaths.sorted().joinToString(" ") { appRoot.relativize(it).invariantSeparatorsPathString }
        val manifest =
            java.util.jar.Manifest().apply {
                mainAttributes[java.util.jar.Attributes.Name.MANIFEST_VERSION] = "1.0"
                mainAttributes[java.util.jar.Attributes.Name.MAIN_CLASS] = "io.quarkus.bootstrap.runner.QuarkusEntryPoint"
                mainAttributes[java.util.jar.Attributes.Name.CLASS_PATH] = bootClassPath
            }
        JarOutputStream(Files.newOutputStream(quarkusRunJar), manifest).close()
        return appRoot
    }

    private fun compileSources(
        srcDir: Path,
        classesDir: Path,
        fastJarLibs: List<Path>,
        compileSupportJar: Path,
    ) {
        val javaFiles =
            quarkusSources().map { (rel, content) ->
                val target = srcDir.resolve(rel)
                target.parent?.let(Files::createDirectories)
                Files.writeString(target, content, StandardCharsets.UTF_8)
                target
            }
        val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "System Java compiler unavailable" }
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(javaFiles)
            val cp = fastJarLibs.plusElement(compileSupportJar).joinToString(File.pathSeparator)
            val options = listOf("--release", "25", "-classpath", cp, "-d", classesDir.toString())
            val ok = compiler.getTask(null, fm, diagnostics, options, null, units).call()
            if (!ok) {
                throw AssertionError("Quarkus javac compilation failed:\n${diagnostics.diagnostics.joinToString("\n")}")
            }
        }
    }

    private fun packageFilteredClasses(
        classesDir: Path,
        targetJar: Path,
        predicate: (String) -> Boolean,
    ) {
        JarOutputStream(Files.newOutputStream(targetJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            Files.walk(classesDir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) }
                    .sorted()
                    .forEach { file ->
                        val rel = classesDir.relativize(file).invariantSeparatorsPathString
                        if (predicate(rel)) {
                            jos.putNextEntry(JarEntry(rel))
                            jos.write(Files.readAllBytes(file))
                            jos.closeEntry()
                        }
                    }
            }
        }
    }

    private fun httpGet(
        server: RealMicronautAotHarness.RunningServer,
        pathAndQuery: String,
    ): String {
        val req =
            HttpRequest
                .newBuilder(URI.create("${server.baseUrl}$pathAndQuery"))
                .version(java.net.http.HttpClient.Version.HTTP_1_1)
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build()
        val res =
            try {
                server.http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
            } catch (ex: Throwable) {
                throw AssertionError("GET $pathAndQuery failed (${ex.message})\nLogs:\n${server.logs()}", ex)
            }
        assertEquals(200, res.statusCode(), "GET $pathAndQuery returned ${res.statusCode()}: ${res.body()}\nLogs:\n${server.logs()}")
        return res.body()
    }

    private fun quarkusWaivers(): SbobWaivers =
        SbobWaivers(
            waivers =
                listOf(
                    SbobWaivers.WaiverEntry(
                        id = "TEST-Q-EXEC-LOOKUP-01",
                        caller = "com/acme/quarkus/OrdersHttpHandler#probeExec()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising runtime NO_EXEC enforcement in Quarkus fast-jar",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-Q-BIND-LOOKUP-01",
                        caller = "com/acme/quarkus/OrdersHttpHandler#probeBindDenied()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising Stage K1 NET_BIND_LISTEN drop in Quarkus fast-jar",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-Q-POISON-FORNAME-01",
                        caller = "com/acme/quarkus/OrdersHttpHandler#probePoison(Ljava/lang/String;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Class.forName probe exercising SbobClassFileTransformer poison in Quarkus fast-jar",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-Q-ENCLAVE-READ-01",
                        caller = "com/acme/quarkus/OrdersService_Bean#sanitizeAndProbeRead(Ljava/lang/String;Ljava/nio/file/Path;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising @SbobScope enclave FS_READ denial in Quarkus fast-jar",
                        expiresOnUtc = "2028-12-31",
                    ),
                ),
        )

    private fun quarkusSources(): Map<String, String> =
        quarkusRunnerSources() +
            mapOf(
                "com/acme/quarkus/OrdersHttpHandler.java" to quarkusHandlerSource(),
            )

    private fun quarkusRunnerSources(): Map<String, String> =
        mapOf(
            "io/quarkus/runner/ApplicationImpl.java" to
                """
                package io.quarkus.runner;

                import com.acme.quarkus.OrdersHttpHandler;
                import com.acme.quarkus.OrdersService_Bean;
                import dev.mazewall.sbob.agent.SbobAgent;
                import io.netty.bootstrap.ServerBootstrap;
                import io.netty.channel.Channel;
                import io.netty.channel.ChannelInitializer;
                import io.netty.channel.nio.NioEventLoopGroup;
                import io.netty.channel.socket.SocketChannel;
                import io.netty.channel.socket.nio.NioServerSocketChannel;
                import io.netty.handler.codec.http.HttpObjectAggregator;
                import io.netty.handler.codec.http.HttpServerCodec;
                import java.net.InetSocketAddress;

                public class ApplicationImpl {
                    public static void start() throws Exception {
                        OrdersService_Bean service = new OrdersService_Bean();
                        NioEventLoopGroup group = new NioEventLoopGroup(1);
                        ServerBootstrap bootstrap = new ServerBootstrap()
                            .group(group)
                            .channelFactory(NioServerSocketChannel::new)
                            .childHandler(new ChannelInitializer<SocketChannel>() {
                                @Override
                                protected void initChannel(SocketChannel ch) {
                                    ch.pipeline().addLast(
                                        new HttpServerCodec(),
                                        new HttpObjectAggregator(65536),
                                        new OrdersHttpHandler(service)
                                    );
                                }
                            });
                        Channel channel = bootstrap.bind("127.0.0.1", 0).sync().channel();
                        int port = ((InetSocketAddress) channel.localAddress()).getPort();
                        SbobAgent.enterSteadyState();
                        System.out.println("READY_PORT=" + port);
                        System.out.flush();
                        channel.closeFuture().sync();
                        group.shutdownGracefully();
                    }
                }
                """.trimIndent(),
            "io/quarkus/runner/GeneratedMain.java" to
                """
                package io.quarkus.runner;

                public class GeneratedMain {
                    public static void main(String[] args) throws Exception {
                        ApplicationImpl.start();
                    }
                }
                """.trimIndent(),
            "com/acme/quarkus/OrdersService_Bean.java" to
                """
                package com.acme.quarkus;

                import dev.mazewall.sbob.annotations.SbobScope;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.nio.charset.Charset;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.util.Locale;

                public class OrdersService_Bean {
                    @SbobScope(id = "pure-compute-enclave")
                    public String sanitizeAndProbeRead(String input, Path readPath) {
                        String computed = input == null ? "" : input.trim().toUpperCase(Locale.ROOT);
                        String readOutcome;
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle readString = lookup.findStatic(
                                Files.class,
                                "readString",
                                MethodType.methodType(String.class, Path.class, Charset.class)
                            );
                            readString.invoke(readPath, StandardCharsets.UTF_8);
                            readOutcome = "ENCLAVE_READ_ALLOWED";
                        } catch (Throwable ex) {
                            readOutcome = "ENCLAVE_READ_BLOCKED";
                        }
                        return "COMPUTE=" + computed + "|" + readOutcome;
                    }
                }
                """.trimIndent(),
            "com/acme/quarkus/DeadRceGadget.java" to
                """
                package com.acme.quarkus;

                import java.io.IOException;

                public class DeadRceGadget {
                    public static Process trigger() throws IOException {
                        return Runtime.getRuntime().exec(new String[]{"id"});
                    }
                }
                """.trimIndent(),
        )

    private fun quarkusHandlerSource(): String =
        """
                package com.acme.quarkus;

                import dev.mazewall.sbob.agent.SbobAgent;
                import io.netty.buffer.Unpooled;
                import io.netty.channel.ChannelFutureListener;
                import io.netty.channel.ChannelHandlerContext;
                import io.netty.channel.SimpleChannelInboundHandler;
                import io.netty.handler.codec.http.DefaultFullHttpResponse;
                import io.netty.handler.codec.http.FullHttpRequest;
                import io.netty.handler.codec.http.HttpHeaderNames;
                import io.netty.handler.codec.http.HttpResponseStatus;
                import io.netty.handler.codec.http.HttpVersion;
                import io.netty.handler.codec.http.QueryStringDecoder;
                import java.io.IOException;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.net.ServerSocket;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;

                public class OrdersHttpHandler extends SimpleChannelInboundHandler<FullHttpRequest> {
                    private final OrdersService_Bean service;

                    public OrdersHttpHandler(OrdersService_Bean service) {
                        this.service = service;
                    }

                    @Override
                    protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest req) {
                        QueryStringDecoder decoder = new QueryStringDecoder(req.uri());
                        String path = decoder.path();
                        String body = switch (path) {
                            case "/hello" -> "QUARKUS_OK";
                            case "/loader" -> OrdersService_Bean.class.getClassLoader().getClass().getName();
                            case "/enclave" -> runEnclave(param(decoder, "value"), param(decoder, "readPath"));
                            case "/probe/exec" -> probeExec();
                            case "/probe/poison" -> probePoison(param(decoder, "className"));
                            case "/probe/bind-denied" -> probeBindDenied();
                            case "/probe/write-denied" -> probeWriteDenied(param(decoder, "path"));
                            default -> "NOT_FOUND";
                        };
                        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                        HttpResponseStatus status = "NOT_FOUND".equals(body) ? HttpResponseStatus.NOT_FOUND : HttpResponseStatus.OK;
                        DefaultFullHttpResponse response = new DefaultFullHttpResponse(
                            HttpVersion.HTTP_1_1, status, Unpooled.wrappedBuffer(bytes)
                        );
                        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=UTF-8");
                        response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, bytes.length);
                        ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
                    }

                    @Override
                    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                        cause.printStackTrace(System.err);
                        System.err.flush();
                        ctx.close();
                    }

                    private static String param(QueryStringDecoder decoder, String key) {
                        var values = decoder.parameters().get(key);
                        return values == null || values.isEmpty() ? "" : values.getFirst();
                    }

                    private String runEnclave(String value, String readPath) {
                        String enclaveResult = SbobAgent.executeEnclave(
                            "pure-compute-enclave",
                            () -> service.sanitizeAndProbeRead(value, Path.of(readPath))
                        );
                        String hostRead;
                        try {
                            hostRead = Files.readString(Path.of(readPath), StandardCharsets.UTF_8).trim();
                        } catch (IOException ex) {
                            hostRead = "HOST_READ_FAILED:" + ex.getClass().getSimpleName();
                        }
                        return enclaveResult + "|HOST_READ=" + hostRead;
                    }

                    private String probeExec() {
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle start = lookup.findVirtual(ProcessBuilder.class, "start", MethodType.methodType(Process.class));
                            Process proc = (Process) start.invoke(new ProcessBuilder("/bin/true"));
                            proc.waitFor();
                            return "EXEC_ALLOWED";
                        } catch (Throwable ex) {
                            return "EXEC_BLOCKED";
                        }
                    }

                    private String probePoison(String className) {
                        try {
                            Class.forName(className, true, OrdersHttpHandler.class.getClassLoader());
                            return "POISON_ALLOWED";
                        } catch (LinkageError | ClassNotFoundException | SecurityException ex) {
                            return "POISON_BLOCKED";
                        }
                    }

                    private String probeWriteDenied(String path) {
                        try {
                            Files.writeString(Path.of(path), "escape", StandardCharsets.UTF_8);
                            return "WRITE_ALLOWED";
                        } catch (IOException | SecurityException ex) {
                            return "WRITE_BLOCKED";
                        }
                    }

                    private String probeBindDenied() {
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle ctor = lookup.findConstructor(ServerSocket.class, MethodType.methodType(void.class, int.class));
                            try (ServerSocket socket = (ServerSocket) ctor.invoke(0)) {
                                return "BIND_ALLOWED:" + socket.getLocalPort();
                            }
                        } catch (Throwable ex) {
                            return "BIND_BLOCKED";
                        }
                    }
                }
                """.trimIndent()
}
