package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ClasspathDirSealer
import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobWaivers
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
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class SbobRealHelidonSeIntegrationTest {
    @Test
    fun `enforces real Helidon 4 SE virtual-thread WebServer under Stage K0 and K1`(
        @TempDir tmp: Path,
    ) {
        val agentJar = RealMicronautAotHarness.requireAgentJar()
        val compileSupportJar = RealMicronautAotHarness.requireCompileSupportJar()
        val helidonLibs = RealMicronautAotHarness.resolveJars("sbob.helidon.seClasspath")
        val paths = RealMicronautAotHarness.createFixturePaths(tmp)

        val unsealedDir = buildHelidonDist(tmp, helidonLibs, compileSupportJar)
        val sealedDir = tmp.resolve("helidon-dist-sealed")
        val options =
            GeneratorOptions(
                packagingLayout = PackagingLayout.CLASSPATH_DIR,
                profileName = "helidon-orders-se",
                landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                waivers = helidonWaivers(),
                referenceDateUtc = LocalDate.of(2026, 12, 25),
                assertVendor = true,
            )
        val result = ClasspathDirSealer.sealClasspathDir(unsealedDir, sealedDir, options)
        val profile = result.jvmProfile
        assertEquals("helidon", profile.subject.frameworkMetadata["framework"])
        assertFalse("com/acme/helidon/DeadRceGadget" in result.callGraph.reachableClasses)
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

        val caps = RealMicronautAotHarness.assumeKernelReady(requireLandlock = false)
        val useLandlock = caps.landlockSupported && caps.landlockAbiVersion >= 1
        val cp = "${sealedDir.resolve("classes")}${File.pathSeparator}${sealedDir.resolve("resources")}${File.pathSeparator}${sealedDir.resolve("libs")}/*"
        RealMicronautAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                launchArgs = listOf("-cp", cp, "com.acme.helidon.HelidonMain"),
                paths = paths,
                useLandlockWriteAllowlist = useLandlock,
            ).use { server ->
                assertEquals("HELIDON_OK", httpGet(server, "/hello"))
                val encodedRead = URLEncoder.encode(paths.readableFile.toString(), StandardCharsets.UTF_8)
                assertEquals(
                    "COMPUTE=HELLO|ENCLAVE_READ_BLOCKED|HOST_READ=HOST_CONTEXT_READ_OK",
                    httpGet(server, "/enclave?value=hello&readPath=$encodedRead"),
                )
                assertEquals("EXEC_BLOCKED", httpGet(server, "/probe/exec"))
                val encodedPoison = URLEncoder.encode("com.acme.helidon.DeadRceGadget", StandardCharsets.UTF_8)
                assertEquals("POISON_BLOCKED", httpGet(server, "/probe/poison?className=$encodedPoison"))
                assertEquals("BIND_BLOCKED", httpGet(server, "/probe/bind-denied"))
                if (useLandlock) {
                    val encodedDenied = URLEncoder.encode(paths.deniedWriteFile.toString(), StandardCharsets.UTF_8)
                    assertEquals("WRITE_BLOCKED", httpGet(server, "/probe/write-denied?path=$encodedDenied"))
                    assertFalse(Files.exists(paths.deniedWriteFile))
                }
            }
    }

    private fun buildHelidonDist(
        tmp: Path,
        helidonLibs: List<Path>,
        compileSupportJar: Path,
    ): Path {
        val srcDir = Files.createDirectories(tmp.resolve("helidon-src"))
        val unsealedDir = Files.createDirectories(tmp.resolve("helidon-dist-unsealed"))
        val classesDir = Files.createDirectories(unsealedDir.resolve("classes"))
        val resourcesDir = Files.createDirectories(unsealedDir.resolve("resources"))
        val libsDir = Files.createDirectories(unsealedDir.resolve("libs"))

        val javaFiles =
            helidonSources().map { (rel, content) ->
                val target = srcDir.resolve(rel)
                target.parent?.let(Files::createDirectories)
                Files.writeString(target, content, StandardCharsets.UTF_8)
                target
            }
        val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "System Java compiler unavailable" }
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(javaFiles)
            val cp = helidonLibs.plusElement(compileSupportJar).joinToString(File.pathSeparator)
            val options = listOf("--release", "25", "-classpath", cp, "-d", classesDir.toString())
            val ok = compiler.getTask(null, fm, diagnostics, options, null, units).call()
            if (!ok) {
                throw AssertionError("Helidon javac compilation failed:\n${diagnostics.diagnostics.joinToString("\n")}")
            }
        }
        val metaInf = Files.createDirectories(resourcesDir.resolve("META-INF"))
        Files.writeString(
            metaInf.resolve("MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.helidon.HelidonMain\n\n",
            StandardCharsets.UTF_8,
        )
        val helidonMeta = Files.createDirectories(metaInf.resolve("helidon"))
        Files.writeString(helidonMeta.resolve("service-registry.json"), "[]\n", StandardCharsets.UTF_8)
        for (jar in helidonLibs) {
            Files.copy(jar, libsDir.resolve(jar.fileName), StandardCopyOption.REPLACE_EXISTING)
        }
        return unsealedDir
    }

    private fun httpGet(
        server: RealMicronautAotHarness.RunningServer,
        pathAndQuery: String,
    ): String {
        val req =
            HttpRequest
                .newBuilder(URI.create("${server.baseUrl}$pathAndQuery"))
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build()
        val res = server.http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        assertEquals(200, res.statusCode(), "GET $pathAndQuery returned ${res.statusCode()}: ${res.body()}\nLogs:\n${server.logs()}")
        return res.body()
    }

    private fun helidonWaivers(): SbobWaivers =
        SbobWaivers(
            waivers =
                listOf(
                    SbobWaivers.WaiverEntry(
                        id = "TEST-H-EXEC-LOOKUP-01",
                        caller = "com/acme/helidon/HelidonMain#probeExec()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising runtime NO_EXEC enforcement in Helidon 4 SE",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-H-BIND-LOOKUP-01",
                        caller = "com/acme/helidon/HelidonMain#probeBindDenied()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising Stage K1 NET_BIND_LISTEN drop in Helidon 4 SE",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-H-POISON-FORNAME-01",
                        caller = "com/acme/helidon/HelidonMain#probePoison(Ljava/lang/String;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Class.forName probe exercising SbobClassFileTransformer poison in Helidon 4 SE",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-H-ENCLAVE-READ-01",
                        caller = "com/acme/helidon/Orders__ServiceDescriptor#sanitizeAndProbeRead(Ljava/lang/String;Ljava/nio/file/Path;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising @SbobScope enclave FS_READ denial in Helidon 4 SE",
                        expiresOnUtc = "2028-12-31",
                    ),
                ),
        )

    private fun helidonSources(): Map<String, String> =
        mapOf(
            "com/acme/helidon/Orders__ServiceDescriptor.java" to
                """
                package com.acme.helidon;

                import dev.mazewall.sbob.annotations.SbobScope;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.nio.charset.Charset;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.util.Locale;

                public class Orders__ServiceDescriptor {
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
            "com/acme/helidon/HelidonMain.java" to
                """
                package com.acme.helidon;

                import io.helidon.webserver.WebServer;
                import dev.mazewall.sbob.agent.SbobAgent;
                import java.io.IOException;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.net.ServerSocket;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.util.concurrent.CountDownLatch;

                public class HelidonMain {
                    public static void main(String[] args) throws InterruptedException {
                        Orders__ServiceDescriptor orders = new Orders__ServiceDescriptor();
                        WebServer server = WebServer.builder()
                            .host("127.0.0.1")
                            .port(0)
                            .routing(routing -> routing
                                .get("/hello", (req, res) -> res.send("HELIDON_OK"))
                                .get("/enclave", (req, res) -> {
                                    String value = req.query().first("value").orElse("");
                                    String readPath = req.query().first("readPath").orElse("");
                                    String enclaveResult = SbobAgent.executeEnclave(
                                        "pure-compute-enclave",
                                        () -> orders.sanitizeAndProbeRead(value, Path.of(readPath))
                                    );
                                    String hostRead;
                                    try {
                                        hostRead = Files.readString(Path.of(readPath), StandardCharsets.UTF_8).trim();
                                    } catch (IOException ex) {
                                        hostRead = "HOST_READ_FAILED:" + ex.getClass().getSimpleName();
                                    }
                                    res.send(enclaveResult + "|HOST_READ=" + hostRead);
                                })
                                .get("/probe/exec", (req, res) -> res.send(probeExec()))
                                .get("/probe/poison", (req, res) -> res.send(probePoison(req.query().first("className").orElse(""))))
                                .get("/probe/bind-denied", (req, res) -> res.send(probeBindDenied()))
                                .get("/probe/write-denied", (req, res) -> res.send(probeWriteDenied(req.query().first("path").orElse("")))))
                            .build()
                            .start();
                        SbobAgent.enterSteadyState();
                        System.out.println("READY_PORT=" + server.port());
                        System.out.flush();
                        new CountDownLatch(1).await();
                    }

                    private static String probeExec() {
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

                    private static String probePoison(String className) {
                        try {
                            Class.forName(className, true, HelidonMain.class.getClassLoader());
                            return "POISON_ALLOWED";
                        } catch (LinkageError | ClassNotFoundException | SecurityException ex) {
                            return "POISON_BLOCKED";
                        }
                    }

                    private static String probeWriteDenied(String path) {
                        try {
                            Files.writeString(Path.of(path), "escape", StandardCharsets.UTF_8);
                            return "WRITE_ALLOWED";
                        } catch (IOException | SecurityException ex) {
                            return "WRITE_BLOCKED";
                        }
                    }

                    private static String probeBindDenied() {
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
                """.trimIndent(),
            "com/acme/helidon/DeadRceGadget.java" to
                """
                package com.acme.helidon;

                import java.io.IOException;

                public class DeadRceGadget {
                    public static Process trigger() throws IOException {
                        return Runtime.getRuntime().exec(new String[]{"id"});
                    }
                }
                """.trimIndent(),
        )
}
