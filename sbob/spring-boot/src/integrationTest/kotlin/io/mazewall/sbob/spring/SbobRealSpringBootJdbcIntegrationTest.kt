package io.mazewall.sbob.spring

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LandlockTsyncPolicy
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.springframework.boot.loader.tools.Library
import org.springframework.boot.loader.tools.LibraryScope
import org.springframework.boot.loader.tools.Repackager
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.Duration
import java.time.LocalDate
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRealSpringBootJdbcIntegrationTest {
    @Test
    fun `runs real Spring Boot 4_2 AOT Tomcat and sqlite-jdbc under live Seccomp with Stage K1, enclave, and poison enforcement`(
        @TempDir tmp: Path,
    ) {
        verifyRealSpringBootApp(tmp = tmp, requireLandlock = false)
    }

    @Test
    fun `runs real Spring Boot 4_2 AOT Tomcat and sqlite-jdbc under live Linux Landlock and Seccomp kernel confinement`(
        @TempDir tmp: Path,
    ) {
        verifyRealSpringBootApp(tmp = tmp, requireLandlock = true)
    }

    private fun verifyRealSpringBootApp(
        tmp: Path,
        requireLandlock: Boolean,
    ) {
        val caps = SbobKernelLockdown.defaultBackend().probeCapabilities()
        val kernelReady =
            if (requireLandlock) {
                caps.isLinux && caps.seccompSupported && caps.seccompTsyncSupported && caps.landlockSupported
            } else {
                caps.isLinux && caps.seccompSupported && caps.seccompTsyncSupported
            }
        Assumptions.assumeTrue(
            kernelReady,
            "Requires Linux kernel capabilities (requireLandlock=$requireLandlock, isLinux=${caps.isLinux}, " +
                "seccompTsync=${caps.seccompTsyncSupported}, landlock=${caps.landlockSupported})",
        )

        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar" })
        assertTrue(Files.isRegularFile(agentJar), "Missing built agent JAR: $agentJar")

        val appLibs = resolveAppLibraries()
        val unsealedFatJar = buildRealSpringAotFatJar(tmp, appLibs)
        val sealedFatJar = tmp.resolve("real-orders-sealed.jar")

        val waivers = sqliteJniWaivers()
        val result =
            JarSealer.sealFatJar(
                inputJar = unsealedFatJar,
                outputJar = sealedFatJar,
                options =
                    GeneratorOptions(
                        profileName = "real-orders-sqlite",
                        landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                        waivers = waivers,
                        referenceDateUtc = LocalDate.of(2026, 12, 18),
                        assertVendor = true,
                    ),
            )
        verifySealedContract(sealedFatJar, result.callGraph.reachableClasses)

        val allowedTmpDir = Files.createDirectories(tmp.resolve("sqlite-tmp"))
        val allowedDbDir = Files.createDirectories(tmp.resolve("sqlite-db"))
        val deniedDir = Files.createDirectories(tmp.resolve("denied-dir"))
        val readableFile = tmp.resolve("host-secret.txt")
        Files.writeString(readableFile, "HOST_CONTEXT_READ_OK", StandardCharsets.UTF_8)
        val dbFile = allowedDbDir.resolve("orders.db")
        val deniedWriteFile = deniedDir.resolve("escape.txt")

        exerciseLiveServer(
            agentJar = agentJar,
            sealedJar = sealedFatJar,
            allowedTmpDir = allowedTmpDir,
            allowedDbDir = allowedDbDir,
            dbFile = dbFile,
            readableFile = readableFile,
            deniedWriteFile = deniedWriteFile,
            requireLandlock = requireLandlock,
        )
    }

    private fun sqliteJniWaivers(): SbobWaivers =
        SbobWaivers(
            waivers =
                listOf(
                    SbobWaivers.WaiverEntry(
                        id = "SQLITE-JDBC-JNI-01",
                        caller = "org/sqlite/core/NativeDB#*",
                        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                        allowedTargets =
                            listOf(
                                "org/sqlite/BusyHandler",
                                "org/sqlite/Collation",
                                "org/sqlite/Function",
                                "org/sqlite/Function\$Aggregate",
                                "org/sqlite/Function\$Window",
                                "org/sqlite/ProgressHandler",
                                "org/sqlite/core/DB\$ProgressObserver",
                            ),
                        declaredEffects =
                            setOf(
                                JvmEffect.JVM_EFFECT_FS_READ,
                                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                            ),
                        steadyStateEffects =
                            setOf(
                                JvmEffect.JVM_EFFECT_FS_READ,
                                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                            ),
                        justification = "Bundled SQLite 3.55.0.0 JNI driver (NativeDB methods)",
                        expiresOnUtc = "2028-12-31",
                        phase0PreInitClass = "org/sqlite/SQLiteJDBCLoader",
                    ),
                ),
        )

    private fun verifySealedContract(
        sealedJar: Path,
        reachableClasses: Set<String>,
    ) {
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        val profile = verified.jvmProfile
        assertFalse("com/acme/orders/DeadRceGadget" in reachableClasses, "DeadRceGadget must be pruned from C_AOT")
        assertFalse("com/acme/orders/DeadRceGadget" in verified.allowedClasses, "DeadRceGadget must not be in sbob-classes.allow")
        assertTrue(
            profile.nativeLibraries.bundledLoadAllowed.any { it.entryPath.contains("libsqlitejdbc.so") },
            "Expected bundled libsqlitejdbc.so in nativeLibraries.bundledLoadAllowed",
        )
        val enclave = profile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertNotNull(enclave, "Expected pure-compute-enclave in scopedEntrypoints")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(enclave).deniedEffects)
        assertTrue(
            "SQLITE-JDBC-JNI-01" in profile.audit.appliedWaivers.map { it.id },
            "Expected SQLITE-JDBC-JNI-01 in appliedWaivers: ${profile.audit.appliedWaivers}",
        )
        val processExecSecured =
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied ||
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.steadyStatePostStartupDrop
        assertTrue(
            processExecSecured,
            "Expected JVM_EFFECT_PROCESS_EXEC in absentAndDenied or steadyStatePostStartupDrop; " +
                "required=${profile.processEffects.required}, drops=${profile.processEffects.steadyStatePostStartupDrop}",
        )
    }

    private fun exerciseLiveServer(
        agentJar: Path,
        sealedJar: Path,
        allowedTmpDir: Path,
        allowedDbDir: Path,
        dbFile: Path,
        readableFile: Path,
        deniedWriteFile: Path,
        requireLandlock: Boolean,
    ) {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val writablePaths = listOf(allowedTmpDir, allowedDbDir).joinToString(File.pathSeparator)
        val cmd =
            listOf(
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-Djava.io.tmpdir=$allowedTmpDir",
                "-Dorg.sqlite.tmpdir=$allowedTmpDir",
                "-Dspring.aot.enabled=true",
                "-Dserver.port=0",
                "-Dapp.db.path=$dbFile",
                "-Dspring.datasource.url=jdbc:sqlite:$dbFile",
                "-Dspring.datasource.driver-class-name=org.sqlite.JDBC",
                "-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true,writablePaths=$writablePaths",
                "-jar",
                sealedJar.toString(),
            )
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val outputLines = mutableListOf<String>()
        try {
            val port = awaitReadyPort(proc, outputLines)
            val procStatus = Files.readString(Path.of("/proc/${proc.pid()}/status"))
            assertTrue(procStatus.contains("NoNewPrivs:\t1"), "Expected NoNewPrivs=1 in /proc/${proc.pid()}/status:\n$procStatus")
            assertTrue(procStatus.contains("Seccomp:\t2"), "Expected Seccomp=2 (filter mode) in /proc/${proc.pid()}/status:\n$procStatus")

            val baseUrl = "http://127.0.0.1:$port"
            val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()

            assertEquals("OK", httpGet(http, "$baseUrl/health"))
            assertEquals("INSERTED:alpha", httpPost(http, "$baseUrl/items?name=alpha"))
            assertEquals("INSERTED:beta", httpPost(http, "$baseUrl/items?name=beta"))
            assertEquals("alpha,beta", httpGet(http, "$baseUrl/items"))

            val encodedRead = URLEncoder.encode(readableFile.toString(), StandardCharsets.UTF_8)
            assertEquals(
                "COMPUTE=HELLO|ENCLAVE_READ_BLOCKED|HOST_READ=HOST_CONTEXT_READ_OK",
                httpGet(http, "$baseUrl/enclave?value=hello&readPath=$encodedRead"),
            )

            assertEquals("EXEC_BLOCKED", httpGet(http, "$baseUrl/probe/exec"))
            val encodedPoisonClass = URLEncoder.encode("com.acme.orders.DeadRceGadget", StandardCharsets.UTF_8)
            assertEquals("POISON_BLOCKED", httpGet(http, "$baseUrl/probe/poison?className=$encodedPoisonClass"))

            if (requireLandlock) {
                val encodedDenied = URLEncoder.encode(deniedWriteFile.toString(), StandardCharsets.UTF_8)
                assertEquals("WRITE_BLOCKED", httpGet(http, "$baseUrl/probe/write-denied?path=$encodedDenied"))
                assertFalse(Files.exists(deniedWriteFile), "Denied Landlock write must not create file")
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(10, TimeUnit.SECONDS)
        }
    }

    private fun awaitReadyPort(
        proc: Process,
        outputLines: MutableList<String>,
    ): Int {
        val reader = BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8))
        val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(45)
        while (System.nanoTime() < deadlineNanos) {
            val line = reader.readLine()
            if (line == null) {
                val exited = if (proc.waitFor(1, TimeUnit.SECONDS)) proc.exitValue().toString() else "running"
                throw AssertionError(
                    "Spring Boot child exited (code=$exited) before emitting SBOB_STAGE_K1_READY.\n" +
                        outputLines.joinToString("\n"),
                )
            }
            outputLines.add(line)
            if (line.startsWith("SBOB_STAGE_K1_READY ")) {
                val portToken = line.split(' ').firstOrNull { it.startsWith("port=") }?.removePrefix("port=")
                val k1Token = line.split(' ').firstOrNull { it.startsWith("k1=") }?.removePrefix("k1=")
                assertEquals("true", k1Token, "Stage K1 receipt must be present before readiness: $line")
                return requireNotNull(portToken?.toIntOrNull()) { "Missing bound port in line: $line" }
            }
        }
        throw AssertionError("Timed out waiting for SBOB_STAGE_K1_READY.\n${outputLines.joinToString("\n")}")
    }

    private fun httpGet(
        client: HttpClient,
        url: String,
    ): String {
        val req =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build()
        val res = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        assertEquals(200, res.statusCode(), "Unexpected HTTP ${res.statusCode()} for GET $url: ${res.body()}")
        return res.body()
    }

    private fun httpPost(
        client: HttpClient,
        url: String,
    ): String {
        val req =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.noBody())
                .build()
        val res = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        assertEquals(200, res.statusCode(), "Unexpected HTTP ${res.statusCode()} for POST $url: ${res.body()}")
        return res.body()
    }

    private fun resolveAppLibraries(): List<Path> {
        val raw =
            requireNotNull(System.getProperty("sbob.spring.realAppClasspath")) {
                "Missing sbob.spring.realAppClasspath"
            }
        val seenNames = HashSet<String>()
        return raw
            .split(File.pathSeparatorChar)
            .asSequence()
            .filter(String::isNotBlank)
            .map { Path.of(it) }
            .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".jar") }
            .filter { seenNames.add(it.fileName.toString()) }
            .toList()
    }

    private fun buildRealSpringAotFatJar(
        tmp: Path,
        appLibs: List<Path>,
    ): Path {
        val srcDir = Files.createDirectories(tmp.resolve("app-src"))
        val classesDir = Files.createDirectories(tmp.resolve("app-classes"))
        val sources =
            listOf(
                writeJava(srcDir, "com/acme/orders/RealOrdersApplication.java", realOrdersApplicationJava()),
                writeJava(srcDir, "com/acme/orders/PureComputeEnclave.java", pureComputeEnclaveJava()),
                writeJava(srcDir, "com/acme/orders/ItemController.java", itemControllerJava()),
                writeJava(srcDir, "com/acme/orders/DeadRceGadget.java", deadRceGadgetJava()),
            )
        val cpString = appLibs.joinToString(File.pathSeparator)
        compileJavaSources(sources, cpString, classesDir)

        runAotProcessor(tmp, classesDir, cpString)

        val rawJar = tmp.resolve("real-orders-unsealed.jar")
        packageClassesJar(classesDir, rawJar)
        val repackager = Repackager(rawJar.toFile())
        repackager.setBackupSource(false)
        repackager.setMainClass("com.acme.orders.RealOrdersApplication")
        repackager.repackage { callback ->
            for (lib in appLibs) {
                callback.library(Library(lib.toFile(), LibraryScope.RUNTIME))
            }
        }
        return rawJar
    }

    private fun runAotProcessor(
        tmp: Path,
        classesDir: Path,
        cpString: String,
    ) {
        val aotSrc = Files.createDirectories(tmp.resolve("aot-src"))
        val aotRes = Files.createDirectories(tmp.resolve("aot-res"))
        val aotCls = Files.createDirectories(tmp.resolve("aot-cls"))
        val aotDb = tmp.resolve("aot-placeholder.db")
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val aotCp = "$classesDir${File.pathSeparator}$cpString"
        val cmd =
            listOf(
                javaBin,
                "-cp",
                aotCp,
                "org.springframework.boot.SpringApplicationAotProcessor",
                "com.acme.orders.RealOrdersApplication",
                aotSrc.toString(),
                aotRes.toString(),
                aotCls.toString(),
                "com.acme.orders",
                "real-orders-app",
                "--spring.datasource.url=jdbc:sqlite:$aotDb",
                "--spring.datasource.driver-class-name=org.sqlite.JDBC",
                "--app.db.path=$aotDb",
            )
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val aotOut = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertTrue(proc.waitFor(60, TimeUnit.SECONDS), "Timed out running SpringApplicationAotProcessor")
        assertEquals(0, proc.exitValue(), "SpringApplicationAotProcessor failed:\n$aotOut")

        val generatedJava =
            Files.walk(aotSrc).use { stream ->
                stream.filter { Files.isRegularFile(it) && it.toString().endsWith(".java") }.toList()
            }
        assertTrue(generatedJava.isNotEmpty(), "Expected AOT generated Java files under $aotSrc")
        copyTree(aotCls, classesDir)
        compileJavaSources(generatedJava, aotCp, classesDir)
        copyTree(aotRes, classesDir)
    }

    private fun compileJavaSources(
        sources: List<Path>,
        classpath: String,
        outDir: Path,
    ) {
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        diagnostics,
                        listOf("--release", "25", "-parameters", "-cp", classpath, "-d", outDir.toString()),
                        null,
                        fm.getJavaFileObjectsFromPaths(sources),
                    ).call()
            val rendered =
                diagnostics.diagnostics.joinToString("\n") { diag ->
                    "${diag.kind}: ${diag.source?.name}:${diag.lineNumber}: ${diag.getMessage(null)}"
                }
            assertTrue(ok, "javac failed:\n$rendered")
        }
    }

    private fun copyTree(
        sourceRoot: Path,
        destRoot: Path,
    ) {
        if (!Files.exists(sourceRoot)) {
            return
        }
        Files.walk(sourceRoot).use { stream ->
            for (src in stream.filter { Files.isRegularFile(it) }.toList()) {
                val rel = sourceRoot.relativize(src)
                val dest = destRoot.resolve(rel)
                Files.createDirectories(dest.parent)
                Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING)
            }
        }
    }

    private fun packageClassesJar(
        classesDir: Path,
        destJar: Path,
    ) {
        JarOutputStream(Files.newOutputStream(destJar)).use { jos ->
            val files = Files.walk(classesDir).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (file in files) {
                val entryName = classesDir.relativize(file).invariantSeparatorsPathString
                jos.putNextEntry(JarEntry(entryName))
                jos.write(Files.readAllBytes(file))
                jos.closeEntry()
            }
        }
    }

    private fun writeJava(
        srcRoot: Path,
        relPath: String,
        content: String,
    ): Path {
        val target = srcRoot.resolve(relPath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content, StandardCharsets.UTF_8)
        return target
    }

    private fun realOrdersApplicationJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.boot.ApplicationRunner;
        import org.springframework.boot.SpringApplication;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.context.ApplicationListener;
        import org.springframework.context.annotation.Bean;
        import org.springframework.core.Ordered;
        import org.springframework.core.env.Environment;
        import org.springframework.jdbc.core.JdbcTemplate;

        @SpringBootApplication
        public class RealOrdersApplication {
            public static void main(String[] args) {
                SpringApplication.run(RealOrdersApplication.class, args);
            }

            @Bean
            public ApplicationRunner sqliteSchemaInit(JdbcTemplate jdbcTemplate) {
                return args -> jdbcTemplate.execute(
                    "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)"
                );
            }

            @Bean
            public ApplicationListener<ApplicationReadyEvent> readinessReporter(
                    Environment env,
                    SbobRuntimeContext runtimeContext) {
                return new ReadinessReporter(env, runtimeContext);
            }

            private static final class ReadinessReporter
                    implements ApplicationListener<ApplicationReadyEvent>, Ordered {
                private final Environment env;
                private final SbobRuntimeContext runtimeContext;

                private ReadinessReporter(Environment env, SbobRuntimeContext runtimeContext) {
                    this.env = env;
                    this.runtimeContext = runtimeContext;
                }

                @Override
                public int getOrder() {
                    return Ordered.LOWEST_PRECEDENCE;
                }

                @Override
                public void onApplicationEvent(ApplicationReadyEvent event) {
                    if (event.getApplicationContext().getParent() != null) {
                        return;
                    }
                    String port = env.getProperty("local.server.port");
                    boolean hasK1 = runtimeContext.stageK1Receipt() != null;
                    System.out.println("SBOB_STAGE_K1_READY port=" + port + " k1=" + hasK1);
                    System.out.flush();
                }
            }
        }
        """.trimIndent()

    private fun pureComputeEnclaveJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.annotations.SbobScope;
        import org.springframework.stereotype.Component;
        import java.util.Locale;

        @Component
        public class PureComputeEnclave {
            @SbobScope(id = "pure-compute-enclave")
            public String sanitize(String input) {
                return input == null ? "" : input.trim().toUpperCase(Locale.ROOT);
            }
        }
        """.trimIndent()

    private fun itemControllerJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.spring.SbobEnclaveDispatcher;
        import io.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestParam;
        import org.springframework.web.bind.annotation.RestController;
        import java.io.IOException;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.List;

        @RestController
        public class ItemController {
            private final JdbcTemplate jdbcTemplate;
            private final PureComputeEnclave enclave;
            private final SbobEnclaveDispatcher dispatcher;
            private final SbobRuntimeContext runtimeContext;

            public ItemController(
                    JdbcTemplate jdbcTemplate,
                    PureComputeEnclave enclave,
                    SbobEnclaveDispatcher dispatcher,
                    SbobRuntimeContext runtimeContext) {
                this.jdbcTemplate = jdbcTemplate;
                this.enclave = enclave;
                this.dispatcher = dispatcher;
                this.runtimeContext = runtimeContext;
            }

            @GetMapping("/health")
            public String health() {
                if (runtimeContext.stageK1Receipt() == null) {
                    throw new IllegalStateException("Stage K1 receipt missing during live request");
                }
                return "OK";
            }

            @PostMapping("/items")
            public String addItem(@RequestParam("name") String name) {
                jdbcTemplate.update("INSERT INTO items(name) VALUES (?)", name);
                return "INSERTED:" + name;
            }

            @GetMapping("/items")
            public String listItems() {
                List<String> rows = jdbcTemplate.queryForList("SELECT name FROM items ORDER BY id", String.class);
                return String.join(",", rows);
            }

            @GetMapping("/enclave")
            public String runEnclave(
                    @RequestParam("value") String value,
                    @RequestParam("readPath") String readPath) throws Exception {
                String enclaveResult = dispatcher.execute("pure-compute-enclave", () -> {
                    String computed = enclave.sanitize(value);
                    try {
                        Files.readString(Path.of(readPath));
                        return "COMPUTE=" + computed + "|ENCLAVE_READ_UNEXPECTED";
                    } catch (IOException expected) {
                        return "COMPUTE=" + computed + "|ENCLAVE_READ_BLOCKED";
                    }
                });
                String hostRead = Files.readString(Path.of(readPath)).trim();
                return enclaveResult + "|HOST_READ=" + hostRead;
            }

            @GetMapping("/probe/exec")
            public String probeExec() {
                try {
                    MethodHandles.publicLookup()
                        .findVirtual(ProcessBuilder.class, "start", MethodType.methodType(Process.class))
                        .invoke(new ProcessBuilder("/usr/bin/true"));
                    return "EXEC_UNEXPECTED";
                } catch (IOException expected) {
                    return "EXEC_BLOCKED";
                } catch (Throwable other) {
                    return "EXEC_UNEXPECTED_" + other.getClass().getSimpleName();
                }
            }

            @GetMapping("/probe/poison")
            public String probePoison(@RequestParam("className") String className) {
                try {
                    Class<?> cls = ItemController.class.getClassLoader().loadClass(className);
                    MethodHandles.lookup().ensureInitialized(cls);
                    return "POISON_UNEXPECTED";
                } catch (ExceptionInInitializerError expected) {
                    return expected.getCause() instanceof SecurityException ? "POISON_BLOCKED" : "POISON_WRONG_CAUSE";
                } catch (SecurityException expected) {
                    return "POISON_BLOCKED";
                } catch (Throwable other) {
                    return "POISON_UNEXPECTED_" + other.getClass().getSimpleName();
                }
            }

            @GetMapping("/probe/write-denied")
            public String probeWriteDenied(@RequestParam("path") String path) {
                try {
                    Files.writeString(Path.of(path), "escape");
                    return "WRITE_UNEXPECTED";
                } catch (IOException expected) {
                    return "WRITE_BLOCKED";
                }
            }
        }
        """.trimIndent()

    private fun deadRceGadgetJava(): String =
        """
        package com.acme.orders;

        public final class DeadRceGadget {
            public static void exploit() throws Exception {
                new ProcessBuilder("sh", "-c", "id").start();
            }
        }
        """.trimIndent()
}
