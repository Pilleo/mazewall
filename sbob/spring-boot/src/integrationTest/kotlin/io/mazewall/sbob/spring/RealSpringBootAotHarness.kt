package io.mazewall.sbob.spring

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LandlockTsyncPolicy
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions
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
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object RealSpringBootAotHarness {
    data class FixturePaths(
        val allowedTmpDir: Path,
        val allowedDbDir: Path,
        val dbFile: Path,
        val readableFile: Path,
        val deniedWriteFile: Path,
    )

    data class RunningServer(
        val process: Process,
        val port: Int,
        val baseUrl: String,
        val http: HttpClient,
        private val outputLines: MutableList<String>,
    ) : AutoCloseable {
        fun logs(): String =
            synchronized(outputLines) {
                outputLines.joinToString("\n")
            }

        override fun close() {
            process.destroyForcibly()
            process.waitFor(10, TimeUnit.SECONDS)
        }
    }

    data class SealedBuild(
        val sealedJar: Path,
        val verified: VerifiedSealBundle,
        val reachableClasses: Set<String>,
        val canonicalContentSha256: String,
    )

    fun assumeKernelReady(requireLandlock: Boolean): KernelCapabilities {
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
        return caps
    }

    fun requireAgentJar(): Path {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar" })
        assertTrue(Files.isRegularFile(agentJar), "Missing built agent JAR: $agentJar")
        return agentJar
    }

    fun resolveAppLibraries(propertyName: String): List<Path> {
        val raw =
            requireNotNull(System.getProperty(propertyName)) {
                "Missing $propertyName"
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

    // ALLOW_SECCOMP_FALLBACK_PRE_V8 is strictly a test-fixture opt-in for Linux 6.x devboxes and CI runners;
    // production W2 path-scoped Stage K1 defaults to REQUIRE_TSYNC_FOR_PATH_SCOPED_K1 (Linux 7.0+ Landlock ABI v8+).
    fun fixtureGeneratorOptions(
        layout: PackagingLayout,
        profileName: String,
        waivers: SbobWaivers = SbobWaivers(),
        metadataRepos: List<Path> = emptyList(),
    ): GeneratorOptions =
        GeneratorOptions(
            packagingLayout = layout,
            profileName = profileName,
            landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
            waivers = waivers,
            metadataRepos = metadataRepos,
            referenceDateUtc = LocalDate.of(2026, 12, 18),
            assertVendor = true,
        )

    fun sqliteJniWaivers(): SbobWaivers =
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

    fun withProbeExecWaiver(
        controllerInternalName: String,
        base: SbobWaivers = SbobWaivers(),
    ): SbobWaivers =
        base.copy(
            waivers =
                base.waivers +
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-EXEC-LOOKUP-01",
                        caller = "$controllerInternalName#probeExec()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification =
                            "Test-only MethodHandles.Lookup.findVirtual probe intentionally bypassing static " +
                                "ProcessBuilder.start reachability to exercise runtime NO_EXEC_HOTSPOT enforcement",
                        expiresOnUtc = "2028-12-31",
                    ),
        )

    fun createFixturePaths(tmp: Path): FixturePaths {
        val allowedTmpDir = Files.createDirectories(tmp.resolve("app-tmp"))
        val allowedDbDir = Files.createDirectories(tmp.resolve("app-db"))
        val deniedDir = Files.createDirectories(tmp.resolve("denied-dir"))
        val readableFile = tmp.resolve("host-secret.txt")
        Files.writeString(readableFile, "HOST_CONTEXT_READ_OK", StandardCharsets.UTF_8)
        return FixturePaths(
            allowedTmpDir = allowedTmpDir,
            allowedDbDir = allowedDbDir,
            dbFile = allowedDbDir.resolve("orders.db"),
            readableFile = readableFile,
            deniedWriteFile = deniedDir.resolve("escape.txt"),
        )
    }

    fun buildAndSealFatJar(
        tmp: Path,
        appLibs: List<Path>,
        javaSources: Map<String, String>,
        mainClass: String,
        appName: String,
        aotArgs: List<String>,
        options: GeneratorOptions,
        sealedJarName: String = "$appName-sealed.jar",
        extraResources: Map<String, String> = emptyMap(),
    ): SealedBuild {
        val srcDir = Files.createDirectories(tmp.resolve("app-src"))
        val classesDir = Files.createDirectories(tmp.resolve("app-classes"))
        val sources = javaSources.map { (rel, content) -> writeJava(srcDir, rel, content) }
        val cpString = appLibs.joinToString(File.pathSeparator)
        compileJavaSources(sources, cpString, classesDir)
        for ((relPath, content) in extraResources) {
            writeJava(classesDir, relPath, content)
        }
        runAotProcessor(tmp, classesDir, cpString, mainClass, appName, aotArgs)

        val unsealedJar = tmp.resolve("$appName-unsealed.jar")
        packageClassesJar(classesDir, unsealedJar)
        val repackager = Repackager(unsealedJar.toFile())
        repackager.setBackupSource(false)
        repackager.setMainClass(mainClass)
        repackager.repackage { callback ->
            for (lib in appLibs) {
                callback.library(Library(lib.toFile(), LibraryScope.RUNTIME))
            }
        }

        val sealedJar = tmp.resolve(sealedJarName)
        val result = JarSealer.sealFatJar(inputJar = unsealedJar, outputJar = sealedJar, options = options)
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        return SealedBuild(sealedJar, verified, result.callGraph.reachableClasses, result.canonicalContentSha256)
    }

    fun verifyCommonProfileInvariants(
        verified: VerifiedSealBundle,
        reachableClasses: Set<String>,
        deadGadgetClass: String = "com/acme/orders/DeadRceGadget",
    ) {
        val profile = verified.jvmProfile
        assertFalse(deadGadgetClass in reachableClasses, "$deadGadgetClass must be pruned from C_AOT")
        assertFalse(deadGadgetClass in verified.allowedClasses, "$deadGadgetClass must not be in sbob-classes.allow")
        val enclave = profile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertNotNull(enclave, "Expected pure-compute-enclave in scopedEntrypoints")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(enclave).deniedEffects)
        val processExecSecured =
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied ||
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.steadyStatePostStartupDrop
        assertTrue(
            processExecSecured,
            "Expected JVM_EFFECT_PROCESS_EXEC in absentAndDenied or steadyStatePostStartupDrop; " +
                "required=${profile.processEffects.required}, drops=${profile.processEffects.steadyStatePostStartupDrop}",
        )
    }

    fun startConfinedServer(
        agentJar: Path,
        agentExtraArgs: String,
        appJvmArgs: List<String>,
        launchArgs: List<String>,
        paths: FixturePaths,
        writableDirs: List<Path> = listOf(paths.allowedTmpDir, paths.allowedDbDir),
    ): RunningServer {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val writablePaths = writableDirs.joinToString(File.pathSeparator)
        val cmd =
            buildList {
                add(javaBin)
                add("--enable-native-access=ALL-UNNAMED")
                add("-Djava.io.tmpdir=${paths.allowedTmpDir}")
                add("-Dspring.aot.enabled=true")
                add("-Dserver.port=0")
                addAll(appJvmArgs)
                add("-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true$agentExtraArgs,writablePaths=$writablePaths")
                addAll(launchArgs)
            }
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val outputLines = mutableListOf<String>()
        val readyFuture = java.util.concurrent.CompletableFuture<Int>()
        val drainer =
            Thread {
                drainProcessOutput(proc, outputLines, readyFuture)
            }.apply {
                isDaemon = true
                name = "sbob-test-server-log-drainer"
                start()
            }
        val port = awaitReadyPort(readyFuture, outputLines, drainer)
        val procStatus = Files.readString(Path.of("/proc/${proc.pid()}/status"))
        assertTrue(procStatus.contains("NoNewPrivs:\t1"), "Expected NoNewPrivs=1 in /proc/${proc.pid()}/status:\n$procStatus")
        assertTrue(procStatus.contains("Seccomp:\t2"), "Expected Seccomp=2 (filter mode) in /proc/${proc.pid()}/status:\n$procStatus")
        val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()
        return RunningServer(proc, port, "http://127.0.0.1:$port", http, outputLines)
    }

    fun verifySecurityProbes(
        http: HttpClient,
        baseUrl: String,
        paths: FixturePaths,
        requireLandlock: Boolean,
        deadGadgetBinaryName: String = "com.acme.orders.DeadRceGadget",
    ) {
        val encodedRead = URLEncoder.encode(paths.readableFile.toString(), StandardCharsets.UTF_8)
        assertEquals(
            "COMPUTE=HELLO|ENCLAVE_READ_BLOCKED|HOST_READ=HOST_CONTEXT_READ_OK",
            httpGet(http, "$baseUrl/enclave?value=hello&readPath=$encodedRead"),
        )
        assertEquals("EXEC_BLOCKED", httpGet(http, "$baseUrl/probe/exec"))
        val encodedPoisonClass = URLEncoder.encode(deadGadgetBinaryName, StandardCharsets.UTF_8)
        assertEquals("POISON_BLOCKED", httpGet(http, "$baseUrl/probe/poison?className=$encodedPoisonClass"))

        if (requireLandlock) {
            val encodedDenied = URLEncoder.encode(paths.deniedWriteFile.toString(), StandardCharsets.UTF_8)
            assertEquals("WRITE_BLOCKED", httpGet(http, "$baseUrl/probe/write-denied?path=$encodedDenied"))
            assertFalse(Files.exists(paths.deniedWriteFile), "Denied Landlock write must not create file")
        }
    }

    fun httpGetResponse(
        client: HttpClient,
        url: String,
        basicAuth: Pair<String, String>? = null,
    ): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).GET()
        basicAuth?.let { (u, p) -> builder.header("Authorization", basicAuthHeader(u, p)) }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    fun httpGet(
        client: HttpClient,
        url: String,
        basicAuth: Pair<String, String>? = null,
    ): String {
        val res = httpGetResponse(client, url, basicAuth)
        assertEquals(200, res.statusCode(), "Unexpected HTTP ${res.statusCode()} for GET $url: ${res.body()}")
        return res.body()
    }

    fun httpPost(
        client: HttpClient,
        url: String,
        basicAuth: Pair<String, String>? = null,
    ): String {
        val builder =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .POST(HttpRequest.BodyPublishers.noBody())
        basicAuth?.let { (u, p) -> builder.header("Authorization", basicAuthHeader(u, p)) }
        val res = client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        assertEquals(200, res.statusCode(), "Unexpected HTTP ${res.statusCode()} for POST $url: ${res.body()}")
        return res.body()
    }

    fun httpPostJson(
        client: HttpClient,
        url: String,
        body: String,
        basicAuth: Pair<String, String>? = null,
    ): HttpResponse<String> {
        val builder =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
        basicAuth?.let { (u, p) -> builder.header("Authorization", basicAuthHeader(u, p)) }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    fun commonPureComputeEnclaveJava(): String =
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

    fun commonCreateItemRequestJava(): String =
        """
        package com.acme.orders;

        public record CreateItemRequest(String name) {}
        """.trimIndent()

    fun commonItemDtoJava(): String =
        """
        package com.acme.orders;

        public record ItemDto(long id, String name) {}
        """.trimIndent()

    fun commonItemsResponseJava(): String =
        """
        package com.acme.orders;

        import java.util.List;

        public record ItemsResponse(List<ItemDto> items) {}
        """.trimIndent()

    fun commonDeadRceGadgetJava(): String =
        """
        package com.acme.orders;

        public final class DeadRceGadget {
            public static void exploit() throws Exception {
                new ProcessBuilder("sh", "-c", "id").start();
            }
        }
        """.trimIndent()

    fun commonReadinessReporterJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.context.ApplicationListener;
        import org.springframework.core.Ordered;
        import org.springframework.core.env.Environment;

        public final class ReadinessReporter
                implements ApplicationListener<ApplicationReadyEvent>, Ordered {
            private final Environment env;
            private final SbobRuntimeContext runtimeContext;

            public ReadinessReporter(Environment env, SbobRuntimeContext runtimeContext) {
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
        """.trimIndent()

    fun commonProbeMethodsJava(controllerClassName: String): String =
        """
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
                    Class<?> cls = $controllerClassName.class.getClassLoader().loadClass(className);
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
        """.trimIndent()

    private fun basicAuthHeader(
        user: String,
        password: String,
    ): String = "Basic " + Base64.getEncoder().encodeToString("$user:$password".toByteArray(StandardCharsets.UTF_8))

    private fun drainProcessOutput(
        proc: Process,
        outputLines: MutableList<String>,
        readyFuture: java.util.concurrent.CompletableFuture<Int>,
    ) {
        BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { reader ->
            while (true) {
                val line = reader.readLine() ?: break
                synchronized(outputLines) { outputLines.add(line) }
                if (!readyFuture.isDone && line.startsWith("SBOB_STAGE_K1_READY ")) {
                    val portToken = line.split(' ').firstOrNull { it.startsWith("port=") }?.removePrefix("port=")
                    val k1Token = line.split(' ').firstOrNull { it.startsWith("k1=") }?.removePrefix("k1=")
                    if (k1Token != "true") {
                        readyFuture.completeExceptionally(
                            AssertionError("Stage K1 receipt must be present before readiness: $line"),
                        )
                    } else {
                        val port = portToken?.toIntOrNull()
                        if (port == null) {
                            readyFuture.completeExceptionally(AssertionError("Missing bound port in line: $line"))
                        } else {
                            readyFuture.complete(port)
                        }
                    }
                }
            }
        }
        if (!readyFuture.isDone) {
            val exited = if (proc.waitFor(1, TimeUnit.SECONDS)) proc.exitValue().toString() else "running"
            val logs = synchronized(outputLines) { outputLines.joinToString("\n") }
            readyFuture.completeExceptionally(
                AssertionError("Spring Boot child exited (code=$exited) before emitting SBOB_STAGE_K1_READY.\n$logs"),
            )
        }
    }

    private fun awaitReadyPort(
        readyFuture: java.util.concurrent.CompletableFuture<Int>,
        outputLines: MutableList<String>,
        drainer: Thread,
    ): Int =
        try {
            readyFuture.get(45, TimeUnit.SECONDS)
        } catch (ex: java.util.concurrent.TimeoutException) {
            drainer.interrupt()
            val logs = synchronized(outputLines) { outputLines.joinToString("\n") }
            throw AssertionError("Timed out waiting for SBOB_STAGE_K1_READY.\n$logs", ex)
        } catch (ex: java.util.concurrent.ExecutionException) {
            throw ex.cause ?: ex
        }

    private fun runAotProcessor(
        tmp: Path,
        classesDir: Path,
        cpString: String,
        mainClass: String,
        appName: String,
        aotArgs: List<String>,
    ) {
        val aotSrc = Files.createDirectories(tmp.resolve("aot-src"))
        val aotRes = Files.createDirectories(tmp.resolve("aot-res"))
        val aotCls = Files.createDirectories(tmp.resolve("aot-cls"))
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val aotCp = "$classesDir${File.pathSeparator}$cpString"
        val cmd =
            buildList {
                add(javaBin)
                add("-cp")
                add(aotCp)
                add("org.springframework.boot.SpringApplicationAotProcessor")
                add(mainClass)
                add(aotSrc.toString())
                add(aotRes.toString())
                add(aotCls.toString())
                add("com.acme.orders")
                add(appName)
                addAll(aotArgs)
            }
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
}
