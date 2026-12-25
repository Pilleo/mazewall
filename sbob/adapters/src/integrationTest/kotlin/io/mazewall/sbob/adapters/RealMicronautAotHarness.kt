package io.mazewall.sbob.adapters

import io.mazewall.sbob.core.ClasspathDirSealer
import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.runtime.ArchiveLayoutDetector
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
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarFile
import java.util.jar.JarOutputStream
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object RealMicronautAotHarness {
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

    data class SealedDirBuild(
        val sealedDir: Path,
        val verified: VerifiedSealBundle,
        val reachableClasses: Set<String>,
    )

    data class SealedJarBuild(
        val sealedJar: Path,
        val verified: VerifiedSealBundle,
        val reachableClasses: Set<String>,
    )

    fun assumeKernelReady(requireLandlock: Boolean = false): KernelCapabilities {
        val caps = SbobKernelLockdown.defaultBackend().probeCapabilities()
        val seccompReady = caps.isLinux && caps.seccompSupported && caps.seccompTsyncSupported
        val landlockReady = !requireLandlock || (caps.landlockSupported && caps.landlockAbiVersion >= 1)
        Assumptions.assumeTrue(
            seccompReady && landlockReady,
            "Requires Linux kernel capabilities (requireLandlock=$requireLandlock, isLinux=${caps.isLinux}, " +
                "seccompTsync=${caps.seccompTsyncSupported}, landlock=${caps.landlockSupported})",
        )
        return caps
    }

    fun requireAgentJar(): Path {
        val path = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar" })
        assertTrue(Files.isRegularFile(path), "Missing built agent JAR: $path")
        return path
    }

    fun requireCompileSupportJar(): Path {
        val path = Path.of(requireNotNull(System.getProperty("sbob.micronaut.compileSupportJar")) { "Missing sbob.micronaut.compileSupportJar" })
        assertTrue(Files.isRegularFile(path), "Missing compile-support agent JAR: $path")
        return path
    }

    fun resolveJars(propertyName: String): List<Path> {
        val raw = requireNotNull(System.getProperty(propertyName)) { "Missing $propertyName" }
        val seenNames = HashSet<String>()
        return raw
            .split(File.pathSeparatorChar)
            .asSequence()
            .filter(String::isNotBlank)
            .map(Path::of)
            .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".jar") }
            .filter { seenNames.add(it.fileName.toString()) }
            .sortedBy { it.fileName.toString() }
            .toList()
    }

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

    fun fixtureWaivers(controllerInternalName: String = "com/acme/micronaut/OrdersController"): SbobWaivers =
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
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-EXEC-LOOKUP-01",
                        caller = "$controllerInternalName#probeExec()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising runtime NO_EXEC enforcement",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-BIND-LOOKUP-01",
                        caller = "$controllerInternalName#probeBindDenied()Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising Stage K1 steady-state NET_BIND_LISTEN drop",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-POISON-FORNAME-01",
                        caller = "$controllerInternalName#probePoison(Ljava/lang/String;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Class.forName probe exercising SbobClassFileTransformer poison enforcement",
                        expiresOnUtc = "2028-12-31",
                    ),
                    SbobWaivers.WaiverEntry(
                        id = "TEST-PROBE-ENCLAVE-READ-LOOKUP-01",
                        caller = "com/acme/micronaut/PureComputeEnclave#sanitizeAndProbeRead(Ljava/lang/String;Ljava/nio/file/Path;)Ljava/lang/String;",
                        escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                        declaredEffects = emptySet(),
                        justification = "Test-only Lookup probe exercising @SbobScope enclave FS_READ denial via :sbob:micronaut",
                        expiresOnUtc = "2028-12-31",
                    ),
                ),
        )

    fun fixtureOptions(
        layout: PackagingLayout,
        profileName: String,
        waivers: SbobWaivers,
        appPackagePrefixes: Set<String> = emptySet(),
    ): GeneratorOptions =
        GeneratorOptions(
            packagingLayout = layout,
            profileName = profileName,
            landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
            waivers = waivers,
            referenceDateUtc = LocalDate.of(2026, 12, 25),
            assertVendor = true,
            appPackagePrefixes = appPackagePrefixes,
        )

    fun compileMicronautApp(
        classesDir: Path,
        resourcesDir: Path,
        srcDir: Path,
        appLibs: List<Path>,
        processorLibs: List<Path>,
        compileSupportJar: Path,
        dbFile: Path,
    ) {
        Files.createDirectories(classesDir)
        Files.createDirectories(resourcesDir)
        Files.createDirectories(srcDir)
        val javaFiles =
            appSources().map { (rel, content) ->
                val target = srcDir.resolve(rel)
                target.parent?.let(Files::createDirectories)
                Files.writeString(target, content, StandardCharsets.UTF_8)
                target
            }
        val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "System Java compiler unavailable" }
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(javaFiles)
            val cp = appLibs.plusElement(compileSupportJar).joinToString(File.pathSeparator) { it.toString() }
            val pp = processorLibs.joinToString(File.pathSeparator) { it.toString() }
            val options =
                listOf(
                    "--release",
                    "25",
                    "-parameters",
                    "-classpath",
                    cp,
                    "-processorpath",
                    pp,
                    "-d",
                    classesDir.toString(),
                    "-s",
                    srcDir.resolve("generated").toString(),
                )
            Files.createDirectories(srcDir.resolve("generated"))
            val ok = compiler.getTask(null, fm, diagnostics, options, null, units).call()
            if (!ok) {
                val report = diagnostics.diagnostics.joinToString("\n") { it.toString() }
                throw AssertionError("Micronaut javac compilation failed:\n$report")
            }
        }
        val escapedDb = dbFile.toAbsolutePath().toString().replace("\\", "\\\\")
        Files.writeString(
            resourcesDir.resolve("application.properties"),
            """
            micronaut.application.name=orders-mn
            micronaut.server.port=0
            micronaut.server.host=127.0.0.1
            orders.db.url=jdbc:sqlite:$escapedDb
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            resourcesDir.resolve("logback.xml"),
            """
            <configuration>
              <appender name="STDOUT" class="ch.qos.logback.core.ConsoleAppender">
                <encoder>
                  <pattern>%msg%n</pattern>
                </encoder>
              </appender>
              <root level="INFO">
                <appender-ref ref="STDOUT" />
              </root>
            </configuration>
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        val metaInf = Files.createDirectories(resourcesDir.resolve("META-INF"))
        Files.writeString(
            metaInf.resolve("MANIFEST.MF"),
            "Manifest-Version: 1.0\nMain-Class: com.acme.micronaut.Application\n\n",
            StandardCharsets.UTF_8,
        )
    }

    fun buildAndSealClasspathDir(
        tmp: Path,
        classesDir: Path,
        resourcesDir: Path,
        appLibs: List<Path>,
        options: GeneratorOptions,
    ): SealedDirBuild {
        val unsealedDir = Files.createDirectories(tmp.resolve("mn-dist-unsealed"))
        copyTree(classesDir, unsealedDir.resolve("classes"))
        copyTree(resourcesDir, unsealedDir.resolve("resources"))
        val libsDir = Files.createDirectories(unsealedDir.resolve("libs"))
        for (jar in appLibs) {
            Files.copy(jar, libsDir.resolve(jar.fileName), StandardCopyOption.REPLACE_EXISTING)
        }
        val sealedDir = tmp.resolve("mn-dist-sealed")
        val res = ClasspathDirSealer.sealClasspathDir(unsealedDir, sealedDir, options)
        val cp = "$sealedDir/classes${File.pathSeparator}$sealedDir/resources${File.pathSeparator}$sealedDir/libs/*"
        val verified = ArchiveLayoutDetector.loadAndVerifyFromClasspath(cp, requireReadOnlyMountOverride = false)
        return SealedDirBuild(sealedDir, verified, res.callGraph.reachableClasses)
    }

    fun buildAndSealShadowFatJar(
        tmp: Path,
        classesDir: Path,
        resourcesDir: Path,
        appLibs: List<Path>,
        options: GeneratorOptions,
    ): SealedJarBuild {
        val mergedEntries = sortedMapOf<String, ByteArray>()
        val services = linkedMapOf<String, MutableList<String>>()
        collectDirEntriesForShadow(classesDir, mergedEntries, services)
        collectDirEntriesForShadow(resourcesDir, mergedEntries, services)
        for (jar in appLibs) {
            collectJarEntriesForShadow(jar, mergedEntries, services)
        }
        for ((path, chunks) in services) {
            mergedEntries[path] = chunks.joinToString("\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8)
        }
        mergedEntries["META-INF/MANIFEST.MF"] =
            "Manifest-Version: 1.0\nMain-Class: com.acme.micronaut.Application\n\n".toByteArray(StandardCharsets.UTF_8)
        val unsealedJar = tmp.resolve("mn-shadow-unsealed.jar")
        JarOutputStream(Files.newOutputStream(unsealedJar)).use { jos ->
            for ((name, bytes) in mergedEntries) {
                jos.putNextEntry(JarEntry(name))
                jos.write(bytes)
                jos.closeEntry()
            }
        }
        val sealedJar = tmp.resolve("mn-shadow-sealed.jar")
        val res = JarSealer.sealFatJar(unsealedJar, sealedJar, options)
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        return SealedJarBuild(sealedJar, verified, res.callGraph.reachableClasses)
    }

    fun verifyStaticProfileInvariants(
        verified: VerifiedSealBundle,
        reachableClasses: Set<String>,
        expectSteadyStateDrops: Boolean = true,
        expectProcessExecDenied: Boolean = true,
    ) {
        val profile = verified.jvmProfile
        assertEquals("micronaut", profile.subject.frameworkMetadata["framework"])
        val deadGadget = "com/acme/micronaut/DeadRceGadget"
        assertFalse(deadGadget in reachableClasses, "$deadGadget must be pruned from reachable classes")
        assertFalse(deadGadget in verified.allowedClasses, "$deadGadget must not be in sbob-classes.allow")
        val enclave = profile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertNotNull(enclave, "Expected pure-compute-enclave in scopedEntrypoints")
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(enclave).deniedEffects)
        if (expectProcessExecDenied) {
            val processExecSecured =
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied ||
                    JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.steadyStatePostStartupDrop
            assertTrue(
                processExecSecured,
                "Expected JVM_EFFECT_PROCESS_EXEC denied; required=${profile.processEffects.required}, " +
                    "drops=${profile.processEffects.steadyStatePostStartupDrop}",
            )
        }
        if (expectSteadyStateDrops) {
            assertTrue(
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in profile.processEffects.steadyStatePostStartupDrop,
                "Expected NET_BIND_LISTEN steady-state drop; required=${profile.processEffects.required}, " +
                    "drops=${profile.processEffects.steadyStatePostStartupDrop}",
            )
            assertTrue(
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in profile.processEffects.steadyStatePostStartupDrop,
                "Expected NATIVE_LIB_LOAD steady-state drop; required=${profile.processEffects.required}, " +
                    "drops=${profile.processEffects.steadyStatePostStartupDrop}",
            )
        }
    }

    fun startConfinedServer(
        agentJar: Path,
        launchArgs: List<String>,
        paths: FixturePaths,
        useLandlockWriteAllowlist: Boolean = true,
    ): RunningServer {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val writablePaths = listOf(paths.allowedTmpDir, paths.allowedDbDir).joinToString(File.pathSeparator)
        val agentArg =
            if (useLandlockWriteAllowlist) {
                "-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true,requireReadOnlyMount=false,writablePaths=$writablePaths"
            } else {
                "-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true,requireReadOnlyMount=false"
            }
        val cmd =
            buildList {
                add(javaBin)
                add("--enable-native-access=ALL-UNNAMED")
                add("-Djava.io.tmpdir=${paths.allowedTmpDir}")
                add("-Dorg.sqlite.tmpdir=${paths.allowedTmpDir}")
                add(agentArg)
                addAll(launchArgs)
            }
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        try {
            val outputLines = mutableListOf<String>()
            val readyFuture = CompletableFuture<Int>()
            val drainer =
                Thread {
                    drainProcessOutput(proc, outputLines, readyFuture)
                }.apply {
                    isDaemon = true
                    name = "sbob-micronaut-log-drainer"
                    start()
                }
            val port = awaitReadyPort(readyFuture, outputLines, drainer)
            val procStatus = Files.readString(Path.of("/proc/${proc.pid()}/status"))
            assertTrue(procStatus.contains("NoNewPrivs:\t1"), "Expected NoNewPrivs=1:\n$procStatus")
            assertTrue(procStatus.contains("Seccomp:\t2"), "Expected Seccomp=2:\n$procStatus")
            val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()
            return RunningServer(proc, port, "http://127.0.0.1:$port", http, outputLines)
        } catch (ex: Throwable) {
            proc.destroyForcibly()
            processWaitFallback(proc)
            throw ex
        }
    }

    private fun processWaitFallback(proc: Process) {
        proc.waitFor(5, TimeUnit.SECONDS)
    }

    fun verifyLiveEndpoints(
        server: RunningServer,
        paths: FixturePaths,
        verifyBindDenied: Boolean,
        verifyExecDenied: Boolean = true,
        verifyLandlockWriteDenied: Boolean = true,
    ) {
        val postRes =
            httpPostJson(
                server.http,
                "${server.baseUrl}/items",
                """{"name":"widget"}""",
            )
        assertEquals(200, postRes.statusCode(), "POST /items failed: ${postRes.body()}\nLogs:\n${server.logs()}")
        assertTrue(postRes.body().contains("\"widget\""), "Unexpected POST body: ${postRes.body()}")
        val getBody = httpGet(server.http, "${server.baseUrl}/items")
        assertTrue(getBody.contains("\"widget\""), "Unexpected GET /items body: $getBody")

        val encodedRead = URLEncoder.encode(paths.readableFile.toString(), StandardCharsets.UTF_8)
        assertEquals(
            "COMPUTE=HELLO|ENCLAVE_READ_BLOCKED|HOST_READ=HOST_CONTEXT_READ_OK",
            httpGet(server.http, "${server.baseUrl}/enclave?value=hello&readPath=$encodedRead"),
        )
        if (verifyExecDenied) {
            assertEquals("EXEC_BLOCKED", httpGet(server.http, "${server.baseUrl}/probe/exec"))
        }
        val encodedPoison = URLEncoder.encode("com.acme.micronaut.DeadRceGadget", StandardCharsets.UTF_8)
        assertEquals("POISON_BLOCKED", httpGet(server.http, "${server.baseUrl}/probe/poison?className=$encodedPoison"))
        if (verifyLandlockWriteDenied) {
            val encodedDenied = URLEncoder.encode(paths.deniedWriteFile.toString(), StandardCharsets.UTF_8)
            assertEquals("WRITE_BLOCKED", httpGet(server.http, "${server.baseUrl}/probe/write-denied?path=$encodedDenied"))
            assertFalse(Files.exists(paths.deniedWriteFile), "Denied Landlock write must not create file")
        }
        if (verifyBindDenied) {
            assertEquals("BIND_BLOCKED", httpGet(server.http, "${server.baseUrl}/probe/bind-denied"))
        }
    }

    private fun httpGet(
        client: HttpClient,
        url: String,
    ): String {
        val req = HttpRequest
            .newBuilder(URI.create(url))
            .timeout(Duration.ofSeconds(10))
            .GET()
            .build()
        val res = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        assertEquals(200, res.statusCode(), "GET $url returned ${res.statusCode()}: ${res.body()}")
        return res.body()
    }

    private fun httpPostJson(
        client: HttpClient,
        url: String,
        body: String,
    ): HttpResponse<String> {
        val req =
            HttpRequest
                .newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build()
        return client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
    }

    private fun drainProcessOutput(
        proc: Process,
        outputLines: MutableList<String>,
        readyFuture: CompletableFuture<Int>,
    ) {
        try {
            BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    synchronized(outputLines) {
                        outputLines.add(line)
                    }
                    if (line.startsWith("READY_PORT=")) {
                        readyFuture.complete(line.removePrefix("READY_PORT=").trim().toInt())
                    }
                    line = reader.readLine()
                }
            }
            if (!readyFuture.isDone) {
                val exit = proc.waitFor()
                readyFuture.completeExceptionally(IllegalStateException("Server exited before READY_PORT (exit=$exit)"))
            }
        } catch (ex: Throwable) {
            readyFuture.completeExceptionally(ex)
        }
    }

    private fun awaitReadyPort(
        readyFuture: CompletableFuture<Int>,
        outputLines: MutableList<String>,
        drainer: Thread,
    ): Int =
        try {
            readyFuture.get(60, TimeUnit.SECONDS)
        } catch (ex: Throwable) {
            drainer.join(2_000)
            val logs = synchronized(outputLines) { outputLines.joinToString("\n") }
            throw AssertionError("Micronaut server failed to start:\n$logs", ex)
        }

    private fun copyTree(
        src: Path,
        dst: Path,
    ) {
        Files.walk(src).use { stream ->
            for (path in stream.toList()) {
                val rel = src.relativize(path)
                val target = dst.resolve(rel)
                if (Files.isDirectory(path)) {
                    Files.createDirectories(target)
                } else if (Files.isRegularFile(path)) {
                    target.parent?.let(Files::createDirectories)
                    Files.copy(path, target, StandardCopyOption.REPLACE_EXISTING)
                }
            }
        }
    }

    private fun collectDirEntriesForShadow(
        dir: Path,
        mergedEntries: MutableMap<String, ByteArray>,
        services: MutableMap<String, MutableList<String>>,
    ) {
        Files.walk(dir).use { stream ->
            for (path in stream.toList()) {
                if (!Files.isRegularFile(path)) continue
                val rel = dir.relativize(path).invariantSeparatorsPathString
                val bytes = Files.readAllBytes(path)
                recordShadowEntry(rel, bytes, mergedEntries, services)
            }
        }
    }

    private fun collectJarEntriesForShadow(
        jar: Path,
        mergedEntries: MutableMap<String, ByteArray>,
        services: MutableMap<String, MutableList<String>>,
    ) {
        JarFile(jar.toFile()).use { jf ->
            val enum = jf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                if (entry.isDirectory) continue
                val name = entry.name
                val upper = name.uppercase(java.util.Locale.ROOT)
                val isSignature =
                    upper.startsWith("META-INF/") &&
                        (upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC"))
                if (isSignature || name == "META-INF/MANIFEST.MF" || name == "module-info.class") {
                    continue
                }
                val bytes = jf.getInputStream(entry).use { it.readAllBytes() }
                recordShadowEntry(name, bytes, mergedEntries, services)
            }
        }
    }

    private fun recordShadowEntry(
        name: String,
        bytes: ByteArray,
        mergedEntries: MutableMap<String, ByteArray>,
        services: MutableMap<String, MutableList<String>>,
    ) {
        if (name.startsWith("META-INF/services/")) {
            val content = String(bytes, StandardCharsets.UTF_8).trim()
            if (content.isNotEmpty()) {
                services.computeIfAbsent(name) { mutableListOf() }.add(content)
            }
        } else {
            mergedEntries.putIfAbsent(name, bytes)
        }
    }

    private fun appSources(): Map<String, String> = coreModelSources() + endpointSources()

    private fun coreModelSources(): Map<String, String> =
        mapOf(
            "com/acme/micronaut/Application.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.runtime.Micronaut;

                public class Application {
                    public static void main(String[] args) {
                        Micronaut.build(args).deduceEnvironment(false).start();
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/CreateItemRequest.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;

                @Serdeable
                public record CreateItemRequest(String name) {}
                """.trimIndent(),
            "com/acme/micronaut/ItemDto.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;

                @Serdeable
                public record ItemDto(long id, String name) {}
                """.trimIndent(),
            "com/acme/micronaut/ItemsResponse.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.serde.annotation.Serdeable;
                import java.util.List;

                @Serdeable
                public record ItemsResponse(List<ItemDto> items) {}
                """.trimIndent(),
            "com/acme/micronaut/PureComputeEnclave.java" to
                """
                package com.acme.micronaut;

                import io.mazewall.sbob.annotations.SbobScope;
                import jakarta.inject.Singleton;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.nio.charset.Charset;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import java.util.Locale;

                @Singleton
                public class PureComputeEnclave {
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
            "com/acme/micronaut/SqliteOrdersRepository.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.context.annotation.Context;
                import io.micronaut.context.annotation.Value;
                import java.sql.Connection;
                import java.sql.DriverManager;
                import java.sql.PreparedStatement;
                import java.sql.ResultSet;
                import java.sql.SQLException;
                import java.sql.Statement;
                import java.util.ArrayList;
                import java.util.List;

                @Context
                public class SqliteOrdersRepository {
                    private final String jdbcUrl;

                    public SqliteOrdersRepository(@Value("${'$'}{orders.db.url}") String jdbcUrl) {
                        this.jdbcUrl = jdbcUrl;
                        initSchema();
                    }

                    private void initSchema() {
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             Statement stmt = conn.createStatement()) {
                            stmt.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)");
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to initialize SQLite schema", ex);
                        }
                    }

                    public ItemDto insert(String name) {
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             PreparedStatement ps = conn.prepareStatement("INSERT INTO items (name) VALUES (?)", Statement.RETURN_GENERATED_KEYS)) {
                            ps.setString(1, name);
                            ps.executeUpdate();
                            try (ResultSet keys = ps.getGeneratedKeys()) {
                                long id = keys.next() ? keys.getLong(1) : -1L;
                                return new ItemDto(id, name);
                            }
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to insert item", ex);
                        }
                    }

                    public List<ItemDto> listAll() {
                        List<ItemDto> out = new ArrayList<>();
                        try (Connection conn = DriverManager.getConnection(jdbcUrl);
                             Statement stmt = conn.createStatement();
                             ResultSet rs = stmt.executeQuery("SELECT id, name FROM items ORDER BY id")) {
                            while (rs.next()) {
                                out.add(new ItemDto(rs.getLong(1), rs.getString(2)));
                            }
                            return out;
                        } catch (SQLException ex) {
                            throw new IllegalStateException("Failed to query items", ex);
                        }
                    }
                }
                """.trimIndent(),
        )

    private fun endpointSources(): Map<String, String> =
        mapOf(
            "com/acme/micronaut/ReadyPortStartupListener.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.context.event.ApplicationEventListener;
                import io.micronaut.core.order.Ordered;
                import io.micronaut.runtime.server.event.ServerStartupEvent;
                import jakarta.inject.Singleton;

                @Singleton
                public class ReadyPortStartupListener implements ApplicationEventListener<ServerStartupEvent>, Ordered {
                    @Override
                    public int getOrder() {
                        return Ordered.LOWEST_PRECEDENCE;
                    }

                    @Override
                    public void onApplicationEvent(ServerStartupEvent event) {
                        System.out.println("READY_PORT=" + event.getSource().getPort());
                        System.out.flush();
                    }
                }
                """.trimIndent(),
            "com/acme/micronaut/OrdersController.java" to
                """
                package com.acme.micronaut;

                import io.micronaut.http.MediaType;
                import io.micronaut.http.annotation.Body;
                import io.micronaut.http.annotation.Controller;
                import io.micronaut.http.annotation.Get;
                import io.micronaut.http.annotation.Post;
                import io.micronaut.http.annotation.QueryValue;
                import java.io.IOException;
                import java.lang.invoke.MethodHandle;
                import java.lang.invoke.MethodHandles;
                import java.lang.invoke.MethodType;
                import java.net.ServerSocket;
                import java.nio.charset.StandardCharsets;
                import java.nio.file.Files;
                import java.nio.file.Path;

                @Controller("/")
                public class OrdersController {
                    private final SqliteOrdersRepository repository;
                    private final PureComputeEnclave enclave;

                    public OrdersController(SqliteOrdersRepository repository, PureComputeEnclave enclave) {
                        this.repository = repository;
                        this.enclave = enclave;
                    }

                    @Post(uri = "/items", consumes = MediaType.APPLICATION_JSON, produces = MediaType.APPLICATION_JSON)
                    public ItemDto createItem(@Body CreateItemRequest req) {
                        return repository.insert(req.name());
                    }

                    @Get(uri = "/items", produces = MediaType.APPLICATION_JSON)
                    public ItemsResponse listItems() {
                        return new ItemsResponse(repository.listAll());
                    }

                    @Get(uri = "/enclave", produces = MediaType.TEXT_PLAIN)
                    public String runEnclave(@QueryValue String value, @QueryValue String readPath) {
                        String enclaveResult = enclave.sanitizeAndProbeRead(value, Path.of(readPath));
                        String hostRead;
                        try {
                            hostRead = Files.readString(Path.of(readPath), StandardCharsets.UTF_8).trim();
                        } catch (IOException ex) {
                            hostRead = "HOST_READ_FAILED:" + ex.getClass().getSimpleName();
                        }
                        return enclaveResult + "|HOST_READ=" + hostRead;
                    }

                    @Get(uri = "/probe/exec", produces = MediaType.TEXT_PLAIN)
                    public String probeExec() {
                        try {
                            MethodHandles.Lookup lookup = MethodHandles.lookup();
                            MethodHandle start = lookup.findVirtual(ProcessBuilder.class, "start", MethodType.methodType(Process.class));
                            ProcessBuilder pb = new ProcessBuilder("/bin/true");
                            Process proc = (Process) start.invoke(pb);
                            proc.waitFor();
                            return "EXEC_ALLOWED";
                        } catch (Throwable ex) {
                            return "EXEC_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/poison", produces = MediaType.TEXT_PLAIN)
                    public String probePoison(@QueryValue String className) {
                        try {
                            Class.forName(className, true, OrdersController.class.getClassLoader());
                            return "POISON_ALLOWED";
                        } catch (LinkageError | ClassNotFoundException | SecurityException ex) {
                            return "POISON_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/write-denied", produces = MediaType.TEXT_PLAIN)
                    public String probeWriteDenied(@QueryValue String path) {
                        try {
                            Files.writeString(Path.of(path), "escape", StandardCharsets.UTF_8);
                            return "WRITE_ALLOWED";
                        } catch (IOException | SecurityException ex) {
                            return "WRITE_BLOCKED";
                        }
                    }

                    @Get(uri = "/probe/bind-denied", produces = MediaType.TEXT_PLAIN)
                    public String probeBindDenied() {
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
            "com/acme/micronaut/DeadRceGadget.java" to
                """
                package com.acme.micronaut;

                import java.io.IOException;

                public class DeadRceGadget {
                    public static Process trigger() throws IOException {
                        return Runtime.getRuntime().exec(new String[]{"id"});
                    }
                }
                """.trimIndent(),
        )
}
