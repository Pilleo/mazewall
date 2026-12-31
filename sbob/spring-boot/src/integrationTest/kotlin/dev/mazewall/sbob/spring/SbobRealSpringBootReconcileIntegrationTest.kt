package dev.mazewall.sbob.spring

import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.sbob.cli.SbobCli
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.EnforcementPrecondition
import dev.mazewall.sbob.core.EnforcementTargetRecommendation
import dev.mazewall.sbob.core.FatJarUniverse
import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URLClassLoader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import javax.tools.ToolProvider

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRealSpringBootReconcileIntegrationTest {
    @Test
    fun `reconciles real Spring Boot 4_2 AOT Fat JAR SinkSiteManifest against live Tomcat and sqlite-jdbc stacks`(
        @TempDir tmp: Path,
    ) {
        RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val aotDb = tmp.resolve("aot-reconcile.db")
        val options =
            RealSpringBootAotHarness.fixtureGeneratorOptions(
                layout = PackagingLayout.FAT_JAR,
                profileName = "real-reconcile-showcase",
                waivers = RealSpringBootAotHarness.sqliteJniWaivers(),
            )
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realAppClasspath"),
                javaSources = reconcileSources(),
                mainClass = "com.acme.orders.ReconcileOrdersApplication",
                appName = "real-reconcile-orders",
                aotArgs =
                    listOf(
                        "--spring.datasource.url=jdbc:sqlite:$aotDb",
                        "--spring.datasource.driver-class-name=org.sqlite.JDBC",
                        "--app.db.path=$aotDb",
                    ),
                options = options,
                sealedJarName = "real-reconcile-sealed.jar",
            )
        RealSpringBootAotHarness.verifyCommonProfileInvariants(built.verified, built.reachableClasses)

        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(built.sealedJar), options)
        val appSites = manifest.sinkSites.filter { it.tier == SinkSiteTier.APPLICATION }
        val boundarySites = manifest.sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
        val internalSites = manifest.sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_INTERNAL }
        assertTrue(appSites.isNotEmpty(), "Expected real Tier 1 APPLICATION sink sites")
        assertTrue(boundarySites.isNotEmpty(), "Expected real Tier 2 LIBRARY_BOUNDARY edges")
        assertTrue(internalSites.isNotEmpty(), "Expected real Tier 3 LIBRARY_INTERNAL sink sites")
        assertTrue(
            manifest.attributionRoots.any { it.kind == AttributionRootKind.SCHEDULED_TASK && it.id.contains("BackupJob#uploadFailover") },
            "Expected @Scheduled BackupJob#uploadFailover in attributionRoots: ${manifest.attributionRoots.map { it.id }}",
        )
        assertFalse(
            built.verified.jvmProfile.scopedEntrypoints
                .any { it.id.contains("BackupJob#uploadFailover") },
            "@Scheduled must not leak into sealed sbob-jvm.yaml scopedEntrypoints",
        )
        assertTrue(
            manifest.cappedSites.any { it.librarySummaryId.contains("tomcat") },
            "Expected ADR-006 capped Tomcat sink sites: ${manifest.cappedSites.take(5)}",
        )
        val backupSite = manifest.sinkSites.single { it.callerMethod.contains("BackupJob#uploadFailover") }
        assertEquals(StaticHoleArgument.StaticLiteral("backup.internal:8443"), backupSite.argumentHint)
        val configSite = manifest.sinkSites.single { it.callerMethod.contains("ConfigController#readConfigWithLiveStack") }
        assertEquals(StaticHoleArgument.Unresolved, configSite.argumentHint)

        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        val liveConfigStackJson: String
        RealSpringBootAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                agentExtraArgs = "",
                appJvmArgs =
                    listOf(
                        "-Dorg.sqlite.tmpdir=${paths.allowedTmpDir}",
                        "-Dapp.db.path=${paths.dbFile}",
                        "-Dapp.config.path=${paths.readableFile}",
                        "-Dspring.datasource.url=jdbc:sqlite:${paths.dbFile}",
                        "-Dspring.datasource.driver-class-name=org.sqlite.JDBC",
                    ),
                launchArgs = listOf("-jar", built.sealedJar.toString()),
                paths = paths,
            ).use { server ->
                assertEquals("OK", RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/health"))
                liveConfigStackJson = RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/api/config-trace")
                assertTrue(
                    liveConfigStackJson.contains("ConfigController"),
                    "Expected real Tomcat ConfigController frame in live stack: $liveConfigStackJson",
                )
            }

        val sinkSitesJsonFile = tmp.resolve("sbob-sinksites.json")
        Files.writeString(sinkSitesJsonFile, manifest.toJson(), StandardCharsets.UTF_8)
        assertEquals(manifest, SinkSiteManifest.fromJson(Files.readString(sinkSitesJsonFile, StandardCharsets.UTF_8)))

        val traceJson =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "opens": ["${paths.readableFile}", "/etc/resolv.conf"],
                "fsWritePaths": [],
                "syscalls": ["openat"],
                "execs": [],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["${paths.readableFile}"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": $liveConfigStackJson
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/etc/resolv.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "sun.net.dns.ResolverConfigurationImpl", "methodName": "load", "lineNumber": 120 }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false } }
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, traceJson)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)
        assertEquals(1, report.observations.count { it is ReconciledObservation.ScopedWitness })
        assertEquals(1, report.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })
        assertTrue(report.outOfModelEscapes.isEmpty(), "Unexpected out-of-model escapes: ${report.outOfModelEscapes}")
        assertTrue(
            report.unexercisedPrimarySites.any { it.callerMethod.contains("BackupJob#uploadFailover") },
            "Expected unexercised @Scheduled BackupJob#uploadFailover site",
        )
        val configAdvice = report.enforcementAdvice.single { it.callerMethod.contains("ConfigController#readConfigWithLiveStack") }
        assertEquals(EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE, configAdvice.target)
        assertEquals(
            setOf(
                EnforcementPrecondition.TIER1_DENY_TARGET_ROOT,
                EnforcementPrecondition.CLOSED_BYTECODE_NO_NATIVE_ACE,
                EnforcementPrecondition.PLATFORM_THREAD_REQUIRED,
                EnforcementPrecondition.READ_ONLY_HELPER_ROOT_REQUIRED,
                EnforcementPrecondition.MANUAL_TARGET_REVIEW_REQUIRED,
            ),
            configAdvice.preconditions,
        )
        assertTrue(configAdvice.candidateCorridorChain.isNotEmpty(), "Expected non-empty candidateCorridorChain for ConfigController")
        val backupAdvice = report.enforcementAdvice.single { it.callerMethod.contains("BackupJob#uploadFailover") }
        assertEquals(EnforcementTargetRecommendation.UNEXERCISED_STEADY_STATE, backupAdvice.target)
        assertEquals("backup.internal:8443", backupAdvice.staticLiteralHint)

        verifyCliReconcileAndPrint(tmp, manifest, sinkSitesJsonFile, traceJson, report, appSites.size, boundarySites.size, internalSites.size)
    }

    private fun verifyCliReconcileAndPrint(
        tmp: Path,
        manifest: SinkSiteManifest,
        sinkSitesJsonFile: Path,
        traceJson: String,
        report: dev.mazewall.sbob.core.SinkSiteReconciliationReport,
        appSiteCount: Int,
        boundarySiteCount: Int,
        internalSiteCount: Int,
    ) {
        val traceFile = tmp.resolve("live-trace.json")
        val draftFile = tmp.resolve("sbob.admission.draft.yaml")
        Files.writeString(traceFile, traceJson, StandardCharsets.UTF_8)
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val exitCode =
            SbobCli.execute(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesJsonFile.toString(),
                    "--trace",
                    traceFile.toString(),
                    "--admission-draft-out",
                    draftFile.toString(),
                    "--fail-on-escape",
                    "--min-steady-state-coverage",
                    "50.0",
                ),
                PrintWriter(outBuf, true),
                PrintWriter(errBuf, true),
            )
        assertEquals(0, exitCode, "CLI reconcile failed: err=$errBuf")
        assertEquals(4, manifest.primaryDenominatorSites.size)
        assertTrue(
            manifest.primaryDenominatorSites.none { it.callerMethod.contains("\$\$SpringCGLIB\$\$") },
            "CGLIB static hooks must be filtered out of primary denominator",
        )
        assertTrue(
            manifest.primaryDenominatorSites.any {
                it.tier == SinkSiteTier.LIBRARY_BOUNDARY &&
                    it.sinkCallee == "org/springframework/boot/web/server/WebServer#getPort()I"
            },
            "Expected virtual LIBRARY_BOUNDARY edge to WebServer#getPort()I: ${manifest.primaryDenominatorSites}",
        )
        assertEquals(2, report.steadyStatePrimaryTotalCount)
        assertEquals(1, report.steadyStatePrimaryObservedCount)
        val cliReport = outBuf.toString()
        val draftYaml = Files.readString(draftFile, StandardCharsets.UTF_8)
        assertTrue(cliReport.contains("policy_eligibility=false"))
        assertTrue(cliReport.contains("steadyStateCoverage: observed=1/2"))
        assertTrue(cliReport.contains("scoped=1"))
        assertTrue(cliReport.contains("jdkPlumbing=1"))
        assertTrue(cliReport.contains("outOfModel=0"))
        assertTrue(cliReport.contains("BackupJob#uploadFailover"))
        assertTrue(cliReport.contains("Enforcement-Target Advice"))
        assertTrue(cliReport.contains("MODE_B_LIVE_CANDIDATE"))
        assertTrue(cliReport.contains("UNEXERCISED_STEADY_STATE"))
        assertTrue(draftYaml.contains("sbob/fragment-class: admission"))
        assertTrue(draftYaml.contains("policy-eligibility: \"false\""))
        assertFalse(draftYaml.contains("sbob/managed-by: User"))
    }

    @Test
    fun `reconciles real USER_NOTIF ProfileDocument with live file open and TCP connect against static SinkSiteManifest`(
        @TempDir tmp: Path,
    ) {
        RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        val (probeJar, classesDir) = buildLiveProbeJar(tmp)
        val secretFile = tmp.resolve("live-secret.txt")
        Files.writeString(secretFile, "top-secret-token", StandardCharsets.UTF_8)

        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(probeJar))
        val docRef = AtomicReference<String?>()
        val errorRef = AtomicReference<Throwable?>()

        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val acceptThread =
                Thread({
                    runCatching { server.accept().use { /* close immediately after handshake */ } }
                }, "sbob-live-accept").apply {
                    isDaemon = true
                    start()
                }
            val worker =
                Thread({
                    try {
                        URLClassLoader(arrayOf(classesDir.toUri().toURL()), this::class.java.classLoader).use { loader ->
                            val appClass = loader.loadClass("com.acme.probe.LiveProbeApp")
                            val method = appClass.getMethod("exercise", String::class.java, String::class.java, Int::class.javaPrimitiveType)
                            val result =
                                MazewallProfiler
                                    .open(ProfileOptions(processWide = false, captureStacks = true))
                                    .use { profiler ->
                                        profiler.profile {
                                            method.invoke(null, secretFile.toString(), "127.0.0.1", port)
                                        }
                                    }
                            docRef.set(ProfileDocument.from(result).toJson())
                        }
                    } catch (ex: Throwable) {
                        errorRef.set(ex)
                    }
                }, "sbob-live-usernotif-worker")
            worker.start()
            worker.join(30_000L)
            acceptThread.join(5_000L)

            val failure = errorRef.get()
            if (failure != null) {
                throw failure
            }
            assertFalse(worker.isAlive, "Live USER_NOTIF worker timed out after 30s")
            val profileDocJson = checkNotNull(docRef.get()) { "Live USER_NOTIF worker produced no ProfileDocument" }

            val report = SinkSiteReconciler.reconcileTraceJson(manifest, profileDocJson)
            val draftYaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, "live-usernotif-probe-draft")

            assertFalse(report.policyEligibility)
            assertFalse(report.governing)
            assertTrue(report.outOfModelEscapes.isEmpty(), "Unexpected out-of-model escapes: ${report.outOfModelEscapes}")
            assertTrue(draftYaml.contains(secretFile.toString()), "Expected live opened file path in admission draft:\n$draftYaml")
            assertTrue(draftYaml.contains("127.0.0.1"), "Expected live TCP peer IP in admission draft:\n$draftYaml")
            assertTrue(draftYaml.contains("port: $port"), "Expected live TCP port in admission draft:\n$draftYaml")
            assertFalse(draftYaml.contains("sbob/managed-by: User"))
            assertEquals(
                EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY,
                report.enforcementAdvice.single { it.callerMethod.contains("LiveProbeApp#readSecret") }.target,
            )
            assertEquals(
                EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY,
                report.enforcementAdvice.single { it.callerMethod.contains("LiveProbeApp#connectPeer") }.target,
            )
            assertEquals(
                EnforcementTargetRecommendation.STARTUP_ONLY_UNEXERCISED,
                report.enforcementAdvice.single { it.callerMethod.contains("LiveProbeApp#failover") }.target,
            )
        }
    }

    private fun buildLiveProbeJar(tmp: Path): Pair<Path, Path> {
        val srcDir = Files.createDirectories(tmp.resolve("probe-src/com/acme/probe"))
        val outDir = Files.createDirectories(tmp.resolve("probe-classes"))
        val srcFile = srcDir.resolve("LiveProbeApp.java")
        val initSrcFile = srcDir.resolve("LiveProbeApp__ApplicationContextInitializer.java")
        Files.writeString(
            srcFile,
            """
            package com.acme.probe;

            import java.io.IOException;
            import java.net.InetSocketAddress;
            import java.net.Socket;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class LiveProbeApp {
                public static void main(String[] args) throws IOException {
                    if (args.length == 3) {
                        exercise(args[0], args[1], Integer.parseInt(args[2]));
                    }
                    failover();
                }

                public static String exercise(String filePath, String host, int port) throws IOException {
                    String data = readSecret(Path.of(filePath));
                    connectPeer(host, port);
                    return data;
                }

                public static String readSecret(Path path) throws IOException {
                    return Files.readString(path);
                }

                public static void connectPeer(String host, int port) throws IOException {
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress(host, port), 5000);
                    }
                }

                public static void failover() throws IOException {
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress("failover.internal", 8443), 100);
                    }
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            initSrcFile,
            """
            package com.acme.probe;

            public final class LiveProbeApp__ApplicationContextInitializer {}
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        val javac = checkNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK compiler unavailable" }
        val rc = javac.run(null, null, null, "-d", outDir.toString(), srcFile.toString(), initSrcFile.toString())
        assertEquals(0, rc, "javac failed for LiveProbeApp.java")

        val jarPath = tmp.resolve("live-probe.jar")
        val mf = Manifest()
        mf.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        mf.mainAttributes[Attributes.Name.MAIN_CLASS] = "org.springframework.boot.loader.launch.JarLauncher"
        mf.mainAttributes[Attributes.Name("Start-Class")] = "com.acme.probe.LiveProbeApp"
        mf.mainAttributes[Attributes.Name("Spring-Boot-Version")] = "4.2.0"
        mf.mainAttributes[Attributes.Name("Spring-Boot-Classes")] = "BOOT-INF/classes/"
        mf.mainAttributes[Attributes.Name("Spring-Boot-Lib")] = "BOOT-INF/lib/"
        JarOutputStream(Files.newOutputStream(jarPath), mf).use { jos ->
            Files.walk(outDir).use { stream ->
                stream
                    .filter { Files.isRegularFile(it) }
                    .forEach { file ->
                        val rel = "BOOT-INF/classes/" + outDir.relativize(file).toString().replace('\\', '/')
                        jos.putNextEntry(JarEntry(rel))
                        jos.write(Files.readAllBytes(file))
                        jos.closeEntry()
                    }
            }
        }
        return jarPath to outDir
    }

    private fun reconcileSources(): Map<String, String> =
        mapOf(
            "com/acme/orders/ReconcileOrdersApplication.java" to
                """
                package com.acme.orders;

                import org.springframework.boot.SpringApplication;
                import org.springframework.boot.autoconfigure.SpringBootApplication;
                import org.springframework.boot.web.server.context.WebServerApplicationContext;
                import org.springframework.context.annotation.Bean;
                import org.springframework.boot.context.event.ApplicationReadyEvent;
                import org.springframework.context.ApplicationListener;

                @SpringBootApplication
                public class ReconcileOrdersApplication {
                    public static void main(String[] args) {
                        SpringApplication.run(ReconcileOrdersApplication.class, args);
                    }

                    @Bean
                    public ApplicationListener<ApplicationReadyEvent> readyPrinter(WebServerApplicationContext ctx, dev.mazewall.sbob.spring.SbobRuntimeContext runtimeContext) {
                        return event -> System.out.println(
                            "SBOB_STAGE_K1_READY port=" + ctx.getWebServer().getPort() + " k1=" + (runtimeContext.stageK1Receipt() != null)
                        );
                    }
                }
                """.trimIndent(),
            "com/acme/orders/ConfigController.java" to
                """
                package com.acme.orders;

                import dev.mazewall.sbob.annotations.SbobScope;
                import java.io.IOException;
                import java.nio.file.Files;
                import java.nio.file.Path;
                import org.springframework.web.bind.annotation.GetMapping;
                import org.springframework.web.bind.annotation.RestController;

                @RestController
                public class ConfigController {
                    @GetMapping("/health")
                    public String health() {
                        return "OK";
                    }

                    @SbobScope(id = "pure-compute-enclave")
                    public String computeChecksum(String value) {
                        return Integer.toHexString(value.hashCode());
                    }

                    @GetMapping("/api/config-trace")
                    public String readConfigWithLiveStack() throws IOException {
                        String path = System.getProperty("app.config.path");
                        Files.readString(Path.of(path));
                        StackTraceElement[] frames = Thread.currentThread().getStackTrace();
                        StringBuilder json = new StringBuilder("[");
                        json.append("{\"className\":\"java.nio.file.Files\",\"methodName\":\"readString\",\"lineNumber\":3384}");
                        for (int i = 1; i < frames.length; i++) {
                            StackTraceElement f = frames[i];
                            json.append(",{\"className\":\"")
                                .append(f.getClassName())
                                .append("\",\"methodName\":\"")
                                .append(f.getMethodName())
                                .append("\",\"lineNumber\":")
                                .append(f.getLineNumber())
                                .append("}");
                        }
                        json.append("]");
                        return json.toString();
                    }
                }
                """.trimIndent(),
            "com/acme/orders/BackupJob.java" to
                """
                package com.acme.orders;

                import java.io.IOException;
                import java.net.InetSocketAddress;
                import java.net.Socket;
                import org.springframework.scheduling.annotation.Scheduled;
                import org.springframework.stereotype.Component;

                @Component
                public class BackupJob {
                    @Scheduled(fixedDelay = 86_400_000L, initialDelay = 86_400_000L)
                    public void uploadFailover() throws IOException {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress("backup.internal", 8443), 100);
                        }
                    }
                }
                """.trimIndent(),
        )
}
