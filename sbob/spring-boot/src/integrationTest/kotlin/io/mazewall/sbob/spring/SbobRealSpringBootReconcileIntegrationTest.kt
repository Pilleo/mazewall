package io.mazewall.sbob.spring

import io.mazewall.sbob.cli.SbobCli
import io.mazewall.sbob.core.AttributionRootKind
import io.mazewall.sbob.core.FatJarUniverse
import io.mazewall.sbob.core.ReconciledObservation
import io.mazewall.sbob.core.SbobGenerator
import io.mazewall.sbob.core.SinkSiteManifest
import io.mazewall.sbob.core.SinkSiteReconciler
import io.mazewall.sbob.core.SinkSiteTier
import io.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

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

        val traceFile = tmp.resolve("live-trace.json")
        Files.writeString(traceFile, traceJson, StandardCharsets.UTF_8)
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val exitCode =
            SbobCli.execute(
                listOf("reconcile", "--sink-sites", sinkSitesJsonFile.toString(), "--trace", traceFile.toString(), "--fail-on-escape"),
                PrintWriter(outBuf, true),
                PrintWriter(errBuf, true),
            )
        assertEquals(0, exitCode, "CLI reconcile failed: err=$errBuf")
        val cliReport = outBuf.toString()
        assertTrue(cliReport.contains("policy_eligibility=false"))
        assertTrue(cliReport.contains("scoped=1"))
        assertTrue(cliReport.contains("jdkPlumbing=1"))
        assertTrue(cliReport.contains("outOfModel=0"))
        assertTrue(cliReport.contains("BackupJob#uploadFailover"))

        println("=== REAL SPRING BOOT 4.2 AOT SINK-SITE SUMMARY ===")
        println(
            "primary=${manifest.primaryDenominatorSites.size} " +
                "(app=${appSites.size}, libraryBoundary=${boundarySites.size}), " +
                "libraryInternal=${internalSites.size}, capped=${manifest.cappedSites.size}, " +
                "roots=${manifest.attributionRoots.size}",
        )
        println(cliReport)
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
                    public ApplicationListener<ApplicationReadyEvent> readyPrinter(WebServerApplicationContext ctx, io.mazewall.sbob.spring.SbobRuntimeContext runtimeContext) {
                        return event -> System.out.println(
                            "SBOB_STAGE_K1_READY port=" + ctx.getWebServer().getPort() + " k1=" + (runtimeContext.stageK1Receipt() != null)
                        );
                    }
                }
                """.trimIndent(),
            "com/acme/orders/ConfigController.java" to
                """
                package com.acme.orders;

                import io.mazewall.sbob.annotations.SbobScope;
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
