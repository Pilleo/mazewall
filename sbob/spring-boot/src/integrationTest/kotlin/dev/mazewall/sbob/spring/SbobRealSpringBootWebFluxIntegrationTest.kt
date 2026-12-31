package dev.mazewall.sbob.spring

import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRealSpringBootWebFluxIntegrationTest {
    @Test
    fun `runs real Spring Boot 4_2 AOT WebFlux and Reactor Netty 4_2 without Tomcat under live kernel confinement`(
        @TempDir tmp: Path,
    ) {
        val caps = RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        val requireLandlock = caps.landlockSupported
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realWebFluxAppClasspath"),
                javaSources = SpringBootStacksFixtures.webFluxSources(),
                mainClass = "com.acme.orders.WebFluxOrdersApplication",
                appName = "real-webflux-orders",
                aotArgs = emptyList(),
                options =
                    RealSpringBootAotHarness.fixtureGeneratorOptions(
                        layout = PackagingLayout.FAT_JAR,
                        profileName = "real-webflux-orders",
                        waivers = RealSpringBootAotHarness.withProbeExecWaiver("com/acme/orders/WebFluxItemController"),
                    ),
            )
        RealSpringBootAotHarness.verifyCommonProfileInvariants(built.verified, built.reachableClasses)
        val absent = built.verified.jvmProfile.processEffects.absentAndDenied
        assertTrue(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in absent,
            "Expected JVM_EFFECT_PROCESS_EXEC in absentAndDenied, got $absent",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_IO_URING in absent,
            "Expected JVM_EFFECT_IO_URING in absentAndDenied, got $absent",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL in absent,
            "Expected JVM_EFFECT_FFI_DOWNCALL in absentAndDenied, got $absent",
        )
        val drops = built.verified.jvmProfile.processEffects.steadyStatePostStartupDrop
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in drops,
            "Expected JVM_EFFECT_NET_BIND_LISTEN in steadyStatePostStartupDrop, got $drops",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in drops,
            "Expected JVM_EFFECT_NATIVE_LIB_LOAD in steadyStatePostStartupDrop, got $drops",
        )
        val summaries = built.verified.jvmProfile.audit.appliedLibrarySummaries
        val nettyCommon = summaries.firstOrNull { it.id == "builtin:io.netty:netty-common" }
        assertTrue(nettyCommon != null, "Expected builtin:io.netty:netty-common in appliedLibrarySummaries: ${summaries.map { it.id }}")
        assertTrue(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in checkNotNull(nettyCommon).cappedEffects,
            "Expected JVM_EFFECT_PROCESS_EXEC in netty-common cappedEffects: ${nettyCommon.cappedEffects}",
        )
        assertTrue(
            summaries.any { it.id == "builtin:io.netty:netty-transport" },
            "Expected builtin:io.netty:netty-transport in appliedLibrarySummaries: ${summaries.map { it.id }}",
        )
        assertTrue(
            built.verified.jvmProfile.nativeLibraries.bundledLoadAllowed
                .any { it.entryPath.contains("libnetty_transport_native_epoll") },
            "Expected bundled Netty Epoll native library in bundledLoadAllowed",
        )
        SpringBootStacksFixtures.assertNoTomcatClassesInFatJar(built.sealedJar)
        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        RealSpringBootAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                agentExtraArgs = "",
                appJvmArgs = emptyList(),
                launchArgs = listOf("-jar", built.sealedJar.toString()),
                paths = paths,
            ).use { server ->
                assertEquals("OK", RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/health"))
                val created =
                    RealSpringBootAotHarness.httpPostJson(server.http, "${server.baseUrl}/api/items", """{"name":"reactive"}""")
                assertEquals(200, created.statusCode(), "Unexpected WebFlux POST status: ${created.body()}")
                assertTrue(created.body().contains("\"reactive\""), "Unexpected WebFlux DTO: ${created.body()}")

                val listJson = RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/api/items")
                assertTrue(listJson.contains("\"reactive\""), "Expected reactive item in GET /api/items: $listJson")

                val badReq =
                    RealSpringBootAotHarness.httpPostJson(server.http, "${server.baseUrl}/api/items", """{"name":" "}""")
                assertEquals(400, badReq.statusCode(), "Expected HTTP 400 ProblemDetail: ${badReq.body()}")
                val ctype = badReq.headers().firstValue("content-type").orElse("")
                assertTrue(ctype.contains("application/problem+json"), "Expected problem+json Content-Type, got '$ctype'")

                RealSpringBootAotHarness.verifySecurityProbes(server.http, server.baseUrl, paths, requireLandlock)
            }
    }
}
