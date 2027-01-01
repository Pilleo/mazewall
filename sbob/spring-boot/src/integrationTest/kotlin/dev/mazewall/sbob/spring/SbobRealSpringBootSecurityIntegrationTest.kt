package dev.mazewall.sbob.spring

import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRealSpringBootSecurityIntegrationTest {
    @Test
    fun `runs real Spring Boot 4_2 AOT Spring Security 7_2 and sqlite-jdbc under live kernel confinement`(
        @TempDir tmp: Path,
    ) {
        val caps = RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        val requireLandlock = caps.landlockSupported
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val aotDb = tmp.resolve("aot-security.db")
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realSecurityAppClasspath"),
                javaSources = SpringBootStacksFixtures.securitySources(),
                mainClass = "com.acme.orders.SecurityOrdersApplication",
                appName = "real-security-orders",
                aotArgs =
                    listOf(
                        "--spring.datasource.url=jdbc:sqlite:$aotDb",
                        "--spring.datasource.driver-class-name=org.sqlite.JDBC",
                    ),
                options =
                    RealSpringBootAotHarness.fixtureGeneratorOptions(
                        layout = PackagingLayout.FAT_JAR,
                        profileName = "real-security-orders",
                        waivers =
                            RealSpringBootAotHarness.withProbeExecWaiver(
                                "com/acme/orders/SecurityItemController",
                                RealSpringBootAotHarness.sqliteJniWaivers(),
                            ),
                    ),
            )
        RealSpringBootAotHarness.verifyCommonProfileInvariants(built.verified, built.reachableClasses)
        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        RealSpringBootAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                agentExtraArgs = "",
                appJvmArgs =
                    listOf(
                        "-Dorg.sqlite.tmpdir=${paths.allowedTmpDir}",
                        "-Dspring.datasource.url=jdbc:sqlite:${paths.dbFile}",
                        "-Dspring.datasource.driver-class-name=org.sqlite.JDBC",
                    ),
                launchArgs = listOf("-jar", built.sealedJar.toString()),
                paths = paths,
            ).use { server ->
                assertEquals("OK", RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/health"))
                assertEquals(401, RealSpringBootAotHarness.httpGetResponse(server.http, "${server.baseUrl}/api/items").statusCode())

                val userCreds = "user" to "userpass"
                val adminCreds = "admin" to "adminpass"
                assertEquals(200, RealSpringBootAotHarness.httpGetResponse(server.http, "${server.baseUrl}/api/items", userCreds).statusCode())
                val forbiddenRes =
                    RealSpringBootAotHarness
                        .httpPostJson(server.http, "${server.baseUrl}/api/admin/items", """{"name":"blocked"}""", userCreds)
                assertEquals(
                    403,
                    forbiddenRes.statusCode(),
                    "Expected 403 for USER calling admin endpoint, body=${forbiddenRes.body()}\n${server.logs()}",
                )
                val adminRes =
                    RealSpringBootAotHarness.httpPostJson(
                        server.http,
                        "${server.baseUrl}/api/admin/items",
                        """{"name":"secured-item"}""",
                        adminCreds,
                    )
                assertEquals(200, adminRes.statusCode(), "Expected admin POST 200: ${adminRes.body()}")
                assertTrue(adminRes.body().contains("\"secured-item\""), "Unexpected admin response: ${adminRes.body()}")
                val itemsBody = RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/api/items", userCreds)
                assertTrue(itemsBody.contains("\"secured-item\""), "Expected persisted item for user GET: $itemsBody")

                RealSpringBootAotHarness.verifySecurityProbes(server.http, server.baseUrl, paths, requireLandlock)
            }
    }
}
