package dev.mazewall.sbob.spring

import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRealSpringBootJpaIntegrationTest {
    @Test
    fun `runs real Spring Boot 4_2 AOT Spring Data JPA Hibernate ORM 7 and H2 under live kernel confinement`(
        @TempDir tmp: Path,
    ) {
        val caps = RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        val requireLandlock = caps.landlockSupported
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val metadataRepo = SpringBootStacksFixtures.stageHibernateMetadataRepo(tmp.resolve("metadata-repo"))
        val jpaArgs =
            listOf(
                "--spring.datasource.url=jdbc:h2:mem:orders;DB_CLOSE_DELAY=-1",
                "--spring.datasource.driver-class-name=org.h2.Driver",
                "--spring.jpa.hibernate.ddl-auto=create-drop",
                "--spring.jpa.open-in-view=false",
            )
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realJpaAppClasspath"),
                javaSources = SpringBootStacksFixtures.jpaSources(),
                mainClass = "com.acme.orders.JpaOrdersApplication",
                appName = "real-jpa-orders",
                aotArgs = jpaArgs,
                options =
                    RealSpringBootAotHarness.fixtureGeneratorOptions(
                        layout = PackagingLayout.FAT_JAR,
                        profileName = "real-jpa-orders",
                        waivers = RealSpringBootAotHarness.withProbeExecWaiver("com/acme/orders/JpaItemController"),
                        metadataRepos = listOf(metadataRepo),
                    ),
                extraResources =
                    mapOf(
                        "META-INF/services/org.hibernate.service.spi.ServiceContributor" to
                            "com.acme.orders.NoOpBytecodeServiceContributor\n",
                    ),
            )
        RealSpringBootAotHarness.verifyCommonProfileInvariants(built.verified, built.reachableClasses)
        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        RealSpringBootAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                agentExtraArgs = "",
                appJvmArgs = jpaArgs.map { "-D${it.removePrefix("--")}" },
                launchArgs = listOf("-jar", built.sealedJar.toString()),
                paths = paths,
            ).use { server ->
                assertEquals("OK", RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/health"))
                val created =
                    RealSpringBootAotHarness.httpPostJson(server.http, "${server.baseUrl}/api/items", """{"name":"jpa-item"}""")
                assertEquals(200, created.statusCode(), "Unexpected JPA POST status: ${created.body()}")
                assertTrue(created.body().contains("\"jpa-item\""), "Unexpected JPA DTO: ${created.body()}")
                val listJson = RealSpringBootAotHarness.httpGet(server.http, "${server.baseUrl}/api/items")
                assertTrue(listJson.contains("\"jpa-item\""), "Expected jpa-item in GET /api/items: $listJson")

                RealSpringBootAotHarness.verifySecurityProbes(server.http, server.baseUrl, paths, requireLandlock)
            }
    }
}
