package dev.mazewall.sbob.spring

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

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

    @Test
    fun `runs real Spring Boot 4_2 AOT EXTRACTED_LAUNCHER via jarmode tools under live Seccomp and rejects writable mount by default`(
        @TempDir tmp: Path,
    ) {
        val caps = RealSpringBootAotHarness.assumeKernelReady(requireLandlock = false)
        assertTrue(caps.seccompTsyncSupported)
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val aotDb = tmp.resolve("aot-placeholder.db")
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realAppClasspath"),
                javaSources = jdbcSources(),
                mainClass = "com.acme.orders.RealOrdersApplication",
                appName = "real-orders-app",
                aotArgs =
                    listOf(
                        "--spring.datasource.url=jdbc:sqlite:$aotDb",
                        "--spring.datasource.driver-class-name=org.sqlite.JDBC",
                        "--app.db.path=$aotDb",
                    ),
                options =
                    RealSpringBootAotHarness.fixtureGeneratorOptions(
                        layout = PackagingLayout.EXTRACTED_LAUNCHER,
                        profileName = "real-orders-sqlite",
                        waivers =
                            RealSpringBootAotHarness.withProbeExecWaiver(
                                "com/acme/orders/ItemController",
                                RealSpringBootAotHarness.sqliteJniWaivers(),
                            ),
                    ),
                sealedJarName = "real-orders-extracted-sealed.jar",
            )
        val extractedDir = extractWithSpringBootTools(built.sealedJar, tmp.resolve("extracted-app"))
        val verified = SealVerifier.loadVerifiedExtractedLauncher(extractedDir, requireReadOnlyMount = false)
        assertEquals(built.canonicalContentSha256, verified.sealManifest.subject.canonicalContentSha256)
        assertEquals(listOf(PackagingLayout.EXTRACTED_LAUNCHER), verified.jvmProfile.runtimeInvariants.allowedPackagingLayouts)
        verifyJdbcProfile(verified, built.reachableClasses)

        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        if (!Files.getFileStore(extractedDir).isReadOnly) {
            assertWritableExtractedMountRejected(agentJar, extractedDir, paths)
        }
        exerciseLiveServer(
            agentJar = agentJar,
            agentExtraArgs = ",requireReadOnlyMount=false",
            launchArgs = listOf("-cp", extractedDir.toString(), "org.springframework.boot.loader.launch.JarLauncher"),
            paths = paths,
            requireLandlock = false,
        )
    }

    private fun verifyRealSpringBootApp(
        tmp: Path,
        requireLandlock: Boolean,
    ) {
        RealSpringBootAotHarness.assumeKernelReady(requireLandlock)
        val agentJar = RealSpringBootAotHarness.requireAgentJar()
        val aotDb = tmp.resolve("aot-placeholder.db")
        val built =
            RealSpringBootAotHarness.buildAndSealFatJar(
                tmp = tmp,
                appLibs = RealSpringBootAotHarness.resolveAppLibraries("sbob.spring.realAppClasspath"),
                javaSources = jdbcSources(),
                mainClass = "com.acme.orders.RealOrdersApplication",
                appName = "real-orders-app",
                aotArgs =
                    listOf(
                        "--spring.datasource.url=jdbc:sqlite:$aotDb",
                        "--spring.datasource.driver-class-name=org.sqlite.JDBC",
                        "--app.db.path=$aotDb",
                    ),
                options =
                    RealSpringBootAotHarness.fixtureGeneratorOptions(
                        layout = PackagingLayout.FAT_JAR,
                        profileName = "real-orders-sqlite",
                        waivers =
                            RealSpringBootAotHarness.withProbeExecWaiver(
                                "com/acme/orders/ItemController",
                                RealSpringBootAotHarness.sqliteJniWaivers(),
                            ),
                    ),
                sealedJarName = "real-orders-sealed.jar",
            )
        verifyJdbcProfile(built.verified, built.reachableClasses)

        val paths = RealSpringBootAotHarness.createFixturePaths(tmp)
        exerciseLiveServer(
            agentJar = agentJar,
            agentExtraArgs = "",
            launchArgs = listOf("-jar", built.sealedJar.toString()),
            paths = paths,
            requireLandlock = requireLandlock,
        )
    }

    private fun verifyJdbcProfile(
        verified: dev.mazewall.sbob.core.VerifiedSealBundle,
        reachableClasses: Set<String>,
    ) {
        RealSpringBootAotHarness.verifyCommonProfileInvariants(verified, reachableClasses)
        val profile = verified.jvmProfile
        assertTrue(
            profile.nativeLibraries.bundledLoadAllowed.any { it.entryPath.contains("libsqlitejdbc.so") },
            "Expected bundled libsqlitejdbc.so in nativeLibraries.bundledLoadAllowed",
        )
        assertTrue(
            "SQLITE-JDBC-JNI-01" in profile.audit.appliedWaivers.map { it.id },
            "Expected SQLITE-JDBC-JNI-01 in appliedWaivers: ${profile.audit.appliedWaivers}",
        )
    }

    private fun exerciseLiveServer(
        agentJar: Path,
        agentExtraArgs: String,
        launchArgs: List<String>,
        paths: RealSpringBootAotHarness.FixturePaths,
        requireLandlock: Boolean,
    ) {
        RealSpringBootAotHarness
            .startConfinedServer(
                agentJar = agentJar,
                agentExtraArgs = agentExtraArgs,
                appJvmArgs =
                    listOf(
                        "-Dorg.sqlite.tmpdir=${paths.allowedTmpDir}",
                        "-Dapp.db.path=${paths.dbFile}",
                        "-Dspring.datasource.url=jdbc:sqlite:${paths.dbFile}",
                        "-Dspring.datasource.driver-class-name=org.sqlite.JDBC",
                    ),
                launchArgs = launchArgs,
                paths = paths,
            ).use { server ->
                verifyHttpAndJsonEndpoints(server.http, server.baseUrl)
                RealSpringBootAotHarness.verifySecurityProbes(server.http, server.baseUrl, paths, requireLandlock)
            }
    }

    private fun verifyHttpAndJsonEndpoints(
        http: java.net.http.HttpClient,
        baseUrl: String,
    ) {
        assertEquals("OK", RealSpringBootAotHarness.httpGet(http, "$baseUrl/health"))
        assertEquals("INSERTED:alpha", RealSpringBootAotHarness.httpPost(http, "$baseUrl/items?name=alpha"))
        assertEquals("INSERTED:beta", RealSpringBootAotHarness.httpPost(http, "$baseUrl/items?name=beta"))
        assertEquals("alpha,beta", RealSpringBootAotHarness.httpGet(http, "$baseUrl/items"))

        val createdRes = RealSpringBootAotHarness.httpPostJson(http, "$baseUrl/api/items", """{"name":"gamma"}""")
        assertEquals(200, createdRes.statusCode(), "Unexpected status for POST /api/items: ${createdRes.body()}")
        assertTrue(createdRes.body().contains("\"name\":\"gamma\""), "Expected gamma DTO: ${createdRes.body()}")
        assertTrue(createdRes.body().contains("\"id\":"), "Expected generated id in DTO: ${createdRes.body()}")

        val listJson = RealSpringBootAotHarness.httpGet(http, "$baseUrl/api/items")
        assertTrue(
            listJson.contains("\"alpha\"") && listJson.contains("\"beta\"") && listJson.contains("\"gamma\""),
            "Expected all items in JSON list response: $listJson",
        )

        val badReqRes = RealSpringBootAotHarness.httpPostJson(http, "$baseUrl/api/items", """{"name":"   "}""")
        assertEquals(400, badReqRes.statusCode(), "Expected HTTP 400 ProblemDetail: ${badReqRes.body()}")
        val contentType = badReqRes.headers().firstValue("content-type").orElse("")
        assertTrue(contentType.contains("application/problem+json"), "Expected problem+json Content-Type, got '$contentType'")
        assertTrue(
            badReqRes.body().contains("Item name must not be blank") && badReqRes.body().contains("400"),
            "Expected ProblemDetail payload: ${badReqRes.body()}",
        )
    }

    private fun extractWithSpringBootTools(
        sealedJar: Path,
        destDir: Path,
    ): Path {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val cmd =
            listOf(
                javaBin,
                "-Djarmode=tools",
                "-jar",
                sealedJar.toString(),
                "extract",
                "--launcher",
                "--destination",
                destDir.toString(),
            )
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val out = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "Timed out running jarmode=tools extract")
        assertEquals(0, proc.exitValue(), "jarmode=tools extract failed:\n$out")
        assertTrue(Files.isDirectory(destDir.resolve("BOOT-INF")), "Expected BOOT-INF directory in $destDir")
        return destDir
    }

    private fun assertWritableExtractedMountRejected(
        agentJar: Path,
        extractedDir: Path,
        paths: RealSpringBootAotHarness.FixturePaths,
    ) {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val writablePaths = listOf(paths.allowedTmpDir, paths.allowedDbDir).joinToString(File.pathSeparator)
        val cmd =
            listOf(
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-Dspring.aot.enabled=true",
                "-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true,writablePaths=$writablePaths",
                "-cp",
                extractedDir.toString(),
                "org.springframework.boot.loader.launch.JarLauncher",
            )
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val out = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "Timed out waiting for ST_RDONLY rejection")
        assertEquals(
            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code,
            proc.exitValue(),
            "Expected Exit Code 21 on writable EXTRACTED_LAUNCHER root:\n$out",
        )
        assertTrue(
            out.contains("ST_RDONLY") || out.contains("read-only", ignoreCase = true),
            "Expected ST_RDONLY diagnostic on writable EXTRACTED_LAUNCHER root:\n$out",
        )
    }

    private fun jdbcSources(): Map<String, String> =
        mapOf(
            "com/acme/orders/RealOrdersApplication.java" to realOrdersApplicationJava(),
            "com/acme/orders/ReadinessReporter.java" to RealSpringBootAotHarness.commonReadinessReporterJava(),
            "com/acme/orders/PureComputeEnclave.java" to RealSpringBootAotHarness.commonPureComputeEnclaveJava(),
            "com/acme/orders/CreateItemRequest.java" to RealSpringBootAotHarness.commonCreateItemRequestJava(),
            "com/acme/orders/ItemDto.java" to RealSpringBootAotHarness.commonItemDtoJava(),
            "com/acme/orders/ItemsResponse.java" to RealSpringBootAotHarness.commonItemsResponseJava(),
            "com/acme/orders/ItemController.java" to itemControllerJava(),
            "com/acme/orders/DeadRceGadget.java" to RealSpringBootAotHarness.commonDeadRceGadgetJava(),
        )

    private fun realOrdersApplicationJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.boot.ApplicationRunner;
        import org.springframework.boot.SpringApplication;
        import org.springframework.boot.autoconfigure.SpringBootApplication;
        import org.springframework.boot.context.event.ApplicationReadyEvent;
        import org.springframework.context.ApplicationListener;
        import org.springframework.context.annotation.Bean;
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
        }
        """.trimIndent()

    private fun itemControllerJava(): String =
        """
        package com.acme.orders;

        import dev.mazewall.sbob.spring.SbobEnclaveDispatcher;
        import dev.mazewall.sbob.spring.SbobRuntimeContext;
        import org.springframework.http.HttpStatus;
        import org.springframework.http.ProblemDetail;
        import org.springframework.http.ResponseEntity;
        import org.springframework.jdbc.core.JdbcTemplate;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.PostMapping;
        import org.springframework.web.bind.annotation.RequestBody;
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

            @PostMapping("/api/items")
            public ResponseEntity<?> createItemJson(@RequestBody CreateItemRequest request) {
                if (request == null || request.name() == null || request.name().isBlank()) {
                    ProblemDetail problem =
                        ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Item name must not be blank");
                    return ResponseEntity.of(problem).build();
                }
                String trimmed = request.name().trim();
                jdbcTemplate.update("INSERT INTO items(name) VALUES (?)", trimmed);
                ItemDto created =
                    jdbcTemplate.queryForObject(
                        "SELECT id, name FROM items WHERE name = ? ORDER BY id DESC LIMIT 1",
                        (rs, rowNum) -> new ItemDto(rs.getLong("id"), rs.getString("name")),
                        trimmed
                    );
                return ResponseEntity.ok(created);
            }

            @GetMapping("/api/items")
            public ItemsResponse listItemsJson() {
                List<ItemDto> rows =
                    jdbcTemplate.query(
                        "SELECT id, name FROM items ORDER BY id",
                        (rs, rowNum) -> new ItemDto(rs.getLong("id"), rs.getString("name"))
                    );
                return new ItemsResponse(rows);
            }

        ${RealSpringBootAotHarness.commonProbeMethodsJava("ItemController")}
        }
        """.trimIndent()
}
