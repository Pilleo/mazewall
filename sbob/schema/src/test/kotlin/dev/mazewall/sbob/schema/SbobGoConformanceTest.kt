package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class SbobGoConformanceTest {
    @Serializable
    private data class ExecVector(
        val path: String,
        val args: List<String> = emptyList(),
    )

    @Serializable
    private data class OpenVector(
        val path: String,
    )

    @Serializable
    private data class ConformanceCase(
        val name: String,
        val profileJson: String,
        val allowedExecs: List<ExecVector> = emptyList(),
        val deniedExecs: List<ExecVector> = emptyList(),
        val deniedExecPaths: List<ExecVector> = emptyList(),
        val allowedOpens: List<OpenVector> = emptyList(),
        val deniedOpens: List<OpenVector> = emptyList(),
    )

    @Test
    fun `emitted v0_4_0 RuntimeProfiles pass upstream sbob-go Validate and match checks`(
        @TempDir tempDir: Path,
    ) {
        val cases =
            listOf(
                buildCase(
                    name = "fat-jar-pinned",
                    layout = PackagingLayout.FAT_JAR,
                    jarName = "order-service-1.4.0.jar",
                    containerJarPath = "/app/app.jar",
                    ioUringAbsent = true,
                    allowedExecs = listOf(
                        ExecVector("/opt/jdk25/bin/java", listOf("-jar", "/app/app.jar")),
                        ExecVector("/usr/lib/jvm/jdk-25/bin/java", listOf("-Xmx512m", "-jar", "/app/app.jar", "--server.port=8080")),
                    ),
                    deniedExecs = listOf(
                        ExecVector("/bin/sh", listOf("-c", "curl https://evil.test")),
                        ExecVector("/opt/jdk25/bin/java", listOf("-javaagent:/tmp/evil.jar", "-jar", "/app/app.jar")),
                        ExecVector("/opt/jdk25/bin/java", listOf("-Dexample.mode=unsafe", "-jar", "/app/app.jar")),
                    ),
                    forbiddenJvmArgs = listOf("-Dexample.mode=unsafe"),
                    deniedExecPaths = listOf(ExecVector("/bin/sh"), ExecVector("/usr/bin/curl")),
                    deniedOpens = listOf(OpenVector("/etc/shadow"), OpenVector("/app/app.jar"), OpenVector("/workspace/BOOT-INF/classes/App.class")),
                ),
                buildCase(
                    name = "fat-jar-fallback",
                    layout = PackagingLayout.FAT_JAR,
                    jarName = "order-service-1.4.0.jar",
                    containerJarPath = null,
                    ioUringAbsent = true,
                    allowedExecs = listOf(
                        ExecVector("/usr/bin/java", listOf("-jar", "/workspace/app/order-service-1.4.0.jar")),
                        ExecVector("/opt/jdk/bin/java", listOf("-jar", "order-service-1.4.0.jar", "--spring.profiles.active=prod")),
                    ),
                    deniedExecs = listOf(
                        ExecVector("/usr/bin/java", listOf("-jar", "/tmp/evil.jar")),
                        ExecVector("/usr/bin/java", listOf("@/dev/shm/flags", "-jar", "order-service-1.4.0.jar")),
                    ),
                    deniedExecPaths = listOf(ExecVector("/usr/bin/jcmd"), ExecVector("/usr/bin/bash")),
                    deniedOpens = listOf(OpenVector("/var/run/docker.sock")),
                ),
                buildCase(
                    name = "extracted-launcher",
                    layout = PackagingLayout.EXTRACTED_LAUNCHER,
                    jarName = "order-service-1.4.0.jar",
                    containerJarPath = null,
                    ioUringAbsent = false,
                    allowedExecs = listOf(
                        ExecVector("/layers/paketo-buildpacks_bellsoft-liberica/jre/bin/java", listOf("-cp", "/workspace", "org.springframework.boot.loader.launch.JarLauncher")),
                    ),
                    deniedExecs = listOf(
                        ExecVector("/layers/jre/bin/java", listOf("--source", "25", "/workspace/Exploit.java")),
                    ),
                    deniedExecPaths = listOf(ExecVector("/usr/bin/javac")),
                    deniedOpens = listOf(OpenVector("/etc/gshadow")),
                ),
                buildCase(
                    name = "native-binary",
                    layout = PackagingLayout.NATIVE_BINARY,
                    jarName = "order-service",
                    containerJarPath = null,
                    nativeBinaryPath = "/app/order-service",
                    ioUringAbsent = true,
                    allowedExecs = listOf(
                        ExecVector("/app/order-service", emptyList()),
                        ExecVector("/app/order-service", listOf("--server.port=8080")),
                    ),
                    deniedExecPaths = listOf(ExecVector("/bin/dash"), ExecVector("/usr/bin/wget")),
                    deniedOpens = listOf(OpenVector("/proc/kcore")),
                ),
            )

        val casesFile = tempDir.resolve("conformance-cases.json")
        Files.writeString(casesFile, Json.encodeToString(cases))

        val goDir = locateGoTestDir()
        val process =
            ProcessBuilder("go", "test", "-v", "./...")
                .directory(goDir.toFile())
                .apply { environment()["SBOB_CONFORMANCE_CASES"] = casesFile.toAbsolutePath().toString() }
                .redirectErrorStream(true)
                .start()
        val output = process.inputStream.bufferedReader().readText()
        val exitCode = process.waitFor()
        assertEquals(0, exitCode, "sbob-go conformance failed:\n$output")
        assertTrue(output.contains("PASS: TestSBoBGoConformance"), "Expected Go test PASS output:\n$output")
    }

    private fun buildCase(
        name: String,
        layout: PackagingLayout,
        jarName: String,
        containerJarPath: String?,
        ioUringAbsent: Boolean,
        nativeBinaryPath: String? = null,
        allowedExecs: List<ExecVector> = emptyList(),
        deniedExecs: List<ExecVector> = emptyList(),
        deniedExecPaths: List<ExecVector> = emptyList(),
        allowedOpens: List<OpenVector> = emptyList(),
        deniedOpens: List<OpenVector> = emptyList(),
        forbiddenJvmArgs: List<String> = emptyList(),
    ): ConformanceCase {
        val sampleDigest = Sha256.hexUtf8(name)
        val doc =
            RuntimeProfileDocument(
                metadata =
                    RuntimeProfileDocument.Metadata(
                        name = name,
                        labels =
                            mapOf(
                                RuntimeProfileDocument.LABEL_SUBJECT_TYPE to "container",
                                RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to "base",
                            ),
                        annotations =
                            mapOf(
                                RuntimeProfileDocument.ANNOTATION_SPEC_VERSION to RuntimeProfileDocument.SBOB_SPEC_VERSION,
                                RuntimeProfileDocument.ANNOTATION_STATUS to "completed",
                                RuntimeProfileDocument.ANNOTATION_COMPLETION to "partial",
                                RuntimeProfileDocument.ANNOTATION_PROVENANCE to "static-aot-rta",
                                RuntimeProfileDocument.ANNOTATION_WAIVER_COUNT to "0",
                                RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256 to sampleDigest,
                                RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256 to sampleDigest,
                            ),
                    ),
                spec =
                    RuntimeProfileDocument.Spec(
                        architectures = listOf("amd64"),
                        capabilities = emptyList(),
                        execs =
                            SbobPatternRenderer.renderExecs(
                                layout = layout,
                                jarName = jarName,
                                containerJarPath = containerJarPath,
                                nativeBinaryPath = nativeBinaryPath,
                            ),
                        endpoints =
                            listOf(
                                RuntimeProfileDocument.Endpoint(
                                    endpoint = SbobPatternRenderer.formatHttpEndpoint(0, "/api/v1/orders/{id}"),
                                    methods = listOf("GET"),
                                    direction = "inbound",
                                ),
                            ),
                        subtract =
                            SbobPatternRenderer.defaultSubtract(
                                layout = layout,
                                ioUringAbsent = ioUringAbsent,
                                forbiddenJvmArgs = forbiddenJvmArgs,
                            ),
                    ),
            )
        val roundTripped = RuntimeProfileCodec.fromYaml(RuntimeProfileCodec.toYaml(doc))
        return ConformanceCase(
            name = name,
            profileJson = RuntimeProfileCodec.toJson(roundTripped),
            allowedExecs = allowedExecs,
            deniedExecs = deniedExecs,
            deniedExecPaths = deniedExecPaths,
            allowedOpens = allowedOpens,
            deniedOpens = deniedOpens,
        )
    }

    private fun locateGoTestDir(): Path {
        val candidates =
            listOf(
                Path.of("src/test/go"),
                Path.of("sbob/schema/src/test/go"),
            )
        return candidates.firstOrNull { Files.isDirectory(it) }
            ?: error("Could not locate sbob/schema/src/test/go from cwd=${Path.of("").toAbsolutePath()}")
    }
}
