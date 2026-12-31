package dev.mazewall.sbob.cli

import com.sun.net.httpserver.HttpServer
import dev.mazewall.sbob.core.SbobFrameworkAdapter
import dev.mazewall.sbob.schema.ExitCode
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.ServiceLoader
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SbobCliErgonomicsAndGavTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `version flags per-subcommand help and unknown subcommand help fail closed`() {
        val (vLongCode, vLongOut, vLongErr) = runCli("--version")
        assertEquals(0, vLongCode, vLongErr)
        assertTrue(vLongOut.trim().startsWith("sbob "), "Unexpected --version output: $vLongOut")
        assertFalse(vLongOut.trim().removePrefix("sbob ").isBlank())

        val (vShortCode, vShortOut, vShortErr) = runCli("-V")
        assertEquals(0, vShortCode, vShortErr)
        assertEquals(vLongOut.trim(), vShortOut.trim())

        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("--version", "extra").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("-V", "--help").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("--help", "extra").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("-h", "--bogus").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("bogus-cmd", "--help").first)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("bogus-cmd", "-h").first)

        val (topCode, topOut, _) = runCli("--help")
        assertEquals(0, topCode)
        assertTrue(topOut.contains("--version"))
        assertTrue(topOut.contains("--gav"))
        assertTrue(topOut.contains("Exit codes:"))

        val allSubcommands =
            listOf(
                "generate",
                "explain",
                "diff",
                "reconcile",
                "xray",
                "xray-diff",
                "xray-compare",
                "seal-jar",
                "seal-classpath-dir",
                "seal-native",
                "generate-library",
                "seal-library",
                "attach-signature",
                "verify-digest",
                "benchmark-graalvm",
                "print-jlink",
            )
        for (cmd in allSubcommands) {
            val (code, out, err) = runCli(cmd, "--help")
            assertEquals(0, code, "Expected exit 0 for $cmd --help, err=$err")
            assertTrue(out.contains("Usage: sbob $cmd"), "Missing usage header for $cmd: $out")
            assertTrue(out.contains("Examples:"), "Missing examples section for $cmd: $out")
            assertTrue(out.contains("Exit codes:"), "Missing exit codes section for $cmd: $out")
        }
    }

    @Test
    fun `positional target classification double-dash flag-typo rejection and xray-diff positionals`() {
        val cleanJar = writeJar(tempDir.resolve("clean.jar"), mapOf("com/acme/Clean.class" to plainClass("com/acme/Clean")))
        val dashJar = writeJar(tempDir.resolve("-leading.jar"), mapOf("com/acme/Dash.class" to plainClass("com/acme/Dash")))
        val execJar = writeJar(tempDir.resolve("exec.jar"), mapOf("com/acme/Exec.class" to processClass("com/acme/Exec")))
        val jarDir = Files.createDirectories(tempDir.resolve("jar-dir"))
        Files.copy(cleanJar, jarDir.resolve("lib.jar"))
        val ociDir = writeMinimalOciDir(tempDir.resolve("oci-dir"))
        val reportJson = tempDir.resolve("base-report.json")
        val notesFile = Files.writeString(tempDir.resolve("notes.txt"), "hello\n", StandardCharsets.UTF_8)
        val symJar = Files.createSymbolicLink(tempDir.resolve("link.jar"), cleanJar)

        assertEquals(0, runCli("xray", cleanJar.toString(), "--format", "json", "--output", reportJson.toString()).first)
        val (dashCode, dashOut, dashErr) = runCli("xray", "--format", "json", "--", dashJar.toString())
        assertEquals(0, dashCode, dashErr)
        assertTrue(dashOut.contains("-leading.jar"))

        assertEquals(0, runCli("xray", jarDir.toString()).first)
        val (ociCode, ociOut, ociErr) = runCli("xray", ociDir.toString(), "--format", "json")
        assertEquals(0, ociCode, ociErr)
        assertTrue(ociOut.contains("oci"), "Expected OCI image mode for OCI layout dir: $ociOut")

        val badCalls =
            listOf(
                listOf("xray", "-format", "html", cleanJar.toString()),
                listOf("xray", "-V"),
                listOf("generate", "--jar", "-h", "--output-dir", tempDir.resolve("out").toString()),
                listOf("generate", "--jar", "-V", "--output-dir", tempDir.resolve("out").toString()),
                listOf("generate", "--", cleanJar.toString()),
                listOf("xray", cleanJar.toString(), execJar.toString()),
                listOf("xray", cleanJar.toString(), "--jar", cleanJar.toString()),
                listOf("xray", reportJson.toString()),
                listOf("xray", notesFile.toString()),
                listOf("xray", symJar.toString()),
                listOf("xray", tempDir.resolve("missing.jar").toString()),
                listOf("xray", "--maven-repo", tempDir.toUri().toString(), "--jar", cleanJar.toString()),
                listOf("xray", "--m2-cache", tempDir.toString(), "--jar", cleanJar.toString()),
                listOf("xray", "--no-transitive", "--jar", cleanJar.toString()),
                listOf("xray-diff", "--baseline", reportJson.toString(), "--jar", cleanJar.toString(), execJar.toString()),
                listOf("xray-diff", "--baseline", reportJson.toString(), cleanJar.toString(), execJar.toString()),
                listOf("xray-diff", cleanJar.toString(), execJar.toString(), "--update-baseline"),
                listOf("xray-compare", cleanJar.toString(), "--jar", execJar.toString()),
                listOf("xray-compare", cleanJar.toString(), "--gav", "com.demo:lib:1.0"),
                listOf("xray-compare", cleanJar.toString()),
            )
        for (args in badCalls) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
        }

        val (gavHintCode, _, gavHintErr) = runCli("xray", "com.example:missing-lib:1.2.3")
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, gavHintCode)
        assertTrue(gavHintErr.contains("--gav com.example:missing-lib:1.2.3"), "Expected --gav hint, got: $gavHintErr")

        val (onePosCode, onePosOut, onePosErr) = runCli("xray-diff", "--baseline", reportJson.toString(), execJar.toString())
        assertEquals(0, onePosCode, onePosErr)
        assertTrue(onePosOut.contains("JVM_EFFECT_PROCESS_EXEC"))

        val (twoPosCode, _, _) = runCli("xray-diff", cleanJar.toString(), execJar.toString(), "--fail-on-escalation")
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, twoPosCode)

        val diffHtmlPath = tempDir.resolve("diff.html")
        val (diffHtmlCode, diffHtmlOut, diffHtmlErr) =
            runCli("xray-diff", reportJson.toString(), execJar.toString(), "--format", "html", "--html-out", diffHtmlPath.toString())
        assertEquals(0, diffHtmlCode, diffHtmlErr)
        assertTrue(diffHtmlOut.contains("SBoB X-Ray Diff:") && diffHtmlOut.contains("html="))
        assertTrue(Files.readString(diffHtmlPath, StandardCharsets.UTF_8).contains("<!DOCTYPE html>"))
    }

    @Test
    fun `xray-compare preserves encounter order across positionals reports and flags and writes html`() {
        val cleanJar = writeJar(tempDir.resolve("order-clean.jar"), mapOf("com/acme/Clean.class" to plainClass("com/acme/Clean")))
        val execJar = writeJar(tempDir.resolve("order-exec.jar"), mapOf("com/acme/Exec.class" to processClass("com/acme/Exec")))
        val cleanReport = tempDir.resolve("order-clean.json")
        assertEquals(0, runCli("xray", cleanJar.toString(), "--format", "json", "--output", cleanReport.toString()).first)

        val (revCode, revOut, revErr) = runCli("xray-compare", execJar.toString(), cleanJar.toString(), "--format", "json")
        assertEquals(0, revCode, revErr)
        assertTrue(revOut.contains("\"uniqueToCandidateIndex\":0"), "Expected exec at index 0: $revOut")

        val (mixCode, mixOut, mixErr) = runCli("xray-compare", execJar.toString(), "--report", cleanReport.toString(), "--format", "json")
        assertEquals(0, mixCode, mixErr)
        assertTrue(mixOut.contains("\"uniqueToCandidateIndex\":0"), "Expected positional exec at index 0 before --report: $mixOut")

        val cmpHtml = tempDir.resolve("cmp.html")
        val (htmlCode, htmlOut, htmlErr) =
            runCli("xray-compare", "--report", cleanReport.toString(), "--jar", execJar.toString(), "--format", "html", "--html-out", cmpHtml.toString())
        assertEquals(0, htmlCode, htmlErr)
        assertTrue(htmlOut.contains("SBoB X-Ray Compare:") && htmlOut.contains("html="))
        assertTrue(Files.readString(cmpHtml, StandardCharsets.UTF_8).contains("<!DOCTYPE html>"))
    }

    @Test
    fun `resolves --gav over local file repo and loopback http server including transitive and checksum failure`() {
        val repoDir = tempDir.resolve("m2-repo")
        val cacheDir = tempDir.resolve("m2-cache")
        val helperJarBytes = jarBytes(mapOf("com/demo/Helper.class" to processClass("com/demo/Helper")))
        val rootJarBytes = jarBytes(mapOf("com/demo/Root.class" to plainClass("com/demo/Root")))
        writeRepoArtifact(repoDir, "com.demo", "helper", "1.0.0", helperJarBytes, emptyList())
        writeRepoArtifact(repoDir, "com.demo", "root", "1.0.0", rootJarBytes, listOf("com.demo:helper:1.0.0"))

        val (fileCode, fileOut, fileErr) =
            runCli(
                "xray",
                "--gav",
                "com.demo:root:1.0.0",
                "--maven-repo",
                repoDir.toUri().toString(),
                "--m2-cache",
                cacheDir.toString(),
                "--format",
                "json",
            )
        assertEquals(0, fileCode, fileErr)
        assertTrue(fileOut.contains("com.demo:root:1.0.0"))
        assertTrue(fileOut.contains("JVM_EFFECT_PROCESS_EXEC"), "Expected transitive helper capability: $fileOut")

        val noTransCache = tempDir.resolve("m2-cache-notrans")
        val (ntCode, ntOut, ntErr) =
            runCli(
                "xray",
                "--gav",
                "com.demo:root:1.0.0",
                "--maven-repo",
                repoDir.toUri().toString(),
                "--m2-cache",
                noTransCache.toString(),
                "--no-transitive",
                "--format",
                "json",
            )
        assertEquals(0, ntCode, ntErr)
        assertFalse(ntOut.contains("JVM_EFFECT_PROCESS_EXEC"), "Expected --no-transitive to omit helper: $ntOut")

        val server = createRepoServer(repoDir)
        try {
            val baseUrl = "http://127.0.0.1:${server.address.port}/maven2/"
            val httpCache = tempDir.resolve("m2-cache-http")
            val (httpCode, httpOut, httpErr) =
                runCli(
                    "xray-compare",
                    "--gav",
                    "com.demo:root:1.0.0",
                    "--gav",
                    "com.demo:helper:1.0.0",
                    "--maven-repo",
                    baseUrl,
                    "--m2-cache",
                    httpCache.toString(),
                    "--no-transitive",
                    "--format",
                    "json",
                )
            assertEquals(0, httpCode, httpErr)
            assertTrue(httpOut.contains("\"uniqueToCandidateIndex\":1"), "Expected helper-only exec at index 1: $httpOut")

            val baseJson = tempDir.resolve("gav-base.json")
            assertEquals(
                0,
                runCli(
                    "xray",
                    "--gav",
                    "com.demo:root:1.0.0",
                    "--maven-repo",
                    baseUrl,
                    "--m2-cache",
                    httpCache.toString(),
                    "--no-transitive",
                    "--format",
                    "json",
                    "--output",
                    baseJson.toString(),
                ).first,
            )
            val (diffGavCode, _, _) =
                runCli(
                    "xray-diff",
                    "--baseline",
                    baseJson.toString(),
                    "--gav",
                    "com.demo:helper:1.0.0",
                    "--maven-repo",
                    baseUrl,
                    "--m2-cache",
                    httpCache.toString(),
                    "--fail-on-escalation",
                )
            assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, diffGavCode)

            val shaFile = repoDir.resolve("com/demo/helper/1.0.0/helper-1.0.0.jar.sha256")
            Files.writeString(shaFile, "0".repeat(64) + "\n", StandardCharsets.UTF_8)
            val badCache = tempDir.resolve("m2-cache-bad")
            val (badCode, _, _) =
                runCli(
                    "xray",
                    "--gav",
                    "com.demo:helper:1.0.0",
                    "--maven-repo",
                    baseUrl,
                    "--m2-cache",
                    badCache.toString(),
                )
            assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, badCode)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `standalone cli runtime discovers all four framework adapters via ServiceLoader`() {
        val discoveredIds = ServiceLoader.load(SbobFrameworkAdapter::class.java).map { it.id }.toSet()
        assertEquals(
            setOf("spring-boot-aot", "quarkus-fast-jar", "micronaut-aot", "helidon"),
            discoveredIds,
        )
    }

    @Test
    fun `rejects help trailing args help assignments symlinked oci metadata and target archive overwrites`() {
        val helpBadCalls =
            listOf(
                listOf("xray", "--help", "extra-arg"),
                listOf("xray", "-h", "extra-arg"),
                listOf("xray", "--help", "--", "extra-arg"),
                listOf("xray-diff", "--help", "extra-arg"),
                listOf("xray-compare", "--help", "extra-arg"),
                listOf("xray", "--help=false"),
                listOf("xray", "--help=true"),
                listOf("xray", "--help="),
                listOf("xray-diff", "--help=false"),
                listOf("xray-compare", "--help=false"),
            )
        for (args in helpBadCalls) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
        }

        val realOciDir = writeMinimalOciDir(tempDir.resolve("real-oci"))
        val symOciLayoutDir = Files.createDirectories(tempDir.resolve("sym-oci-layout"))
        Files.createSymbolicLink(symOciLayoutDir.resolve("oci-layout"), realOciDir.resolve("oci-layout"))
        Files.copy(realOciDir.resolve("index.json"), symOciLayoutDir.resolve("index.json"))
        val symIndexDir = Files.createDirectories(tempDir.resolve("sym-index"))
        Files.copy(realOciDir.resolve("oci-layout"), symIndexDir.resolve("oci-layout"))
        Files.createSymbolicLink(symIndexDir.resolve("index.json"), realOciDir.resolve("index.json"))
        for (dir in listOf(symOciLayoutDir, symIndexDir)) {
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                runCli("xray", dir.toString()).first,
                "Expected exit 18 for symlinked OCI metadata in $dir",
            )
        }

        val targetJar = writeJar(tempDir.resolve("target.jar"), mapOf("com/acme/Target.class" to plainClass("com/acme/Target")))
        val originalBytes = Files.readAllBytes(targetJar)
        val baseJson = tempDir.resolve("target-base.json")
        assertEquals(0, runCli("xray", targetJar.toString(), "--format", "json", "--output", baseJson.toString()).first)
        assertEquals(0, runCli("xray-diff", baseJson.toString(), baseJson.toString()).first)

        val xrayOverwriteCalls =
            listOf(
                listOf("xray", targetJar.toString(), "--output", targetJar.toString()),
                listOf("xray", targetJar.toString(), "--html-out", targetJar.toString()),
                listOf("xray", "--jar", targetJar.toString(), "--json-out", targetJar.toString()),
            )
        for (args in xrayOverwriteCalls) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
            assertArrayEquals(originalBytes, Files.readAllBytes(targetJar), "Target JAR bytes modified by $args")
        }

        val diffOverwriteCalls =
            listOf(
                listOf("xray-diff", baseJson.toString(), targetJar.toString(), "--write-candidate", targetJar.toString()),
                listOf("xray-diff", baseJson.toString(), targetJar.toString(), "--output", targetJar.toString()),
                listOf("xray-diff", baseJson.toString(), targetJar.toString(), "--html-out", targetJar.toString()),
                listOf("xray-diff", "--baseline", targetJar.toString(), targetJar.toString()),
                listOf("xray-diff", "--baseline", baseJson.toString(), "--jar", targetJar.toString(), "--write-candidate", targetJar.toString()),
            )
        for (args in diffOverwriteCalls) {
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli(args).first, "Expected exit 18 for $args")
            assertArrayEquals(originalBytes, Files.readAllBytes(targetJar), "Target JAR bytes modified by $args")
        }
    }

    private fun runCli(vararg args: String): Triple<Int, String, String> = runCli(args.toList())

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun writeRepoArtifact(
        repoRoot: Path,
        groupId: String,
        artifactId: String,
        version: String,
        jarData: ByteArray,
        deps: List<String>,
    ) {
        val dir = Files.createDirectories(repoRoot.resolve(groupId.replace('.', '/')).resolve(artifactId).resolve(version))
        val depsXml =
            deps.joinToString("\n") { coord ->
                val parts = coord.split(':')
                "<dependency><groupId>${parts[0]}</groupId><artifactId>${parts[1]}</artifactId><version>${parts[2]}</version></dependency>"
            }
        val pom =
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>$groupId</groupId>
              <artifactId>$artifactId</artifactId>
              <version>$version</version>
              <packaging>jar</packaging>
              <dependencies>$depsXml</dependencies>
            </project>
            """.trimIndent()
        val pomPath = dir.resolve("$artifactId-$version.pom")
        val jarPath = dir.resolve("$artifactId-$version.jar")
        Files.writeString(pomPath, pom, StandardCharsets.UTF_8)
        Files.writeString(dir.resolve("$artifactId-$version.pom.sha256"), "${sha256(pom.toByteArray(StandardCharsets.UTF_8))}\n")
        Files.write(jarPath, jarData)
        Files.writeString(dir.resolve("$artifactId-$version.jar.sha256"), "${sha256(jarData)}\n")
    }

    private fun createRepoServer(repoRoot: Path): HttpServer {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/maven2/") { exchange ->
            val rel = exchange.requestURI.path.removePrefix("/maven2/")
            val target = repoRoot.resolve(rel).normalize()
            if (!target.startsWith(repoRoot.normalize()) || !Files.isRegularFile(target)) {
                exchange.sendResponseHeaders(404, -1)
            } else {
                val bytes = Files.readAllBytes(target)
                exchange.sendResponseHeaders(200, bytes.size.toLong())
                exchange.responseBody.use { it.write(bytes) }
            }
            exchange.close()
        }
        server.start()
        return server
    }

    private fun writeMinimalOciDir(root: Path): Path {
        val blobsDir = Files.createDirectories(root.resolve("blobs/sha256"))
        val cfg = """{"architecture":"amd64","os":"linux","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val cfgHex = sha256(cfg)
        Files.write(blobsDir.resolve(cfgHex), cfg)
        val manifest =
            """{"schemaVersion":2,"config":{"digest":"sha256:$cfgHex","size":${cfg.size}},"layers":[]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val manHex = sha256(manifest)
        Files.write(blobsDir.resolve(manHex), manifest)
        Files.writeString(root.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(
            root.resolve("index.json"),
            """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manHex","platform":{"os":"linux","architecture":"amd64"}}]}""",
        )
        return root
    }

    private fun plainClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ok", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun processClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("exec", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ): Path {
        Files.write(dest, jarBytes(entries))
        return dest
    }

    private fun jarBytes(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, data) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun sha256(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}
