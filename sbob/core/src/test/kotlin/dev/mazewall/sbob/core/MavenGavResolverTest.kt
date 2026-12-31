package dev.mazewall.sbob.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import dev.mazewall.sbob.core.internal.GavCoordinate
import dev.mazewall.sbob.core.internal.MavenGavResolutionOptions
import dev.mazewall.sbob.core.internal.MavenGavResolver
import dev.mazewall.sbob.core.internal.validateRedirectTarget
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import kotlin.time.measureTime

class MavenGavResolverTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `resolves parent BOM inheritance bundle packaging exclusions and skips optional test provided`() {
        val repoDir = tempDir.resolve("repo")
        val cacheDir = tempDir.resolve("cache")
        populateJacksonLikeRepo(repoDir)

        val resolved =
            MavenGavResolver.resolve(
                "com.example:databind:2.18.2",
                MavenGavResolutionOptions(
                    repositories = listOf(repoDir.toUri().toString()),
                    m2CacheDir = cacheDir,
                ),
            )
        assertEquals(
            listOf(
                "com.example:databind:2.18.2",
                "com.example:core:2.18.2",
                "com.example:annotations:2.18.2",
            ),
            resolved.resolvedCoordinates.map { it.displayCoordinates },
        )
        assertEquals(3, resolved.jarPaths.size)
        assertTrue(resolved.jarPaths.all { Files.isRegularFile(it) })
        assertEquals(2, resolved.skippedOptionalOrProvided)

        val rootOnly =
            MavenGavResolver.resolve(
                "com.example:databind:2.18.2",
                MavenGavResolutionOptions(
                    repositories = listOf(repoDir.toUri().toString()),
                    m2CacheDir = tempDir.resolve("cache-no-trans"),
                    transitive = false,
                ),
            )
        assertEquals(listOf("com.example:databind:2.18.2"), rootOnly.resolvedCoordinates.map { it.displayCoordinates })
    }

    @Test
    fun `verifies remote SHA-256 and SHA-1 checksums handles 429 fallback and fails closed on mismatch or missing checksum`() {
        val jarBytes = buildTinyJar("hello.txt", "world")
        val pomBytes =
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.example</groupId>
              <artifactId>solo</artifactId>
              <version>1.0.0</version>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val sha256Pom = sha256Hex(pomBytes)
        val sha1Pom = sha1Hex(pomBytes)
        val sha256Jar = sha256Hex(jarBytes)
        val sha1Jar = sha1Hex(jarBytes)

        val primaryHits = AtomicInteger(0)
        val primary =
            startServer { ex ->
                primaryHits.incrementAndGet()
                sendStatus(ex, 429, "rate limited")
            }
        val files =
            mutableMapOf(
                "/maven2/com/example/solo/1.0.0/solo-1.0.0.pom" to pomBytes,
                "/maven2/com/example/solo/1.0.0/solo-1.0.0.pom.sha256" to "$sha256Pom  solo-1.0.0.pom\n".toByteArray(StandardCharsets.UTF_8),
                "/maven2/com/example/solo/1.0.0/solo-1.0.0.jar" to jarBytes,
                "/maven2/com/example/solo/1.0.0/solo-1.0.0.jar.sha1" to "$sha1Jar *solo-1.0.0.jar\n".toByteArray(StandardCharsets.UTF_8),
            )
        val mirror =
            startServer { ex ->
                val data = files[ex.requestURI.path]
                if (data == null) sendStatus(ex, 404, "not found") else sendBytes(ex, 200, data)
            }
        try {
            val cache = tempDir.resolve("http-cache")
            val result =
                MavenGavResolver.resolve(
                    "com.example:solo:1.0.0",
                    MavenGavResolutionOptions(
                        repositories = listOf("http://127.0.0.1:${primary.address.port}/maven2/", "http://127.0.0.1:${mirror.address.port}/maven2/"),
                        m2CacheDir = cache,
                    ),
                )
            assertTrue(primaryHits.get() >= 1)
            assertEquals(1, result.jarPaths.size)
            val cachedJar = result.jarPaths.single()
            assertEquals(sha256Jar, Files.readString(cachedJar.resolveSibling("solo-1.0.0.jar.sha256")).trim())

            // Corrupt cached sidecar -> exit 21
            Files.writeString(cachedJar.resolveSibling("solo-1.0.0.jar.sha256"), "0".repeat(64) + "\n")
            assertExit(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED) {
                MavenGavResolver.resolve(
                    "com.example:solo:1.0.0",
                    MavenGavResolutionOptions(repositories = listOf("http://127.0.0.1:${mirror.address.port}/maven2/"), m2CacheDir = cache),
                )
            }

            // Remote SHA-256 mismatch -> exit 21 and nothing left in cache
            files["/maven2/com/example/solo/1.0.0/solo-1.0.0.pom.sha256"] = "f".repeat(64).toByteArray(StandardCharsets.UTF_8)
            val badCache = tempDir.resolve("bad-cache")
            assertExit(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED) {
                MavenGavResolver.resolve(
                    "com.example:solo:1.0.0",
                    MavenGavResolutionOptions(repositories = listOf("http://127.0.0.1:${mirror.address.port}/maven2/"), m2CacheDir = badCache),
                )
            }
            assertFalse(Files.exists(badCache.resolve("com/example/solo/1.0.0/solo-1.0.0.pom")))

            // Missing both checksums -> exit 21
            files.remove("/maven2/com/example/solo/1.0.0/solo-1.0.0.pom.sha256")
            files.remove("/maven2/com/example/solo/1.0.0/solo-1.0.0.pom.sha1")
            assertExit(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED) {
                MavenGavResolver.resolve(
                    "com.example:solo:1.0.0",
                    MavenGavResolutionOptions(repositories = listOf("http://127.0.0.1:${mirror.address.port}/maven2/"), m2CacheDir = tempDir.resolve("missing-sum-cache")),
                )
            }

            // Verify SHA-1-only POM fallback works cleanly too
            files["/maven2/com/example/solo/1.0.0/solo-1.0.0.pom.sha1"] = sha1Pom.toByteArray(StandardCharsets.UTF_8)
            val sha1Ok =
                MavenGavResolver.resolve(
                    "com.example:solo:1.0.0",
                    MavenGavResolutionOptions(repositories = listOf("http://127.0.0.1:${mirror.address.port}/maven2/"), m2CacheDir = tempDir.resolve("sha1-ok-cache")),
                )
            assertEquals(1, sha1Ok.jarPaths.size)
        } finally {
            primary.stop(0)
            mirror.stop(0)
        }
    }

    @Test
    fun `rejects invalid coordinates non-loopback http redirect downgrades XXE ranges and enforces offline and timeout`() {
        val badCoords =
            listOf(
                "",
                "com.example:lib",
                "com.example:lib:1.0:c:extra",
                "com..evil:lib:1.0",
                ".com.evil:lib:1.0",
                "-com:lib:1.0",
                "com.example:../evil:1.0",
                "com.example:a\\b:1.0",
                "com.example:lib:1.0-SNAPSHOT",
                "com.example:lib:1.0-snapshot",
                "com.example:lib:1.0-20231001.123456-1",
                "com.example:lib:1.0 ",
                "com.example:lib:1.0:",
            )
        badCoords.forEach { bad ->
            assertExit(ExitCode.ERR_INVALID_CONFIGURATION) { GavCoordinate.parse(bad) }
        }
        assertEquals("com/example/lib/1.0/lib-1.0.pom", GavCoordinate.parse("com.example:lib:1.0:natives").toRepositoryRelativePath("pom"))
        assertEquals("com/example/lib/1.0/lib-1.0-natives.jar", GavCoordinate.parse("com.example:lib:1.0:natives").toRepositoryRelativePath("jar"))
        assertTrue(MavenGavResolver.defaultRepositories(isCi = true).first().contains("googleapis"))
        assertTrue(MavenGavResolver.defaultRepositories(isCi = false).first().contains("repo.maven.apache.org"))

        // Non-loopback http and unsupported schemes rejected
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            MavenGavResolver.resolve("com.example:a:1.0", MavenGavResolutionOptions(repositories = listOf("http://repo.example.com/maven2/"), m2CacheDir = tempDir.resolve("c1")))
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            MavenGavResolver.resolve("com.example:a:1.0", MavenGavResolutionOptions(repositories = listOf("ftp://repo.example.com/maven2/"), m2CacheDir = tempDir.resolve("c2")))
        }

        // Direct HTTPS -> HTTP / file redirect downgrade refusals
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("https://repo.maven.apache.org/maven2/a.jar"), "http://repo.maven.apache.org/maven2/a.jar")
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("https://repo.maven.apache.org/maven2/a.jar"), "file:///etc/passwd")
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("http://127.0.0.1:8080/a.jar"), "http://example.com/a.jar")
        }

        // Live redirect refusal + offline mode + socket timeout
        val hits = AtomicInteger(0)
        val slowRelease = CountDownLatch(1)
        val redirectServer =
            startServer { ex ->
                ex.responseHeaders.add("Location", "http://example.com/evil.pom")
                sendStatus(ex, 302, "")
            }
        val slowServer =
            startServer { ex ->
                hits.incrementAndGet()
                slowRelease.await(2, TimeUnit.SECONDS)
                sendStatus(ex, 404, "slow")
            }
        try {
            assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
                MavenGavResolver.resolve(
                    "com.example:a:1.0",
                    MavenGavResolutionOptions(repositories = listOf("http://127.0.0.1:${redirectServer.address.port}/maven2/"), m2CacheDir = tempDir.resolve("redir-cache")),
                )
            }
            assertExit(ExitCode.ERR_INVALID_INPUT) {
                MavenGavResolver.resolve(
                    "com.example:miss:1.0",
                    MavenGavResolutionOptions(
                        repositories = listOf("http://127.0.0.1:${slowServer.address.port}/maven2/"),
                        m2CacheDir = tempDir.resolve("offline-miss"),
                        offline = true,
                    ),
                )
            }
            assertEquals(0, hits.get(), "Offline mode must never open HTTP requests")

            assertExit(ExitCode.ERR_INVALID_INPUT) {
                MavenGavResolver.resolve(
                    "com.example:slow:1.0",
                    MavenGavResolutionOptions(
                        repositories = listOf("http://127.0.0.1:${slowServer.address.port}/maven2/"),
                        m2CacheDir = tempDir.resolve("timeout-cache"),
                        requestTimeout = Duration.ofMillis(150),
                        totalTimeout = Duration.ofSeconds(2),
                    ),
                )
            }
        } finally {
            slowRelease.countDown()
            redirectServer.stop(0)
            slowServer.stop(0)
        }

        // Offline cache hit succeeds
        val offlineRepo = tempDir.resolve("offline-hit-cache")
        writeRepoFile(
            offlineRepo,
            "com/example/hit/1.0.0/hit-1.0.0.pom",
            "<project><groupId>com.example</groupId><artifactId>hit</artifactId><version>1.0.0</version></project>".toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(offlineRepo, "com/example/hit/1.0.0/hit-1.0.0.jar", buildTinyJar("a.txt", "ok"))
        val hit =
            MavenGavResolver.resolve(
                "com.example:hit:1.0.0",
                MavenGavResolutionOptions(m2CacheDir = offlineRepo, offline = true),
            )
        assertEquals(1, hit.jarPaths.size)

        // XXE DOCTYPE and version ranges / unresolved placeholders fail closed with ERR_INVALID_INPUT (10)
        val xxeRepo = tempDir.resolve("xxe-repo")
        writeRepoFile(
            xxeRepo,
            "com/example/xxe/1.0/xxe-1.0.pom",
            """<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><groupId>com.example</groupId><artifactId>xxe</artifactId><version>1.0</version></project>"""
                .toByteArray(StandardCharsets.UTF_8),
        )
        assertExit(ExitCode.ERR_INVALID_INPUT) {
            MavenGavResolver.resolve("com.example:xxe:1.0", MavenGavResolutionOptions(repositories = listOf(xxeRepo.toString()), m2CacheDir = tempDir.resolve("xxe-cache")))
        }

        val rangeRepo = tempDir.resolve("range-repo")
        writeRepoFile(
            rangeRepo,
            "com/example/rng/1.0/rng-1.0.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>rng</artifactId><version>1.0</version>
              <dependencies>
                <dependency><groupId>com.example</groupId><artifactId>dep</artifactId><version>[1.0,2.0)</version></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        val ex =
            assertExit(ExitCode.ERR_INVALID_INPUT) {
                MavenGavResolver.resolve("com.example:rng:1.0", MavenGavResolutionOptions(repositories = listOf(rangeRepo.toUri().toString()), m2CacheDir = tempDir.resolve("rng-cache")))
            }
        assertTrue(ex.message.orEmpty().contains("--no-transitive"))
    }

    @Test
    fun `fails closed in milliseconds on billion-laughs sibling property expansion`() {
        val repo = tempDir.resolve("laughs-repo")
        val props =
            buildString {
                appendLine("<p9>${"A".repeat(16)}</p9>")
                for (i in 8 downTo 0) {
                    val refs = (1..8).joinToString("") { "\${p${i + 1}}" }
                    appendLine("<p$i>$refs</p$i>")
                }
            }
        writeRepoFile(
            repo,
            "com/example/laughs/1.0/laughs-1.0.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>laughs</artifactId><version>1.0</version>
              <properties>$props</properties>
              <dependencies>
                <dependency><groupId>com.example</groupId><artifactId>dep</artifactId><version>${'$'}{p0}</version></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        val elapsed =
            measureTime {
                assertExit(ExitCode.ERR_INVALID_INPUT) {
                    MavenGavResolver.resolve("com.example:laughs:1.0", MavenGavResolutionOptions(repositories = listOf(repo.toUri().toString()), m2CacheDir = tempDir.resolve("laughs-cache")))
                }
            }
        assertTrue(elapsed < kotlin.time.Duration.parse("2s"), "Billion-laughs POM took too long: $elapsed")

        val stepRepo = tempDir.resolve("steps-repo")
        val stepProps =
            buildString {
                appendLine("<p9></p9>")
                for (i in 8 downTo 0) {
                    val refs = (1..120).joinToString("") { "\${p${i + 1}}" }
                    appendLine("<p$i>$refs</p$i>")
                }
            }
        writeRepoFile(
            stepRepo,
            "com/example/steps/1.0/steps-1.0.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>steps</artifactId><version>1.0</version>
              <properties>$stepProps</properties>
              <dependencies>
                <dependency><groupId>com.example</groupId><artifactId>dep</artifactId><version>${'$'}{p0}1.0</version></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        val stepElapsed =
            measureTime {
                assertExit(ExitCode.ERR_INVALID_INPUT) {
                    MavenGavResolver.resolve("com.example:steps:1.0", MavenGavResolutionOptions(repositories = listOf(stepRepo.toUri().toString()), m2CacheDir = tempDir.resolve("steps-cache")))
                }
            }
        assertTrue(stepElapsed < kotlin.time.Duration.parse("2s"), "Step-budget POM took too long: $stepElapsed")
    }

    @Test
    fun `resolves parent dependencyManagement project coordinates against ancestor not child`() {
        val repo = tempDir.resolve("ancestor-repo")
        writeRepoFile(
            repo,
            "com/example/parent/2.0.0/parent-2.0.0.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>parent</artifactId><version>2.0.0</version><packaging>pom</packaging>
              <properties><overridable.ver>1.0.0</overridable.ver></properties>
              <dependencyManagement>
                <dependencies>
                  <dependency><groupId>com.example</groupId><artifactId>sibling</artifactId><version>${'$'}{project.version}</version></dependency>
                  <dependency><groupId>com.example</groupId><artifactId>propdep</artifactId><version>${'$'}{overridable.ver}</version></dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/child/3.0.0/child-3.0.0.pom",
            """
            <project>
              <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>2.0.0</version></parent>
              <artifactId>child</artifactId><version>3.0.0</version>
              <properties><overridable.ver>1.5.0</overridable.ver></properties>
              <dependencies>
                <dependency><groupId>com.example</groupId><artifactId>sibling</artifactId></dependency>
                <dependency><groupId>com.example</groupId><artifactId>propdep</artifactId></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/sibling/2.0.0/sibling-2.0.0.pom",
            "<project><groupId>com.example</groupId><artifactId>sibling</artifactId><version>2.0.0</version></project>".toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/propdep/1.5.0/propdep-1.5.0.pom",
            "<project><groupId>com.example</groupId><artifactId>propdep</artifactId><version>1.5.0</version></project>".toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(repo, "com/example/child/3.0.0/child-3.0.0.jar", buildTinyJar("c.txt", "c"))
        writeRepoFile(repo, "com/example/sibling/2.0.0/sibling-2.0.0.jar", buildTinyJar("s.txt", "s"))
        writeRepoFile(repo, "com/example/propdep/1.5.0/propdep-1.5.0.jar", buildTinyJar("p.txt", "p"))

        val resolved =
            MavenGavResolver.resolve(
                "com.example:child:3.0.0",
                MavenGavResolutionOptions(repositories = listOf(repo.toUri().toString()), m2CacheDir = tempDir.resolve("ancestor-cache")),
            )
        assertEquals(
            listOf("com.example:child:3.0.0", "com.example:sibling:2.0.0", "com.example:propdep:1.5.0"),
            resolved.resolvedCoordinates.map { it.displayCoordinates },
        )
    }

    @Test
    fun `rejects SSRF redirects userinfo URLs cross-port loopback malformed file URIs and oversized sidecars`() {
        val blockedTargets =
            listOf(
                "https://169.254.169.254/latest/meta-data/",
                "https://10.0.0.1/a.jar",
                "https://172.16.0.1/a.jar",
                "https://192.168.1.1/a.jar",
                "https://100.64.0.1/a.jar",
                "https://127.0.0.1/a.jar",
                "https://[::1]/a.jar",
                "https://[fc00::1]/a.jar",
                "https://[fe80::1]/a.jar",
                "https://0.0.0.0/a.jar",
                "https://224.0.0.1/a.jar",
                "https://user:pass@1.1.1.1/a.jar",
            )
        for (target in blockedTargets) {
            assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
                validateRedirectTarget(URI("https://repo.example.com/maven2/a.jar"), target)
            }
        }
        // Cross-port, cross-scheme, and cross-host loopback redirects are rejected
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("http://127.0.0.1:8080/a.jar"), "http://127.0.0.1:9090/a.jar")
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("http://127.0.0.1:8080/a.jar"), "https://127.0.0.1:8080/a.jar")
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("http://127.0.0.1:8080/a.jar"), "http://localhost:8080/a.jar")
        }
        // Exact same-origin HTTP loopback redirect remains permitted for local test servers
        val sameLoopback = validateRedirectTarget(URI("http://127.0.0.1:8080/a.jar"), "http://127.0.0.1:8080/b.jar")
        assertEquals(URI("http://127.0.0.1:8080/b.jar"), sameLoopback)

        // DNS-resolved private IP, empty result, and DNS failure fail closed
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("https://repo.example.com/a.jar"), "https://internal.example.com/a.jar") {
                arrayOf(InetAddress.getByName("10.0.0.1"))
            }
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("https://repo.example.com/a.jar"), "https://empty.example.com/a.jar") { emptyArray() }
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            validateRedirectTarget(URI("https://repo.example.com/a.jar"), "https://nxdomain.example.com/a.jar") { throw UnknownHostException("nxdomain") }
        }

        // Userinfo in repo URL and malformed file://host/path URI fail closed
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            MavenGavResolver.resolve("com.example:a:1.0", MavenGavResolutionOptions(repositories = listOf("https://user:pass@repo.example.com/maven2/"), m2CacheDir = tempDir.resolve("ui1")))
        }
        assertExit(ExitCode.ERR_INVALID_CONFIGURATION) {
            MavenGavResolver.resolve("com.example:a:1.0", MavenGavResolutionOptions(repositories = listOf("file://remote-host/maven2/"), m2CacheDir = tempDir.resolve("fh1")))
        }

        // Oversized local .sha256 sidecar fails closed with ERR_INVALID_INPUT
        val oversizedRepo = tempDir.resolve("oversized-sidecar-repo")
        writeRepoFile(
            oversizedRepo,
            "com/example/big/1.0/big-1.0.pom",
            "<project><groupId>com.example</groupId><artifactId>big</artifactId><version>1.0</version></project>".toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            oversizedRepo,
            "com/example/big/1.0/big-1.0.pom.sha256",
            "0".repeat(8 * 1024 + 1).toByteArray(StandardCharsets.UTF_8),
        )
        assertExit(ExitCode.ERR_INVALID_INPUT) {
            MavenGavResolver.resolve("com.example:big:1.0", MavenGavResolutionOptions(repositories = listOf(oversizedRepo.toUri().toString()), m2CacheDir = tempDir.resolve("oversized-cache")))
        }
    }

    @Test
    fun `does not downgrade SHA-256 to SHA-1 on HTTP 503 or 429 checksum failure`() {
        val jarBytes = buildTinyJar("a.txt", "ok")
        val pomBytes = "<project><groupId>com.example</groupId><artifactId>nodown</artifactId><version>1.0.0</version></project>".toByteArray(StandardCharsets.UTF_8)
        val pomSha256 = sha256Hex(pomBytes)
        val pomSha1 = sha1Hex(pomBytes)
        val jarSha256 = sha256Hex(jarBytes)

        val sha256Status = AtomicInteger(503)
        val sha1Hits = AtomicInteger(0)
        val primary =
            startServer { ex ->
                when (ex.requestURI.path) {
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.pom" -> sendBytes(ex, 200, pomBytes)
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.pom.sha256" -> sendStatus(ex, sha256Status.get(), "transient")
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.pom.sha1" -> {
                        sha1Hits.incrementAndGet()
                        sendBytes(ex, 200, pomSha1.toByteArray(StandardCharsets.UTF_8))
                    }
                    else -> sendStatus(ex, 404, "not found")
                }
            }
        val mirror =
            startServer { ex ->
                when (ex.requestURI.path) {
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.pom" -> sendBytes(ex, 200, pomBytes)
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.pom.sha256" -> sendBytes(ex, 200, pomSha256.toByteArray(StandardCharsets.UTF_8))
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.jar" -> sendBytes(ex, 200, jarBytes)
                    "/maven2/com/example/nodown/1.0.0/nodown-1.0.0.jar.sha256" -> sendBytes(ex, 200, jarSha256.toByteArray(StandardCharsets.UTF_8))
                    else -> sendStatus(ex, 404, "not found")
                }
            }
        try {
            for (status in listOf(503, 429)) {
                sha256Status.set(status)
                sha1Hits.set(0)
                assertExit(ExitCode.ERR_INVALID_INPUT) {
                    MavenGavResolver.resolve(
                        "com.example:nodown:1.0.0",
                        MavenGavResolutionOptions(
                            repositories = listOf("http://127.0.0.1:${primary.address.port}/maven2/"),
                            m2CacheDir = tempDir.resolve("nodown-$status"),
                        ),
                    )
                }
                assertEquals(0, sha1Hits.get(), "HTTP $status on .sha256 must not fall back to .sha1")
            }

            sha256Status.set(503)
            val recovered =
                MavenGavResolver.resolve(
                    "com.example:nodown:1.0.0",
                    MavenGavResolutionOptions(
                        repositories = listOf("http://127.0.0.1:${primary.address.port}/maven2/", "http://127.0.0.1:${mirror.address.port}/maven2/"),
                        m2CacheDir = tempDir.resolve("nodown-fallback"),
                    ),
                )
            assertEquals(1, recovered.jarPaths.size)
            assertEquals(0, sha1Hits.get(), "Mirror fallback must occur without hitting primary .sha1")
        } finally {
            primary.stop(0)
            mirror.stop(0)
        }
    }

    private fun populateJacksonLikeRepo(repo: Path) {
        writeRepoFile(
            repo,
            "com/example/bom/2.18.2/bom-2.18.2.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>bom</artifactId><version>2.18.2</version><packaging>pom</packaging>
              <properties><example.core.version>2.18.2</example.core.version></properties>
              <dependencyManagement>
                <dependencies>
                  <dependency><groupId>com.example</groupId><artifactId>core</artifactId><version>${'$'}{example.core.version}</version></dependency>
                  <dependency><groupId>com.example</groupId><artifactId>annotations</artifactId><version>${'$'}{project.version}</version></dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/parent/2.18.2/parent-2.18.2.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>parent</artifactId><version>2.18.2</version><packaging>pom</packaging>
              <dependencyManagement>
                <dependencies>
                  <dependency>
                    <groupId>com.example</groupId><artifactId>bom</artifactId><version>2.18.2</version>
                    <type>pom</type><scope>import</scope>
                  </dependency>
                </dependencies>
              </dependencyManagement>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/databind/2.18.2/databind-2.18.2.pom",
            """
            <project>
              <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>2.18.2</version></parent>
              <artifactId>databind</artifactId><packaging>bundle</packaging>
              <dependencies>
                <dependency>
                  <groupId>com.example</groupId><artifactId>core</artifactId>
                  <exclusions><exclusion><groupId>com.excluded</groupId><artifactId>*</artifactId></exclusion></exclusions>
                </dependency>
                <dependency><groupId>com.example</groupId><artifactId>annotations</artifactId><scope>runtime</scope></dependency>
                <dependency><groupId>com.example</groupId><artifactId>opt</artifactId><version>${'$'}{unresolved.opt}</version><optional>true</optional></dependency>
                <dependency><groupId>com.example</groupId><artifactId>prov</artifactId><version>[1.0,2.0)</version><scope>provided</scope></dependency>
                <dependency><groupId>com.example</groupId><artifactId>tst</artifactId><version>1.0</version><scope>test</scope></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/core/2.18.2/core-2.18.2.pom",
            """
            <project>
              <groupId>com.example</groupId><artifactId>core</artifactId><version>2.18.2</version><packaging>bundle</packaging>
              <dependencies>
                <dependency><groupId>com.excluded</groupId><artifactId>blocked</artifactId><version>1.0</version></dependency>
              </dependencies>
            </project>
            """.trimIndent().toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(
            repo,
            "com/example/annotations/2.18.2/annotations-2.18.2.pom",
            "<project><groupId>com.example</groupId><artifactId>annotations</artifactId><version>2.18.2</version><packaging>bundle</packaging></project>".toByteArray(StandardCharsets.UTF_8),
        )
        writeRepoFile(repo, "com/example/databind/2.18.2/databind-2.18.2.jar", buildTinyJar("databind.txt", "d"))
        writeRepoFile(repo, "com/example/core/2.18.2/core-2.18.2.jar", buildTinyJar("core.txt", "c"))
        writeRepoFile(repo, "com/example/annotations/2.18.2/annotations-2.18.2.jar", buildTinyJar("ann.txt", "a"))
    }

    private fun writeRepoFile(
        repo: Path,
        relPath: String,
        bytes: ByteArray,
    ) {
        val target = repo.resolve(relPath)
        Files.createDirectories(target.parent)
        Files.write(target, bytes)
    }

    private fun buildTinyJar(
        entryName: String,
        content: String,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        JarOutputStream(out).use { jar ->
            jar.putNextEntry(JarEntry(entryName))
            jar.write(content.toByteArray(StandardCharsets.UTF_8))
            jar.closeEntry()
        }
        return out.toByteArray()
    }

    private fun sha256Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun sha1Hex(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes))

    private fun startServer(handler: (HttpExchange) -> Unit): HttpServer {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex -> handler(ex) }
        server.start()
        return server
    }

    private fun sendStatus(
        ex: HttpExchange,
        status: Int,
        body: String,
    ) {
        sendBytes(ex, status, body.toByteArray(StandardCharsets.UTF_8))
    }

    private fun sendBytes(
        ex: HttpExchange,
        status: Int,
        bytes: ByteArray,
    ) {
        ex.sendResponseHeaders(status, bytes.size.toLong())
        ex.responseBody.use { out -> out.write(bytes) }
    }

    private fun assertExit(
        expected: ExitCode,
        block: () -> Unit,
    ): SbobFailureException {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(expected, ex.exitCode, "Unexpected exit code for: ${ex.message}")
        return ex
    }
}
