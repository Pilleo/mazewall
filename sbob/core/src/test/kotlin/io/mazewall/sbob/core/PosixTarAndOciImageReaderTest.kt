package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.OciImageConfigParser
import io.mazewall.sbob.core.internal.OciImageReader
import io.mazewall.sbob.core.internal.PosixTarReader
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PosixTarAndOciImageReaderTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `reads ustar gnu long name and pax extended headers with checksum verification`() {
        val longName = "opt/" + "segment/".repeat(20) + "app.jar"
        val paxName = "opt/pax/" + "nested/".repeat(18) + "lib.jar"
        val paxLink = "/opt/real/target.jar"
        val tarBytes =
            buildTarBytes {
                addEntry("app/hello.txt", "hello".toByteArray(StandardCharsets.UTF_8))
                addGnuLongNameEntry(longName, byteArrayOf(1, 2, 3))
                addPaxEntry(paxName, byteArrayOf(4, 5), linkPath = paxLink, typeFlag = PosixTarReader.TYPE_SYMLINK)
                addEntry("opt/signed.txt", "ok".toByteArray(StandardCharsets.UTF_8), useSignedChecksum = true)
            }
        val seen = mutableListOf<Triple<String, Byte, String?>>()
        PosixTarReader.openTarStream(ByteArrayInputStream(tarBytes), "test.tar").use { stream ->
            PosixTarReader.readEntries(stream, "test.tar", maxEntryBytes = 1024L * 1024L) { header, body ->
                body.readAllBytes()
                seen.add(Triple(header.path, header.typeFlag, header.linkName))
            }
        }
        assertEquals(4, seen.size)
        assertEquals("app/hello.txt", seen[0].first)
        assertEquals(longName, seen[1].first)
        assertEquals(paxName, seen[2].first)
        assertEquals(paxLink, seen[2].third)
        assertEquals("opt/signed.txt", seen[3].first)
    }

    @Test
    fun `rejects zstd bad checksum path traversal nul byte and oversized entries`() {
        val zstd = byteArrayOf(0x28.toByte(), 0xB5.toByte(), 0x2F.toByte(), 0xFD.toByte(), 0, 0, 0, 0)
        val zstdEx =
            assertThrows(SbobFailureException::class.java) {
                PosixTarReader.openTarStream(ByteArrayInputStream(zstd), "layer.tar.zst")
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, zstdEx.exitCode)
        assertTrue(zstdEx.message.orEmpty().contains("skopeo copy"))

        val garbage = "not-a-tar-stream".toByteArray(StandardCharsets.UTF_8)
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(garbage), "bad.tar")
        }

        val badSum = buildTarBytes { addEntry("a.txt", "x".toByteArray()) }
        badSum[153] = if (badSum[153] == '0'.code.toByte()) '1'.code.toByte() else '0'.code.toByte()
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(badSum), "badsum.tar")
        }

        val traversalTar = buildTarBytes { addEntry("../escape.jar", byteArrayOf(1)) }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(traversalTar), "trav.tar").use { s ->
                PosixTarReader.readEntries(s, "trav.tar", maxEntryBytes = 1024L) { _, _ -> }
            }
        }

        val nulPathEx =
            assertThrows(SbobFailureException::class.java) {
                PosixTarReader.normalizeVirtualPath("a\u0000b.jar", "nul.tar")
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, nulPathEx.exitCode)

        val bigTar = buildTarBytes { addEntry("big.bin", ByteArray(64)) }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(bigTar), "big.tar").use { s ->
                PosixTarReader.readEntries(s, "big.tar", maxEntryBytes = 16L) { _, _ -> }
            }
        }

        val manyTar =
            buildTarBytes {
                addEntry("a", byteArrayOf(1))
                addEntry("b", byteArrayOf(2))
            }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(manyTar), "many.tar").use { s ->
                PosixTarReader.readEntries(s, "many.tar", maxEntryBytes = 64L, maxEntries = 1) { _, _ -> }
            }
        }
    }

    @Test
    fun `parses config json with secret redaction shell wrapper root user and jvm flags`() {
        val json =
            """
            {
              "config": {
                "User": "0:0",
                "Entrypoint": ["/bin/sh", "-c"],
                "Cmd": ["java -Ddb.password=super-secret -javaagent:/opt/agent.jar=opt1 -Xbootclasspath/a:/opt/boot1.jar:/opt/boot2.jar --enable-native-access=ALL-UNNAMED -XX:+EnableDynamicAgentLoading -jar /app/svc.jar"],
                "Env": [
                  "AWS_SECRET_ACCESS_KEY=do-not-leak-me",
                  "JAVA_TOOL_OPTIONS=-agentlib:jdwp=transport=dt_socket,address=5005 --enable-native-access=org.foo"
                ]
              }
            }
            """.trimIndent()
        val parsed = OciImageConfigParser.parse(json, "docker-archive", "linux/amd64", "sha256:abc")
        val rendered = parsed.context.toString()
        assertFalse(rendered.contains("super-secret"))
        assertFalse(rendered.contains("do-not-leak-me"))
        assertTrue(parsed.context.runsAsRoot)
        assertTrue(parsed.context.shellWrappedEntrypoint)
        assertEquals(listOf("AWS_SECRET_ACCESS_KEY", "JAVA_TOOL_OPTIONS"), parsed.context.envVarNames)
        assertEquals(listOf("/opt/agent.jar"), parsed.javaAgentPaths)
        assertEquals(listOf("jdwp"), parsed.agentLibNames)
        assertEquals(listOf("/opt/boot1.jar", "/opt/boot2.jar"), parsed.bootClasspathPaths)
        assertEquals("/app/svc.jar", parsed.launchJarPath)
        assertTrue(parsed.context.entrypoint.contains("/bin/sh"))
        assertTrue(
            parsed.context.cmd
            .single()
            .contains("-Ddb.password=<redacted>"),
        )
        assertTrue(parsed.context.detectedJvmFlags.contains("-javaagent:/opt/agent.jar"))
        assertTrue(parsed.context.detectedJvmFlags.contains("-XX:+EnableDynamicAgentLoading"))
        assertTrue(parsed.context.detectedJvmFlags.contains("--enable-native-access=ALL-UNNAMED"))

        val nonRoot = OciImageConfigParser.parse("""{"config":{"User":"1000:1000","Entrypoint":["java","-jar","/app/a.jar"]}}""", "oci-layout", "linux/amd64", null)
        assertFalse(nonRoot.context.runsAsRoot)
        assertFalse(nonRoot.context.shellWrappedEntrypoint)
        assertEquals("/app/a.jar", nonRoot.launchJarPath)

        val defaultRoot = OciImageConfigParser.parse("""{}""", "oci-layout", null, null)
        assertTrue(defaultRoot.context.runsAsRoot)
        assertNull(defaultRoot.launchJarPath)
    }

    @Test
    fun `reads docker save tar with whiteouts hardlinks jdk 25 and jdk 8 roots symlinks and secret redaction`() {
        val layer0 =
            gzipBytes(
                buildTarBytes {
                    addEntry("opt/jdk25/release", "JAVA_VERSION=\"25.0.1\"\n".toByteArray())
                    addEntry("opt/jdk25/lib/modules", byteArrayOf(0xDA.toByte(), 0xDA.toByte(), 0xFE.toByte(), 0xCA.toByte()))
                    addEntry("opt/jdk25/lib/jrt-fs.jar", tinyJarBytes("jrt.txt"))
                    addEntry("opt/jdk25/jmods/java.base.jmod", byteArrayOf(9))
                    addEntry("opt/jdk8/release", "JAVA_VERSION=\"1.8.0_402\"\n".toByteArray())
                    addEntry("opt/jdk8/jre/lib/rt.jar", tinyJarBytes("rt.txt"))
                    addEntry("opt/jdk8/jre/lib/ext/custom-ext.jar", tinyJarBytes("ext.txt"))
                    addEntry("app/old.jar", tinyJarBytes("old.txt"))
                    addEntry("app/wipe/drop.jar", tinyJarBytes("drop.txt"))
                    addEntry("app/svc.jar", tinyJarBytes("svc.txt"))
                    addEntry("opt/jdk25/lib/forced-agent.jar", tinyJarBytes("agent.txt"))
                    addEntry("opt/jdk25/lib/boot-extra.jar", tinyJarBytes("boot.txt"))
                    addEntry("etc/hosts", "127.0.0.1 localhost".toByteArray())
                    addEntry("etc/mtab", ByteArray(0), typeFlag = PosixTarReader.TYPE_SYMLINK, linkName = "/proc/mounts")
                    addEntry("app/current.jar", ByteArray(0), typeFlag = PosixTarReader.TYPE_SYMLINK, linkName = "/app/svc.jar")
                    addEntry("app/broken.jar", ByteArray(0), typeFlag = PosixTarReader.TYPE_SYMLINK, linkName = "/app/missing.jar")
                    addEntry("app/escape.jar", ByteArray(0), typeFlag = PosixTarReader.TYPE_SYMLINK, linkName = "../../outside.jar")
                    addEntry("app/hardlink.jar", ByteArray(0), typeFlag = PosixTarReader.TYPE_HARDLINK, linkName = "app/svc.jar")
                },
            )
        val layer1 =
            gzipBytes(
                buildTarBytes {
                    addEntry("app/.wh.old.jar", ByteArray(0))
                    addEntry("app/wipe/.wh..wh..opq", ByteArray(0))
                    addEntry("app/wipe/kept.jar", tinyJarBytes("kept.txt"))
                    addEntry("workspace/BOOT-INF/classes/com/acme/Loose.class", byteArrayOf(0xCA.toByte(), 0xFE.toByte()))
                },
            )
        val configJson =
            """
            {
              "os": "linux",
              "architecture": "amd64",
              "config": {
                "User": "1001",
                "Entrypoint": ["java", "-javaagent:/opt/jdk25/lib/forced-agent.jar", "-javaagent:/opt/missing-agent.jar", "-Xbootclasspath/a:/opt/jdk25/lib/boot-extra.jar", "-jar", "/app/current.jar"],
                "Env": ["API_TOKEN=secret-value"]
              }
            }
            """.trimIndent()
        val manifestJson = """[{"Config":"cfg.json","RepoTags":["acme/svc:1.0"],"Layers":["l0/layer.tar.gz","l1/layer.tar.gz"]}]"""
        val dockerTar = tempDir.resolve("docker-image.tar")
        Files.write(
            dockerTar,
            buildTarBytes {
                addEntry("l0/layer.tar.gz", layer0)
                addEntry("l1/layer.tar.gz", layer1)
                addEntry("cfg.json", configJson.toByteArray(StandardCharsets.UTF_8))
                // Intentionally place manifest.json after layer blobs to verify single-pass staging.
                addEntry("manifest.json", manifestJson.toByteArray(StandardCharsets.UTF_8))
            },
        )

        OciImageReader.readImage(dockerTar, platform = null, imageTag = "acme/svc:1.0").use { scan ->
            val paths = scan.jvmArtifacts.map { it.virtualPath }.toSet()
            assertFalse("/opt/jdk25/lib/jrt-fs.jar" in paths)
            assertFalse("/opt/jdk8/jre/lib/rt.jar" in paths)
            assertFalse("/app/old.jar" in paths)
            assertFalse("/app/wipe/drop.jar" in paths)
            assertTrue("/opt/jdk8/jre/lib/ext/custom-ext.jar" in paths)
            assertTrue("/opt/jdk25/lib/forced-agent.jar" in paths)
            assertTrue("/opt/jdk25/lib/boot-extra.jar" in paths)
            assertTrue("/app/svc.jar" in paths)
            assertTrue("/app/hardlink.jar" in paths)
            assertTrue("/app/wipe/kept.jar" in paths)
            assertTrue("/workspace/BOOT-INF/classes/com/acme/Loose.class" in paths)
            assertEquals("/app/svc.jar", scan.launchJarLocation)
            assertEquals(25, scan.imageContext.detectedJdkFeature)
            assertEquals(listOf("/opt/jdk25", "/opt/jdk8"), scan.imageContext.skippedJdkRoots)
            assertEquals(listOf("API_TOKEN"), scan.imageContext.envVarNames)
            assertTrue(scan.imageContext.nonJvmFileCount >= 2)
            assertTrue(scan.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH && it.subject == "-javaagent:/opt/missing-agent.jar" })
            assertTrue(scan.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject == "/app/broken.jar" })
            assertTrue(scan.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject == "/app/escape.jar" })
            assertFalse(scan.guaranteeGaps.any { it.subject == "/etc/mtab" })
        }
    }

    @Test
    fun `reads oci layout dir and multi-platform oci tar gz with selection and budget checks`() {
        val layerBytes = gzipBytes(buildTarBytes { addEntry("app/a.jar", tinyJarBytes("a.txt")) })
        val cfgBytes = """{"os":"linux","architecture":"arm64","config":{"User":"app"}}""".toByteArray(StandardCharsets.UTF_8)
        val layerDigest = "sha256:${Sha256.hex(layerBytes)}"
        val cfgDigest = "sha256:${Sha256.hex(cfgBytes)}"
        val manifestArm =
            """{"schemaVersion":2,"config":{"digest":"$cfgDigest","size":${cfgBytes.size}},"layers":[{"digest":"$layerDigest","size":${layerBytes.size}}]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val amdCfgBytes = """{"os":"linux","architecture":"amd64","config":{"User":"app"}}""".toByteArray(StandardCharsets.UTF_8)
        val amdCfgDigest = "sha256:${Sha256.hex(amdCfgBytes)}"
        val manifestAmd =
            """{"schemaVersion":2,"config":{"digest":"$amdCfgDigest","size":${amdCfgBytes.size}},"layers":[{"digest":"$layerDigest","size":${layerBytes.size}}]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val armDigest = "sha256:${Sha256.hex(manifestArm)}"
        val amdDigest = "sha256:${Sha256.hex(manifestAmd)}"
        val indexJson =
            """
            {"schemaVersion":2,"manifests":[
              {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$armDigest","size":${manifestArm.size},"platform":{"os":"linux","architecture":"arm64"}},
              {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$amdDigest","size":${manifestAmd.size},"platform":{"os":"linux","architecture":"amd64"}}
            ]}
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)

        val ociDir = tempDir.resolve("oci-dir")
        val blobs = Files.createDirectories(ociDir.resolve("blobs/sha256"))
        Files.writeString(ociDir.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.write(ociDir.resolve("index.json"), indexJson)
        Files.write(blobs.resolve(layerDigest.removePrefix("sha256:")), layerBytes)
        Files.write(blobs.resolve(cfgDigest.removePrefix("sha256:")), cfgBytes)
        Files.write(blobs.resolve(amdCfgDigest.removePrefix("sha256:")), amdCfgBytes)
        Files.write(blobs.resolve(armDigest.removePrefix("sha256:")), manifestArm)
        Files.write(blobs.resolve(amdDigest.removePrefix("sha256:")), manifestAmd)

        OciImageReader.readImage(ociDir, platform = "linux/arm64").use { scan ->
            assertEquals("oci-layout", scan.imageContext.imageFormat)
            assertEquals("linux/arm64", scan.imageContext.platform)
            assertEquals(listOf("/app/a.jar"), scan.jvmArtifacts.map { it.virtualPath })
        }

        val ociTarGz = tempDir.resolve("oci.tar.gz")
        Files.write(
            ociTarGz,
            gzipBytes(
                buildTarBytes {
                    addEntry("blobs/sha256/${layerDigest.removePrefix("sha256:")}", layerBytes)
                    addEntry("blobs/sha256/${amdCfgDigest.removePrefix("sha256:")}", amdCfgBytes)
                    addEntry("blobs/sha256/${amdDigest.removePrefix("sha256:")}", manifestAmd)
                    addEntry("oci-layout", """{"imageLayoutVersion":"1.0.0"}""".toByteArray())
                    addEntry("index.json", indexJson)
                },
            ),
        )
        OciImageReader.readImage(ociTarGz).use { scan ->
            assertEquals("linux/amd64", scan.imageContext.platform)
            assertEquals(listOf("/app/a.jar"), scan.jvmArtifacts.map { it.virtualPath })
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(ociTarGz, platform = "linux/s390x")
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(ociTarGz, budgets = OciImageReader.StagingBudgets(maxImageStagingBytes = 32L))
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(ociTarGz, budgets = OciImageReader.StagingBudgets(maxStagedJvmBytes = 8L))
        }
    }

    @Test
    fun `reads unpacked rootfs dir and skips jdk runtime files while preserving non-jdk jars`() {
        val rootfs = tempDir.resolve("rootfs")
        Files.createDirectories(rootfs.resolve("opt/jdk/jmods"))
        Files.createDirectories(rootfs.resolve("opt/jdk/lib"))
        Files.createDirectories(rootfs.resolve("app"))
        Files.writeString(rootfs.resolve("opt/jdk/release"), """JAVA_VERSION="21.0.4"""")
        Files.write(rootfs.resolve("opt/jdk/lib/modules"), byteArrayOf(0xDA.toByte(), 0xDA.toByte(), 0xFE.toByte(), 0xCA.toByte()))
        Files.write(rootfs.resolve("opt/jdk/lib/jrt-fs.jar"), tinyJarBytes("jrt"))
        Files.write(rootfs.resolve("opt/jdk/jmods/java.base.jmod"), byteArrayOf(3))
        Files.write(rootfs.resolve("app/service.jar"), tinyJarBytes("svc"))
        Files.createSymbolicLink(rootfs.resolve("app/bad.jar"), Path.of("/missing.jar"))
        Files.createSymbolicLink(rootfs.resolve("etc_mtab"), Path.of("/proc/mounts"))

        OciImageReader.readRootfsDir(rootfs).use { scan ->
            assertEquals("rootfs-dir", scan.imageContext.imageFormat)
            assertEquals(21, scan.imageContext.detectedJdkFeature)
            assertEquals(listOf("/app/service.jar"), scan.jvmArtifacts.map { it.virtualPath })
            assertTrue(scan.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject == "/app/bad.jar" })
            assertFalse(scan.guaranteeGaps.any { it.subject == "/etc_mtab" })
        }
    }

    @Test
    fun `redacts quoted jvm secrets malformed env and agent options and resolves workdir and shell wrappers`() {
        val cfg =
            """
            {
              "os": "linux",
              "architecture": "amd64",
              "config": {
                "WorkingDir": "/app",
                "Env": ["=secretValue", "API_TOKEN=supersecret", "JAVA_TOOL_OPTIONS=-agentpath:/opt/libprof.so=token=tok123"],
                "Entrypoint": ["/bin/ash", "-ec"],
                "Cmd": ["java -Ddb.password=\"my secret\" -Dapi.key='top-secret' \"-Dwhole.key=space val\" -javaagent:/app/agent.jar=apiKey=agsec -agentlib:jdwp=password=pwsec -jar app.jar"]
              }
            }
            """.trimIndent()
        val parsed = OciImageConfigParser.parse(cfg, "oci-layout", "linux/amd64", "sha256:abc")
        val ctx = parsed.context
        assertTrue(ctx.shellWrappedEntrypoint)
        assertEquals("/app", parsed.workingDir)
        assertEquals(listOf("API_TOKEN", "JAVA_TOOL_OPTIONS"), ctx.envVarNames)
        assertFalse(ctx.envVarNames.any { it.contains("secret") })
        val cmdText = (ctx.entrypoint + ctx.cmd).joinToString(" ")
        listOf("my secret", "top-secret", "space val", "agsec", "pwsec").forEach { secret ->
            assertFalse(cmdText.contains(secret), "Secret leaked in redacted command: $secret -> $cmdText")
        }
        assertEquals("-Ddb.password=<redacted>", OciImageConfigParser.redactJvmPropertyValue("-Ddb.password=my secret"))
        assertEquals("-agentpath:/opt/libprof.so=<redacted>", OciImageConfigParser.redactJvmPropertyValue("-agentpath:/opt/libprof.so=token=tok123"))
        assertEquals(listOf("/opt/libprof.so"), parsed.agentPaths)
        assertTrue("-agentpath:/opt/libprof.so" in ctx.detectedJvmFlags)
        assertTrue(
            OciImageConfigParser
                .parse("""{"config":{"Entrypoint":["/bin/sh","/entrypoint.sh"]}}""", "oci-layout", null, null)
                .context.shellWrappedEntrypoint,
        )
    }

    @Test
    fun `preserves same-layer files before opaque whiteout handles duplicate layers jre8 lib rt and dir symlinks`() {
        val baseLayer =
            buildTarBytes {
                addEntry("app/old.jar", tinyJarBytes("old"))
                addEntry("opt/jre/release", """JAVA_VERSION="1.8.0_412"""".toByteArray())
                addEntry("opt/jre/lib/rt.jar", tinyJarBytes("rt"))
                addEntry("opt/jre/lib/jsse.jar", tinyJarBytes("jsse"))
                addEntry("opt/jre/lib/ext/custom.jar", tinyJarBytes("ext"))
                addEntry("opt/releases/v2/app.jar", tinyJarBytes("v2"))
                addEntry("opt/releases/v2/agent.jar", tinyJarBytes("ag"))
            }
        val topLayer =
            buildTarBytes {
                addEntry("app/new.jar", tinyJarBytes("new"))
                addEntry("app/.wh..wh..opq", ByteArray(0))
                addEntry("app", ByteArray(0), PosixTarReader.TYPE_SYMLINK, "/opt/releases/v2")
                addEntry("opt/releases/v2/broken-link.jar", ByteArray(0), PosixTarReader.TYPE_SYMLINK, "/missing.jar")
            }
        val emptyLayer = ByteArray(1024)
        val cfgBytes =
            """
            {"os":"linux","architecture":"amd64","config":{"WorkingDir":"/opt/releases/v2","Entrypoint":["java","-javaagent:agent.jar","-jar","app.jar"]}}
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        val manifest =
            """[{"Config":"cfg.json","RepoTags":["demo:1"],"Layers":["base.tar","empty.tar","top.tar","empty.tar"]}]"""
                .toByteArray(StandardCharsets.UTF_8)
        val archive = tempDir.resolve("layers-edge.tar")
        Files.write(
            archive,
            buildTarBytes {
                addEntry("base.tar", baseLayer)
                addEntry("empty.tar", emptyLayer)
                addEntry("top.tar", topLayer)
                addEntry("cfg.json", cfgBytes)
                addEntry("manifest.json", manifest)
            },
        )
        OciImageReader.readImage(archive, platform = "linux/amd64").use { scan ->
            val paths = scan.jvmArtifacts.map { it.virtualPath }
            assertEquals("/opt/releases/v2/app.jar", scan.launchJarLocation)
            assertTrue("/opt/releases/v2/agent.jar" in paths)
            assertTrue("/opt/jre/lib/ext/custom.jar" in paths)
            assertFalse("/opt/jre/lib/rt.jar" in paths)
            assertFalse("/opt/jre/lib/jsse.jar" in paths)
            assertFalse("/app/old.jar" in paths)
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(archive, platform = "linux/arm64")
        }

        // Same-layer file emitted before .wh..wh..opq is preserved (separate dir without symlink overwrite).
        val opqBase = buildTarBytes { addEntry("jars/old.jar", tinyJarBytes("o")) }
        val opqTop =
            buildTarBytes {
                addEntry("jars/new.jar", tinyJarBytes("n"))
                addEntry("jars/.wh..wh..opq", ByteArray(0))
            }
        val opqArchive = tempDir.resolve("opq-same-layer.tar")
        Files.write(
            opqArchive,
            buildTarBytes {
                addEntry("b.tar", opqBase)
                addEntry("t.tar", opqTop)
                addEntry("c.json", """{"os":"linux","architecture":"amd64","config":{}}""".toByteArray())
                addEntry("manifest.json", """[{"Config":"c.json","RepoTags":["opq:1"],"Layers":["b.tar","t.tar"]}]""".toByteArray())
            },
        )
        OciImageReader.readImage(opqArchive).use { scan ->
            assertEquals(listOf("/jars/new.jar"), scan.jvmArtifacts.map { it.virtualPath })
        }
    }

    @Test
    fun `hardens tar metadata count pax overflow stream budget gnu prefix and cyclic or nested oci indexes`() {
        // Metadata headers count against maxEntries.
        val metaBomb =
            buildTarBytes {
                addPaxEntry("a.txt", byteArrayOf(1))
                addPaxEntry("b.txt", byteArrayOf(2))
            }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(metaBomb), "meta.tar").use { s ->
                PosixTarReader.readEntries(s, "meta.tar", maxEntryBytes = 64L, maxEntries = 2) { _, _ -> }
            }
        }

        // PAX record length near Int.MAX_VALUE must fail with SbobFailureException (no ArrayIndexOutOfBoundsException).
        val badPaxPayload = "2147483647 path=boom\n".toByteArray(StandardCharsets.UTF_8)
        val badPaxTar =
            buildTarBytes {
                addEntry("PaxHeaders/bad", badPaxPayload, typeFlag = 'x'.code.toByte())
                addEntry("placeholder", byteArrayOf(1))
            }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(badPaxTar), "pax-ovf.tar").use { s ->
                PosixTarReader.readEntries(s, "pax-ovf.tar", maxEntryBytes = 64L) { _, _ -> }
            }
        }

        // Aggregate stream byte budget rejects skipped files without decompressing them.
        val bigStreamTar = buildTarBytes { addEntry("skip.bin", ByteArray(2048)) }
        assertThrows(SbobFailureException::class.java) {
            PosixTarReader.openTarStream(ByteArrayInputStream(bigStreamTar), "stream.tar").use { s ->
                PosixTarReader.readEntries(s, "stream.tar", maxEntryBytes = 4096L, maxTotalStreamBytes = 1024L) { _, _ -> }
            }
        }

        // GNU tar magic ("ustar ") with non-zero bytes at offset 345 must not prepend prefix to filename.
        val gnuHeaderTar = buildTarBytes { addEntry("plain.txt", byteArrayOf(7)) }
        "ustar ".toByteArray(StandardCharsets.US_ASCII).copyInto(gnuHeaderTar, 257)
        "1234567".toByteArray(StandardCharsets.US_ASCII).copyInto(gnuHeaderTar, 345)
        for (i in 148 until 156) gnuHeaderTar[i] = ' '.code.toByte()
        var gnuSum = 0L
        for (i in 0 until 512) gnuSum += (gnuHeaderTar[i].toInt() and 0xFF)
        (gnuSum.toString(8).padStart(6, '0') + "\u0000 ").toByteArray(StandardCharsets.US_ASCII).copyInto(gnuHeaderTar, 148)
        val gnuPaths = mutableListOf<String>()
        PosixTarReader.openTarStream(ByteArrayInputStream(gnuHeaderTar), "gnu.tar").use { s ->
            PosixTarReader.readEntries(s, "gnu.tar", maxEntryBytes = 64L) { h, _ -> gnuPaths.add(h.path) }
        }
        assertEquals(listOf("plain.txt"), gnuPaths)

        // Cyclic nested OCI index fails with SbobFailureException rather than StackOverflowError.
        val cyclicDir = tempDir.resolve("cyclic-oci")
        val cyclicBlobs = Files.createDirectories(cyclicDir.resolve("blobs/sha256"))
        val cyclicBody = """{"schemaVersion":2,"manifests":[]}"""
        val selfHash = Sha256.hex(cyclicBody.toByteArray(StandardCharsets.UTF_8))
        val selfDigest = "sha256:$selfHash"
        val selfJson = """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"$selfDigest","size":1}]}"""
        val realSelfHash = Sha256.hex(selfJson.toByteArray(StandardCharsets.UTF_8))
        val fixedLoop = """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:$realSelfHash","size":1}]}"""
        Files.writeString(cyclicDir.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(cyclicDir.resolve("index.json"), fixedLoop)
        Files.writeString(cyclicBlobs.resolve(realSelfHash), fixedLoop)
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(cyclicDir, platform = "linux/arm64")
        }

        // Single nested multi-platform OCI index descends cleanly when --platform linux/arm64 is requested.
        val nestedDir = tempDir.resolve("nested-oci")
        val nestedBlobs = Files.createDirectories(nestedDir.resolve("blobs/sha256"))
        val armLayer = buildTarBytes { addEntry("app/arm.jar", tinyJarBytes("arm")) }
        val armLayerHex = Sha256.hex(armLayer)
        val armCfg = """{"os":"linux","architecture":"arm64","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val armCfgHex = Sha256.hex(armCfg)
        val armManifest = """{"schemaVersion":2,"config":{"digest":"sha256:$armCfgHex","size":${armCfg.size}},"layers":[{"digest":"sha256:$armLayerHex","size":${armLayer.size}}]}""".toByteArray()
        val armManifestHex = Sha256.hex(armManifest)
        val innerIndex =
            """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:$armManifestHex","size":${armManifest.size},"platform":{"os":"linux","architecture":"arm64"}}]}"""
                .toByteArray()
        val innerIndexHex = Sha256.hex(innerIndex)
        Files.writeString(nestedDir.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files
            .writeString(
                nestedDir.resolve("index.json"),
                """{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:$innerIndexHex","size":${innerIndex.size}}]}""",
            )
        Files.write(nestedBlobs.resolve(armLayerHex), armLayer)
        Files.write(nestedBlobs.resolve(armCfgHex), armCfg)
        Files.write(nestedBlobs.resolve(armManifestHex), armManifest)
        Files.write(nestedBlobs.resolve(innerIndexHex), innerIndex)
        OciImageReader.readImage(nestedDir, platform = "linux/arm64").use { scan ->
            assertEquals("linux/arm64", scan.imageContext.platform)
            assertEquals(listOf("/app/arm.jar"), scan.jvmArtifacts.map { it.virtualPath })
        }
    }

    @Test
    fun `blocks jmods jar bypass host symlink escape in oci layout and honors pax unset and manifest variant fallback`() {
        // C22: /app/jmods/backdoor.jar must be staged and scanned, and -jar must resolve it.
        val rootfs = tempDir.resolve("jmods-bypass")
        Files.createDirectories(rootfs.resolve("app/jmods"))
        Files.createDirectories(rootfs.resolve("opt/jdk/jmods"))
        Files.createDirectories(rootfs.resolve("opt/jdk/lib"))
        Files.writeString(rootfs.resolve("opt/jdk/release"), """JAVA_VERSION="0"""")
        Files.write(rootfs.resolve("opt/jdk/lib/modules"), byteArrayOf(1, 2, 3, 4))
        Files.write(rootfs.resolve("opt/jdk/lib/rt.jar"), tinyJarBytes("fake-rt"))
        Files.write(rootfs.resolve("opt/jdk/jmods/java.base.jmod"), byteArrayOf(9))
        Files.write(rootfs.resolve("app/jmods/backdoor.jar"), tinyJarBytes("evil"))
        Files.write(rootfs.resolve("app/UPPER.JAR"), tinyJarBytes("upper"))
        OciImageReader.readRootfsDir(rootfs).use { scan ->
            val paths = scan.jvmArtifacts.map { it.virtualPath }.toSet()
            assertTrue("/app/jmods/backdoor.jar" in paths)
            assertTrue("/app/UPPER.JAR" in paths)
            // Spoofed release (JAVA_VERSION="0") + fake lib/modules must not hide rt.jar or emit jdk feature 0.
            assertTrue("/opt/jdk/lib/rt.jar" in paths)
            assertNull(scan.imageContext.detectedJdkFeature)
        }

        // C22: host-escaping symlinks in OCI layout directory fail closed (including oci-layout and index.json).
        val outsideSecret = tempDir.resolve("secret.json")
        Files.writeString(outsideSecret, """{"imageLayoutVersion":"1.0.0"}""")
        val symOci = Files.createDirectories(tempDir.resolve("sym-oci"))
        Files.createSymbolicLink(symOci.resolve("oci-layout"), outsideSecret)
        Files.writeString(symOci.resolve("index.json"), """{"schemaVersion":2,"manifests":[]}""")
        assertThrows(SbobFailureException::class.java) { OciImageReader.readImage(symOci) }

        val symBlobOci = Files.createDirectories(tempDir.resolve("sym-blob-oci/blobs/sha256")).parent.parent
        val validCfg = """{"os":"linux","architecture":"amd64","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val cfgHex = Sha256.hex(validCfg)
        val externalCfg = tempDir.resolve("ext-cfg.json").also { Files.write(it, validCfg) }
        Files.createSymbolicLink(symBlobOci.resolve("blobs/sha256/$cfgHex"), externalCfg)
        val manifest = """{"schemaVersion":2,"config":{"digest":"sha256:$cfgHex","size":${validCfg.size}},"layers":[]}""".toByteArray()
        val manHex = Sha256.hex(manifest)
        Files.write(symBlobOci.resolve("blobs/sha256/$manHex"), manifest)
        Files.writeString(symBlobOci.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(symBlobOci.resolve("index.json"), """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manHex"}]}""")
        assertThrows(SbobFailureException::class.java) { OciImageReader.readImage(symBlobOci) }

        // Tampered manifest digest fails closed.
        val tamperedOci = Files.createDirectories(tempDir.resolve("tampered-oci/blobs/sha256")).parent.parent
        Files.writeString(tamperedOci.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.write(tamperedOci.resolve("blobs/sha256/$cfgHex"), validCfg)
        Files.writeString(tamperedOci.resolve("blobs/sha256/$manHex"), """{"schemaVersion":2,"config":{"digest":"sha256:$cfgHex"},"layers":[]}""")
        Files.writeString(tamperedOci.resolve("index.json"), """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manHex"}]}""")
        assertThrows(SbobFailureException::class.java) { OciImageReader.readImage(tamperedOci) }

        // Minor #17: platform.variant and single-manifest config fallback.
        val armV7Dir = Files.createDirectories(tempDir.resolve("variant-oci/blobs/sha256")).parent.parent
        val v7Cfg = """{"os":"linux","architecture":"arm","variant":"v7","config":{}}""".toByteArray()
        val v7CfgHex = Sha256.hex(v7Cfg)
        val v7Man = """{"schemaVersion":2,"config":{"digest":"sha256:$v7CfgHex"},"layers":[]}""".toByteArray()
        val v7ManHex = Sha256.hex(v7Man)
        Files.write(armV7Dir.resolve("blobs/sha256/$v7CfgHex"), v7Cfg)
        Files.write(armV7Dir.resolve("blobs/sha256/$v7ManHex"), v7Man)
        Files.writeString(armV7Dir.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(armV7Dir.resolve("index.json"), """{"schemaVersion":2,"manifests":[{"digest":"sha256:$v7ManHex"}]}""")
        OciImageReader.readImage(armV7Dir, platform = "linux/arm/v7").use { scan ->
            assertEquals("linux/arm/v7", scan.imageContext.platform)
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(armV7Dir, platform = "linux/arm/v6")
        }

        // Minor #18: local PAX empty value unsets global PAX attribute.
        val paxUnsetTar =
            buildTarBytes {
                addGlobalPaxEntry(mapOf("path" to "global/override.jar", "linkpath" to "/global/link", "size" to "99"))
                addRawPaxEntry(mapOf("path" to "", "linkpath" to "", "size" to ""))
                addEntry("local/kept.txt", "ok".toByteArray())
            }
        val seen = mutableListOf<Triple<String, Long, String?>>()
        PosixTarReader.openTarStream(ByteArrayInputStream(paxUnsetTar), "pax-unset.tar").use { s ->
            PosixTarReader.readEntries(s, "pax-unset.tar", maxEntryBytes = 1024L) { h, body ->
                body.readAllBytes()
                seen.add(Triple(h.path, h.size, h.linkName))
            }
        }
        assertEquals(listOf(Triple("local/kept.txt", 2L, null)), seen)
    }

    @Test
    fun `enforces oci layer count aggregate decompression path budgets overlay semantics unresolved jar and wrapper secret redaction`() {
        // C5: repeated layer reference hits maxImageLayers and maxTotalLayerDecompressedBytes.
        val repLayer = gzipBytes(buildTarBytes { addEntry("app/a.jar", tinyJarBytes("a")) })
        val cfg =
            """{"os":"linux","architecture":"amd64","config":{"Entrypoint":["java","-javaagent:/app/dup-broken.jar","-Xbootclasspath/a:/app/dup-broken.jar","-jar","/app/missing.jar"]}}"""
                .toByteArray()
        val manifest = """[{"Config":"cfg.json","RepoTags":["b:1"],"Layers":["l.tar.gz","l.tar.gz","l.tar.gz"]}]""".toByteArray()
        val repArchive = tempDir.resolve("rep-layers.tar")
        Files.write(
            repArchive,
            buildTarBytes {
                addEntry("l.tar.gz", repLayer)
                addEntry("cfg.json", cfg)
                addEntry("manifest.json", manifest)
            },
        )
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(repArchive, budgets = OciImageReader.StagingBudgets(maxImageLayers = 2))
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(repArchive, budgets = OciImageReader.StagingBudgets(maxTotalLayerDecompressedBytes = 1024L))
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageReader.readImage(repArchive, budgets = OciImageReader.StagingBudgets(maxTotalTrackedPaths = 0))
        }
        OciImageReader.readImage(repArchive).use { scan ->
            assertTrue(scan.guaranteeGaps.any { it.subject == "-jar:/app/missing.jar" && it.code == XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH })
        }

        // I39: overlay TYPE_DIR, dir->file descendant cleanup, merged-usr parent symlink, jmodDirs whiteout, and broken symlink dedup.
        val baseLayer =
            buildTarBytes {
                addEntry("usr/lib", ByteArray(0), PosixTarReader.TYPE_DIR)
                addEntry("lib", ByteArray(0), PosixTarReader.TYPE_SYMLINK, "usr/lib")
                addEntry("lib/via-symlink.jar", tinyJarBytes("sym"))
                addEntry("dir2file/stale.jar", tinyJarBytes("stale"))
                addEntry("opt/jdk/release", """JAVA_VERSION="21.0.1"""".toByteArray())
                addEntry("opt/jdk/jmods/java.base.jmod", byteArrayOf(1))
                addEntry("opt/jdk/lib/jrt-fs.jar", tinyJarBytes("jrt"))
                addEntry("app/dup-broken.jar", ByteArray(0), PosixTarReader.TYPE_SYMLINK, "/nowhere.jar")
            }
        val topLayer =
            buildTarBytes {
                addEntry("usr/lib/.wh.via-symlink.jar", ByteArray(0))
                addEntry("dir2file", "now-a-file".toByteArray())
                addEntry("opt/jdk/.wh.jmods", ByteArray(0))
                addEntry("opt/jdk/jmods/extra.jar", tinyJarBytes("extra"))
                addEntry("lib/hardlink-missing.jar", ByteArray(0), PosixTarReader.TYPE_HARDLINK, "does/not/exist.jar")
            }
        val whiteoutLayer =
            buildTarBytes {
                addEntry("usr/lib/.wh.hardlink-missing.jar", ByteArray(0))
            }
        val overlayArchive = tempDir.resolve("overlay-edge.tar")
        Files.write(
            overlayArchive,
            buildTarBytes {
                addEntry("b.tar", baseLayer)
                addEntry("t.tar", topLayer)
                addEntry("w.tar", whiteoutLayer)
                addEntry("cfg.json", cfg)
                addEntry("manifest.json", """[{"Config":"cfg.json","RepoTags":["ov:1"],"Layers":["b.tar","t.tar","w.tar"]}]""".toByteArray())
            },
        )
        OciImageReader.readImage(overlayArchive).use { scan ->
            val paths = scan.jvmArtifacts.map { it.virtualPath }.toSet()
            assertFalse("/usr/lib/via-symlink.jar" in paths)
            assertFalse("/lib/via-symlink.jar" in paths)
            assertFalse("/dir2file/stale.jar" in paths)
            assertTrue("/opt/jdk/jmods/extra.jar" in paths)
            assertTrue("/opt/jdk/lib/jrt-fs.jar" in paths)
            assertFalse(scan.guaranteeGaps.any { it.subject.contains("hardlink-missing.jar") })
            val dupBrokenCount =
                scan.guaranteeGaps.count {
                    it.code == XrayGuaranteeGapCode.UNANALYZED_ARTIFACT && it.subject.contains("dup-broken.jar")
                }
            assertEquals(1, dupBrokenCount)
        }

        // I39: exec-form secret redaction, escaped quotes, wrappers, and corrupt config.json rejection.
        assertEquals("-Ddb.password=<redacted>", OciImageConfigParser.redactJvmPropertyValue("-Ddb.password=foo -bar", isExecToken = true))
        assertEquals("-Dkey=<redacted>", OciImageConfigParser.redactJvmPropertyValue("""-Dkey="a\"secret""""))
        val execParsed =
            OciImageConfigParser.parse(
                """{"config":{"Entrypoint":["java","-Ddb.password=foo -bar","-jar","/app/a.jar"]}}""",
                "oci-layout",
                "linux/amd64",
                null,
            )
        assertFalse(
            execParsed.context.entrypoint
                .joinToString(" ")
                .contains("-bar"),
        )

        for (wrapper in listOf(
            listOf("/usr/bin/env", "sh", "-c"),
            listOf("tini", "--", "/bin/sh", "-c"),
            listOf("dumb-init", "/bin/sh", "-c"),
            listOf("/bin/busybox", "sh", "-c"),
            listOf("/bin/zsh", "-c"),
        )) {
            val ep = wrapper.joinToString(",") { "\"$it\"" }
            val parsed =
                OciImageConfigParser.parse(
                    """{"config":{"Entrypoint":[$ep],"Cmd":["java -javaagent:/opt/a.jar -jar /app/s.jar"]}}""",
                    "oci-layout",
                    null,
                    null,
                )
            assertTrue(parsed.context.shellWrappedEntrypoint, "Expected shellWrapped=true for $wrapper")
            assertEquals(listOf("/opt/a.jar"), parsed.javaAgentPaths)
            assertEquals("/app/s.jar", parsed.launchJarPath)
        }
        assertThrows(SbobFailureException::class.java) {
            OciImageConfigParser.parse("{corrupt-json", "oci-layout", "linux/amd64", null)
        }
    }

    private fun tinyJarBytes(entryName: String): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            zos.putNextEntry(ZipEntry(entryName))
            zos.write("ok".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
        }
        return out.toByteArray()
    }

    private fun gzipBytes(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(raw) }
        return out.toByteArray()
    }

    private fun buildTarBytes(block: TarBuilder.() -> Unit): ByteArray {
        val b = TarBuilder()
        b.block()
        return b.finish()
    }

    private class TarBuilder {
        private val out = ByteArrayOutputStream()

        fun addEntry(
            name: String,
            data: ByteArray,
            typeFlag: Byte = PosixTarReader.TYPE_REGULAR,
            linkName: String = "",
            useSignedChecksum: Boolean = false,
        ) {
            writeHeader(name, data.size.toLong(), typeFlag, linkName, useSignedChecksum)
            writeData(data)
        }

        fun addGnuLongNameEntry(
            longName: String,
            data: ByteArray,
        ) {
            val nameBytes = (longName + "\u0000").toByteArray(StandardCharsets.UTF_8)
            writeHeader("././@LongLink", nameBytes.size.toLong(), 'L'.code.toByte(), "", false)
            writeData(nameBytes)
            writeHeader("truncated", data.size.toLong(), PosixTarReader.TYPE_REGULAR, "", false)
            writeData(data)
        }

        fun addPaxEntry(
            path: String,
            data: ByteArray,
            linkPath: String? = null,
            typeFlag: Byte = PosixTarReader.TYPE_REGULAR,
        ) {
            val pax =
                buildString {
                    append(paxRecord("path", path))
                    if (linkPath != null) append(paxRecord("linkpath", linkPath))
                }.toByteArray(StandardCharsets.UTF_8)
            writeHeader("PaxHeaders/entry", pax.size.toLong(), 'x'.code.toByte(), "", false)
            writeData(pax)
            writeHeader("placeholder", data.size.toLong(), typeFlag, "", false)
            writeData(data)
        }

        fun addGlobalPaxEntry(records: Map<String, String>) {
            val pax = records.entries.joinToString("") { (k, v) -> paxRecord(k, v) }.toByteArray(StandardCharsets.UTF_8)
            writeHeader("PaxHeaders/global", pax.size.toLong(), 'g'.code.toByte(), "", false)
            writeData(pax)
        }

        fun addRawPaxEntry(records: Map<String, String>) {
            val pax = records.entries.joinToString("") { (k, v) -> paxRecord(k, v) }.toByteArray(StandardCharsets.UTF_8)
            writeHeader("PaxHeaders/entry", pax.size.toLong(), 'x'.code.toByte(), "", false)
            writeData(pax)
        }

        fun finish(): ByteArray {
            out.write(ByteArray(1024))
            return out.toByteArray()
        }

        private fun paxRecord(
            key: String,
            value: String,
        ): String {
            val body = " $key=$value\n"
            var len = body.toByteArray(StandardCharsets.UTF_8).size + 1
            while (len.toString().length + body.toByteArray(StandardCharsets.UTF_8).size != len) {
                len = len.toString().length + body.toByteArray(StandardCharsets.UTF_8).size
            }
            return "$len$body"
        }

        private fun writeHeader(
            name: String,
            size: Long,
            typeFlag: Byte,
            linkName: String,
            useSignedChecksum: Boolean,
        ) {
            val hdr = ByteArray(512)
            writeAscii(hdr, 0, 100, name)
            writeAscii(hdr, 100, 8, "0000644")
            writeAscii(hdr, 108, 8, "0000000")
            writeAscii(hdr, 116, 8, "0000000")
            writeAscii(hdr, 124, 12, size.toString(8).padStart(11, '0'))
            writeAscii(hdr, 136, 12, "00000000000")
            hdr[156] = typeFlag
            writeAscii(hdr, 157, 100, linkName)
            writeAscii(hdr, 257, 6, "ustar")
            for (i in 148 until 156) hdr[i] = ' '.code.toByte()
            var sum = 0L
            for (b in hdr) {
                sum += if (useSignedChecksum) b.toInt() else (b.toInt() and 0xFF)
            }
            writeAscii(hdr, 148, 8, sum.toString(8).padStart(6, '0') + "\u0000 ")
            out.write(hdr)
        }

        private fun writeData(data: ByteArray) {
            out.write(data)
            val rem = data.size % 512
            if (rem != 0) out.write(ByteArray(512 - rem))
        }

        private fun writeAscii(
            buf: ByteArray,
            off: Int,
            len: Int,
            text: String,
        ) {
            val bytes = text.toByteArray(StandardCharsets.UTF_8)
            bytes.copyInto(buf, off, 0, minOf(bytes.size, len))
        }
    }
}
