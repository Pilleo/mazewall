package dev.mazewall.sbob.cli

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarInputStream
import java.util.jar.JarOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class SbobCliTest {
    @Test
    fun `executes generate seal-jar attach-signature verify-digest benchmark-graalvm and print-jlink cleanly`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("orders-raw.jar"), includeAot = true)
        val genOut = tmp.resolve("generated")
        val sealedJar = tmp.resolve("orders-sealed.jar")
        val signedJar = tmp.resolve("orders-signed.jar")
        val sigBundle = tmp.resolve("bundle.sigstore.json")
        Files.writeString(sigBundle, """{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}""")

        assertCliSuccess(listOf("generate", "--jar=$rawJar", "--output-dir", genOut.toString(), "--assert-vendor"))
        assertTrue(Files.isRegularFile(genOut.resolve(SbobSealManifest.PATH_BASE_YAML)))
        assertTrue(Files.isRegularFile(genOut.resolve(SbobSealManifest.PATH_JVM_YAML)))
        assertTrue(Files.isRegularFile(genOut.resolve(SbobSealManifest.PATH_SEAL_YAML)))

        assertCliSuccess(
            listOf(
                "seal-jar",
                "--input-jar",
                rawJar.toString(),
                "--output-jar",
                sealedJar.toString(),
                "--container-jar-path",
                "/app/orders.jar",
                "--assert-vendor",
            ),
        )
        assertCliSuccess(listOf("verify-digest", "--jar", sealedJar.toString()))

        assertCliSuccess(
            listOf(
                "attach-signature",
                "--input-jar",
                sealedJar.toString(),
                "--sigstore-bundle",
                sigBundle.toString(),
                "--output-jar",
                signedJar.toString(),
            ),
        )
        val verified = SealVerifier.verifyFatJar(signedJar)
        assertEquals("orders-raw.jar", verified.subject.jarName)
        ZipFile(signedJar.toFile()).use { zf ->
            assertTrue(zf.getEntry(SbobSealManifest.PATH_SEAL_SIGNATURE) != null)
            assertTrue(zf.getEntry("META-INF/") != null, "Expected META-INF/ directory preserved in signed JAR")
        }
        JarInputStream(Files.newInputStream(signedJar)).use { jis ->
            assertTrue(jis.manifest != null, "Expected JarInputStream.manifest to be readable (META-INF/MANIFEST.MF first)")
        }
        assertCliSuccess(listOf("verify-digest", "--jar", signedJar.toString()))

        val benchJson = tmp.resolve("bench.json")
        val benchOut = assertCliSuccess(
            listOf(
                "benchmark-graalvm",
                "--jar",
                rawJar.toString(),
                "--output-json",
                benchJson.toString(),
            ),
        )
        assertTrue(benchOut.contains("\"isSound\": true"))
        assertFalse(benchOut.contains("\"pointsToInvokedMethods\": 0"), "Expected non-zero pointsToInvokedMethods:\n$benchOut")
        assertTrue(Files.isRegularFile(benchJson))

        val jlinkCmd = assertCliSuccess(
            listOf(
                "print-jlink",
                "--jar",
                sealedJar.toString(),
                "--jlink-output",
                "/opt/custom-jre",
            ),
        )
        assertTrue(jlinkCmd.startsWith("jlink --add-modules "))
        assertTrue(jlinkCmd.contains("--output '/opt/custom-jre'"))

        val tamperedForJlink = tamperAllowlistEntry(sealedJar, tmp.resolve("tampered-jlink.jar"))
        val (tamperedJlinkCode, _, _) = runCli(listOf("print-jlink", "--jar", tamperedForJlink.toString()))
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, tamperedJlinkCode)

        val helpOut = assertCliSuccess(listOf("generate", "--help"))
        assertTrue(helpOut.contains("Usage: sbob"))
        assertTrue(helpOut.contains("--metadata-repo"))
    }

    @Test
    fun `supports repeatable --metadata-repo on generate and seal-jar and fails closed on missing directory`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("orders-meta.jar"), includeAot = true)
        val overlayRepo = tmp.resolve("metadata-overlay")
        Files.createDirectories(overlayRepo)
        Files.writeString(
            overlayRepo.resolve("reflect-config.json"),
            """[{"name": "com.acme.orders.OrderApp"}]""",
            StandardCharsets.UTF_8,
        )
        val genOut = tmp.resolve("gen-meta")
        assertCliSuccess(
            listOf(
                "generate",
                "--jar",
                rawJar.toString(),
                "--output-dir",
                genOut.toString(),
                "--metadata-repo",
                overlayRepo.toString(),
            ),
        )
        assertTrue(Files.readString(genOut.resolve(SbobSealManifest.PATH_CLASSES_ALLOW)).contains("com/acme/orders/OrderApp"))

        val sealedJar = tmp.resolve("orders-meta-sealed.jar")
        assertCliSuccess(
            listOf(
                "seal-jar",
                "--input-jar",
                rawJar.toString(),
                "--output-jar",
                sealedJar.toString(),
                "--metadata-repo",
                overlayRepo.toString(),
            ),
        )
        assertTrue("com/acme/orders/OrderApp" in SealVerifier.loadVerifiedFatJar(sealedJar).allowedClasses)

        val (badCode, _, badErr) =
            runCli(
                listOf(
                    "generate",
                    "--jar",
                    rawJar.toString(),
                    "--output-dir",
                    tmp.resolve("gen-bad").toString(),
                    "--metadata-repo",
                    tmp.resolve("missing-repo").toString(),
                ),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badCode)
        assertTrue(badErr.contains("ERR_INVALID_CONFIGURATION"))
    }

    @Test
    fun `supports --library-capabilities and --no-builtin-library-summaries and fails closed when file missing`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("orders-cap.jar"), includeAot = true)
        val policyFile = tmp.resolve("lib-caps.yaml")
        Files.writeString(
            policyFile,
            """
            schemaVersion: "1.5.4"
            useBuiltinCatalog: true
            customSummaries: []
            overrides:
              - module: "ch.qos.logback:*"
                allowEffects: [JVM_EFFECT_NET_CONNECT_TCP]
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        val helpOut = assertCliSuccess(listOf("generate", "--help"))
        assertTrue(helpOut.contains("--library-capabilities"))
        assertTrue(helpOut.contains("--no-builtin-library-summaries"))

        val genOut = tmp.resolve("gen-caps")
        assertCliSuccess(
            listOf(
                "generate",
                "--jar",
                rawJar.toString(),
                "--output-dir",
                genOut.toString(),
                "--library-capabilities",
                policyFile.toString(),
                "--no-builtin-library-summaries",
            ),
        )
        assertTrue(Files.isRegularFile(genOut.resolve(SbobSealManifest.PATH_JVM_YAML)))

        val (missingCode, _, missingErr) =
            runCli(
                listOf(
                    "generate",
                    "--jar",
                    rawJar.toString(),
                    "--output-dir",
                    tmp.resolve("gen-missing-caps").toString(),
                    "--library-capabilities",
                    tmp.resolve("absent-caps.yaml").toString(),
                ),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, missingCode)
        assertTrue(missingErr.contains("ERR_INVALID_CONFIGURATION"))
    }

    @Test
    fun `executes explain in text and json formats and rejects invalid format or max-witnesses`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("orders-explain.jar"), includeAot = true)
        val helpOut = assertCliSuccess(listOf("explain", "--help"))
        assertTrue(helpOut.contains("explain"))
        assertTrue(helpOut.contains("--max-witnesses"))

        val textOut = assertCliSuccess(listOf("explain", "--jar", rawJar.toString()))
        assertTrue(textOut.contains("SBoB Explain Report"))
        assertTrue(textOut.contains("orders-explain.jar"))

        val jsonFile = tmp.resolve("reports/explain.json")
        val jsonOut =
            assertCliSuccess(
                listOf(
                    "explain",
                    "--jar",
                    rawJar.toString(),
                    "--format",
                    "json",
                    "--output",
                    jsonFile.toString(),
                    "--max-witnesses",
                    "2",
                ),
            )
        assertTrue(jsonOut.contains("\"canonicalContentSha256\""))
        assertEquals(jsonOut.trim(), Files.readString(jsonFile, StandardCharsets.UTF_8).trim())

        assertCliInvalidConfig(listOf("explain", "--jar", rawJar.toString(), "--format", "xml"))
        assertCliInvalidConfig(listOf("explain", "--jar", rawJar.toString(), "--max-witnesses", "0"))
        assertCliInvalidConfig(listOf("explain", "--jar", rawJar.toString(), "--max-witnesses", "abc"))
    }

    @Test
    fun `executes explain sink-sites-out and reconcile in text and json formats`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("orders-reconcile.jar"), includeAot = true)
        val sinkSitesFile = tmp.resolve("reports/sbob-sinksites.json")
        assertCliSuccess(
            listOf(
                "explain",
                "--jar",
                rawJar.toString(),
                "--sink-sites-out",
                sinkSitesFile.toString(),
            ),
        )
        assertTrue(Files.isRegularFile(sinkSitesFile))
        assertTrue(Files.readString(sinkSitesFile, StandardCharsets.UTF_8).contains("\"sinkSites\""))

        val profileDoc = tmp.resolve("profile.json")
        Files.writeString(
            profileDoc,
            """
            {
              "formatVersion": 1,
              "behavior": {
                "opens": ["/etc/resolv.conf"],
                "fsWritePaths": [],
                "syscalls": ["openat", "execve"],
                "execs": ["/bin/sh"],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/etc/resolv.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "sun.net.dns.ResolverConfigurationImpl", "methodName": "load", "lineNumber": 120 }
                    ]
                  },
                  {
                    "syscall": "execve",
                    "paths": ["/bin/sh"],
                    "stackTrace": [
                      { "className": "com.acme.rogue.Gadget", "methodName": "boom", "lineNumber": 9 }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false } }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val reconcileText =
            assertCliSuccess(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesFile.toString(),
                    "--profile-doc",
                    profileDoc.toString(),
                ),
            )
        assertTrue(reconcileText.contains("SBoB Sink-Site Reconciliation Report"))
        assertTrue(reconcileText.contains("policy_eligibility=false"))
        assertTrue(reconcileText.contains("jdkPlumbing=1"))
        assertTrue(reconcileText.contains("outOfModel=1"))

        val reconcileJson =
            assertCliSuccess(
                listOf(
                    "reconcile",
                    "--jar",
                    rawJar.toString(),
                    "--profile-doc",
                    profileDoc.toString(),
                    "--format",
                    "json",
                ),
            )
        assertTrue(reconcileJson.contains("\"policyEligibility\": false"))
        assertTrue(reconcileJson.contains("\"governing\": false"))

        val (escapeCode, _, escapeErr) =
            runCli(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesFile.toString(),
                    "--trace",
                    profileDoc.toString(),
                    "--fail-on-escape",
                ),
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, escapeCode)
        assertTrue(escapeErr.contains("out-of-model escape"))

        val (covCode, _, covErr) =
            runCli(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesFile.toString(),
                    "--trace",
                    profileDoc.toString(),
                    "--min-coverage",
                    "100.0",
                ),
            )
        if (reconcileJson.contains("\"primaryTotalCount\": 0")) {
            assertEquals(0, covCode)
        } else {
            assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, covCode)
            assertTrue(covErr.contains("--min-coverage"))
        }

        assertCliInvalidConfig(
            listOf(
                "reconcile",
                "--sink-sites",
                sinkSitesFile.toString(),
                "--trace",
                profileDoc.toString(),
                "--min-coverage",
                "150",
            ),
        )

        val draftFile = tmp.resolve("sbob.admission.draft.yaml")
        assertCliSuccess(
            listOf(
                "reconcile",
                "--sink-sites",
                sinkSitesFile.toString(),
                "--trace",
                profileDoc.toString(),
                "--admission-draft-out",
                draftFile.toString(),
                "--min-steady-state-coverage",
                "0.0",
            ),
        )
        assertTrue(Files.isRegularFile(draftFile))
        val draftYaml = Files.readString(draftFile)
        assertTrue(draftYaml.contains("sbob/fragment-class: admission"), "Expected admission draft label: $draftYaml")
        assertTrue(draftYaml.contains("policy-eligibility: \"false\""), "Expected non-governing marker: $draftYaml")
        assertFalse(draftYaml.contains("sbob/managed-by: User"), "Draft must never claim managed-by User")
    }

    @Test
    fun `rejects NaN min-coverage invalid reference-date and sanitizes default admission draft names`(
        @TempDir tmp: Path,
    ) {
        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("Orders_App_1.0.jar"), includeAot = true)
        val sinkSitesFile = tmp.resolve("reports/sbob-sinksites.json")
        assertCliSuccess(listOf("explain", "--jar", rawJar.toString(), "--sink-sites-out", sinkSitesFile.toString()))
        val profileDoc = tmp.resolve("profile-empty.json")
        Files.writeString(
            profileDoc,
            """{"formatVersion":1,"behavior":{"opens":[],"fsWritePaths":[],"syscalls":[],"execs":[],"connects":[],"ioUringOps":[],"stackProfile":[]}}""",
            StandardCharsets.UTF_8,
        )
        assertCliInvalidConfig(
            listOf(
                "reconcile",
                "--sink-sites",
                sinkSitesFile.toString(),
                "--trace",
                profileDoc.toString(),
                "--min-coverage",
                "NaN",
            ),
        )
        assertCliInvalidConfig(
            listOf(
                "generate",
                "--jar",
                rawJar.toString(),
                "--reference-date",
                "bad-date",
                "--output-dir",
                tmp.resolve("gen-bad-date").toString(),
            ),
        )
        val draftFile = tmp.resolve("sanitized-draft.yaml")
        assertCliSuccess(
            listOf(
                "reconcile",
                "--sink-sites",
                sinkSitesFile.toString(),
                "--trace",
                profileDoc.toString(),
                "--admission-draft-out",
                draftFile.toString(),
            ),
        )
        assertTrue(Files.readString(draftFile).contains("name: orders-app-1-0-admission-draft"))

        val multiContainerTrace = tmp.resolve("multi-ig.ndjson")
        Files.writeString(
            multiContainerTrace,
            """
            {"schema":"mw-ig-event.v1","container_name":"api","syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/a.conf","frames":[]}
            {"schema":"mw-ig-event.v1","container_name":"worker","syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/b.conf","frames":[]}
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )
        assertCliInvalidConfig(
            listOf(
                "reconcile",
                "--sink-sites",
                sinkSitesFile.toString(),
                "--trace",
                multiContainerTrace.toString(),
            ),
        )
        val selectedOut =
            assertCliSuccess(
                listOf(
                    "reconcile",
                    "--sink-sites",
                    sinkSitesFile.toString(),
                    "--trace",
                    multiContainerTrace.toString(),
                    "--container",
                    "api",
                    "--format",
                    "json",
                ),
            )
        assertTrue(selectedOut.contains("/etc/a.conf"))
        assertTrue(!selectedOut.contains("/etc/b.conf"))
    }

    @Test
    fun `handles universal JARs without adapters and fails closed on tampered seals and invalid invocations`(
        @TempDir tmp: Path,
    ) {
        val boot4MissingAotJar = buildMinimalBoot4AotJar(tmp.resolve("boot4-missing-aot.jar"), includeAot = false)
        val (missingAotCode, _, missingAotErr) =
            runCli(
                listOf("generate", "--jar", boot4MissingAotJar.toString(), "--output-dir", tmp.resolve("out").toString()),
            )
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT.code, missingAotCode, missingAotErr)
        assertTrue(missingAotErr.contains("Spring AOT artifact missing"))

        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("ok.jar"), includeAot = true)
        val sealedJar = tmp.resolve("sealed.jar")
        assertCliSuccess(listOf("seal-jar", "--input-jar", rawJar.toString(), "--output-jar", sealedJar.toString()))

        val tamperedJar = tamperAllowlistEntry(sealedJar, tmp.resolve("tampered.jar"))
        val emptyBundle = tmp.resolve("empty.sig")
        Files.writeString(emptyBundle, "")
        val (sigCode, _, _) = runCli(
            listOf(
                "attach-signature",
                "--input-jar",
                tamperedJar.toString(),
                "--sigstore-bundle",
                emptyBundle.toString(),
                "--output-jar",
                tmp.resolve("out.jar").toString(),
            ),
        )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, sigCode)

        val (badArgsCode, _, badArgsErr) = runCli(listOf("unknown-cmd"))
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, badArgsCode)
        assertTrue(badArgsErr.contains("ERROR:"))
    }

    @Test
    fun `covers pre-native classes waivers print-jlink options and malformed argument errors`(
        @TempDir tmp: Path,
    ) {
        val classesDir = tmp.resolve("pre-native")
        writeExplodedPreNativeClasses(classesDir)
        val waiversFile = tmp.resolve("waivers.yaml")
        Files.writeString(waiversFile, "schemaVersion: \"1.6.0\"\nwaivers: []\n")

        val nativeOut = tmp.resolve("native-out")
        assertCliSuccess(
            listOf(
                "generate",
                "--classes-dir",
                classesDir.toString(),
                "--entry-class",
                "com.acme.orders.OrderApp",
                "--packaging-layout",
                "native-binary",
                "--native-binary-path",
                "/app/orders-native",
                "--profile-name",
                "orders-native",
                "--profile",
                "prod",
                "--waivers",
                waiversFile.toString(),
                "--reference-date",
                "2026-12-01",
                "--embed-framework-properties=false",
                "--output-dir",
                nativeOut.toString(),
            ),
        )
        val jlinkFromYaml = assertCliSuccess(listOf("print-jlink", "--sbob-jvm", nativeOut.resolve(SbobSealManifest.PATH_JVM_YAML).toString()))
        assertTrue(jlinkFromYaml.contains("--add-modules"))

        val rawJar = buildMinimalBoot4AotJar(tmp.resolve("unsealed.jar"), includeAot = true)
        assertTrue(assertCliSuccess(listOf("print-jlink", "--jar", rawJar.toString())).contains("java.base"))

        assertCliInvalidConfig(emptyList())
        assertCliInvalidConfig(listOf("generate", "positional"))
        assertCliInvalidConfig(listOf("generate", "--jar"))
        assertCliInvalidConfig(listOf("verify-digest"))
        assertCliInvalidConfig(listOf("print-jlink"))
        assertCliInvalidConfig(listOf("generate", "--jar", rawJar.toString(), "--packaging-layout", "bogus"))
        assertCliInvalidConfig(listOf("generate", "--jar", rawJar.toString(), "--waivers", tmp.resolve("absent.yaml").toString()))

        val sealedJar = tmp.resolve("sealed-for-attach.jar")
        assertCliSuccess(listOf("seal-jar", "--input-jar", rawJar.toString(), "--output-jar", sealedJar.toString()))
        val (missingBundleCode, _, _) = runCli(
            listOf(
                "attach-signature",
                "--input-jar",
                sealedJar.toString(),
                "--sigstore-bundle",
                tmp.resolve("no-bundle.json").toString(),
                "--output-jar",
                tmp.resolve("never.jar").toString(),
            ),
        )
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, missingBundleCode)
    }

    @Test
    fun `seals native ELF64 binaries embedded and detached and verifies digest including text tamper`(
        @TempDir tmp: Path,
    ) {
        val rawBin = tmp.resolve("orders-native")
        Files.copy(Path.of("/usr/bin/true"), rawBin)
        rawBin.toFile().setExecutable(true)

        val classesDir = tmp.resolve("pre-native")
        writeExplodedPreNativeClasses(classesDir)
        val sbobDir = tmp.resolve("sbob-dir")
        assertCliSuccess(
            listOf(
                "generate",
                "--classes-dir",
                classesDir.toString(),
                "--entry-class",
                "com.acme.orders.OrderApp",
                "--packaging-layout",
                "native-binary",
                "--output-dir",
                sbobDir.toString(),
            ),
        )

        val embeddedBin = tmp.resolve("orders-native-sealed")
        val sealOut = assertCliSuccess(
            listOf(
                "seal-native",
                "--input-binary",
                rawBin.toString(),
                "--sbob-dir",
                sbobDir.toString(),
                "--output-binary",
                embeddedBin.toString(),
            ),
        )
        assertTrue(sealOut.contains("EMBEDDED_ELF_SECTION"))
        val verifyOut = assertCliSuccess(listOf("verify-digest", "--native-binary", embeddedBin.toString()))
        assertTrue(verifyOut.contains("VERIFIED orders-native"))

        val embeddedFromClasses = tmp.resolve("orders-native-classes-sealed")
        assertCliSuccess(
            listOf(
                "seal-native",
                "--input-binary",
                rawBin.toString(),
                "--classes-dir",
                classesDir.toString(),
                "--start-class",
                "com.acme.orders.OrderApp",
                "--output-binary",
                embeddedFromClasses.toString(),
            ),
        )
        assertCliSuccess(listOf("verify-digest", "--native-binary", embeddedFromClasses.toString()))

        val plainJar = tmp.resolve("plain-cli.jar")
        val cf = java.lang.classfile.ClassFile
            .of()
        val mainBytes =
            cf.build(
                java.lang.constant.ClassDesc
                .ofInternalName("com/acme/PlainCliApp"),
            ) { cb ->
                cb.withVersion(69, 0)
                cb.withFlags(java.lang.classfile.ClassFile.ACC_PUBLIC)
                cb.withSuperclass(java.lang.constant.ConstantDescs.CD_Object)
                cb.withMethodBody(
                    "main",
                    java.lang.constant.MethodTypeDesc
                        .ofDescriptor("([Ljava/lang/String;)V"),
                    java.lang.classfile.ClassFile.ACC_PUBLIC or java.lang.classfile.ClassFile.ACC_STATIC,
                ) { code -> code.return_() }
            }
        java.util.jar.JarOutputStream(Files.newOutputStream(plainJar)).use { jos ->
            putEntry(
                jos,
                "META-INF/MANIFEST.MF",
                "Manifest-Version: 1.0\r\nMain-Class: com.acme.PlainCliApp\r\n\r\n".toByteArray(StandardCharsets.UTF_8),
            )
            putEntry(jos, "com/acme/PlainCliApp.class", mainBytes)
        }
        val plainSealed = tmp.resolve("plain-cli-sealed.jar")
        assertCliSuccess(listOf("seal-jar", "--input-jar", plainJar.toString(), "--output-jar", plainSealed.toString()))
        assertTrue(assertCliSuccess(listOf("verify-digest", "--jar", plainSealed.toString())).contains("VERIFIED plain-cli.jar"))

        val autoSidecar = dev.mazewall.sbob.core.NativeBinarySealer
            .defaultDetachedSealPath(rawBin)
        val detachedOut = assertCliSuccess(
            listOf(
                "seal-native",
                "--input-binary",
                rawBin.toString(),
                "--sbob-dir",
                sbobDir.toString(),
                "--detached-seal",
                autoSidecar.toString(),
            ),
        )
        assertTrue(detachedOut.contains("DETACHED_SIDECAR"))
        assertCliSuccess(listOf("verify-digest", "--native-binary", rawBin.toString()))
        assertCliSuccess(listOf("verify-digest", "--native-binary", rawBin.toString(), "--detached-seal", autoSidecar.toString()))

        val textOff = findTextSectionOffset(embeddedBin)
        val tampered = tmp.resolve("orders-tampered")
        val bytes = Files.readAllBytes(embeddedBin)
        bytes[textOff] = (bytes[textOff].toInt() xor 0x01).toByte()
        Files.write(tampered, bytes)
        val (tamperCode, _, _) = runCli(listOf("verify-digest", "--native-binary", tampered.toString()))
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, tamperCode)

        assertCliInvalidConfig(
            listOf(
                "seal-native",
                "--input-binary",
                rawBin.toString(),
                "--sbob-dir",
                sbobDir.toString(),
                "--output-binary",
                tmp.resolve("missing-objcopy-out").toString(),
                "--objcopy",
                tmp.resolve("no-objcopy").toString(),
            ),
        )
        assertCliInvalidConfig(listOf("seal-native", "--input-binary", rawBin.toString(), "--sbob-dir", sbobDir.toString()))
        assertCliInvalidConfig(
            listOf(
                "seal-native",
                "--input-binary",
                rawBin.toString(),
                "--output-binary",
                tmp.resolve("x").toString(),
            ),
        )
        assertCliInvalidConfig(
            listOf(
                "verify-digest",
                "--jar",
                tmp.resolve("a.jar").toString(),
                "--native-binary",
                embeddedBin.toString(),
            ),
        )
        assertTrue(assertCliSuccess(listOf("seal-native", "--help")).contains("seal-native"))
    }

    private fun assertCliInvalidConfig(args: List<String>) {
        val (code, _, _) = runCli(args)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, code, "Expected ERR_INVALID_CONFIGURATION for $args")
    }

    private fun findTextSectionOffset(elfPath: Path): Int {
        val raw = Files.readAllBytes(elfPath)
        val buf = java.nio.ByteBuffer
            .wrap(raw)
            .order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val shoff = buf.getLong(40).toInt()
        val shentsize = buf.getShort(58).toInt() and 0xFFFF
        val shnum = buf.getShort(60).toInt() and 0xFFFF
        val shstrndx = buf.getShort(62).toInt() and 0xFFFF
        val shstrBase = shoff + shstrndx * shentsize
        val shstrOff = buf.getLong(shstrBase + 24).toInt()
        val shstrSize = buf.getLong(shstrBase + 32).toInt()
        val shstr = raw.copyOfRange(shstrOff, shstrOff + shstrSize)
        for (i in 0 until shnum) {
            val base = shoff + i * shentsize
            val nameOff = buf.getInt(base)
            var end = nameOff
            while (end < shstr.size && shstr[end] != 0.toByte()) {
                end++
            }
            if (String(shstr, nameOff, end - nameOff, StandardCharsets.UTF_8) == ".text") {
                return buf.getLong(base + 24).toInt()
            }
        }
        error("No .text section found in $elfPath")
    }

    private fun writeExplodedPreNativeClasses(classesDir: Path) {
        val cf = ClassFile.of()
        val appPath = classesDir.resolve("com/acme/orders/OrderApp.class")
        val aotPath = classesDir.resolve("com/acme/orders/OrderApp__ApplicationContextInitializer.class")
        Files.createDirectories(appPath.parent)
        Files.write(appPath, emptyClass(cf, "com/acme/orders/OrderApp"))
        Files.write(aotPath, emptyClass(cf, "com/acme/orders/OrderApp__ApplicationContextInitializer"))
    }

    private fun tamperAllowlistEntry(
        sealedJar: Path,
        tamperedJar: Path,
    ): Path {
        val replacements = HashMap<String, ByteArray>()
        ZipFile(sealedJar.toFile()).use { zf ->
            val entries = zf.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (!e.isDirectory) {
                    replacements[e.name] =
                        if (e.name == SbobSealManifest.PATH_CLASSES_ALLOW) {
                            "com/evil/Backdoor\n".toByteArray(StandardCharsets.UTF_8)
                        } else {
                            zf.getInputStream(e).use { it.readAllBytes() }
                        }
                }
            }
        }
        ZipOutputStream(Files.newOutputStream(tamperedJar)).use { zos ->
            for ((name, bytes) in replacements) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return tamperedJar
    }

    private fun assertCliSuccess(args: List<String>): String {
        val (code, out, err) = runCli(args)
        assertEquals(0, code, "CLI failed for $args with err=$err")
        return out
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outSw = StringWriter()
        val errSw = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outSw, true), PrintWriter(errSw, true))
        return Triple(code, outSw.toString(), errSw.toString())
    }

    private fun buildMinimalBoot4AotJar(
        dest: Path,
        includeAot: Boolean,
    ): Path {
        val cf = ClassFile.of()
        val mainBytes = emptyClass(cf, "com/acme/orders/OrderApp")
        val aotBytes = emptyClass(cf, "com/acme/orders/OrderApp__ApplicationContextInitializer")
        val launcherBytes = emptyClass(cf, "org/springframework/boot/loader/launch/JarLauncher")
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApp",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)

        JarOutputStream(Files.newOutputStream(dest)).use { jos ->
            putEntry(jos, "META-INF/MANIFEST.MF", manifest)
            putEntry(jos, "org/springframework/boot/loader/launch/JarLauncher.class", launcherBytes)
            putEntry(jos, "BOOT-INF/classes/com/acme/orders/OrderApp.class", mainBytes)
            if (includeAot) {
                putEntry(jos, "BOOT-INF/classes/com/acme/orders/OrderApp__ApplicationContextInitializer.class", aotBytes)
            }
        }
        return dest
    }

    private fun emptyClass(
        cf: ClassFile,
        internalName: String,
    ): ByteArray =
        cf.build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withVersion(CLASSFILE_MAJOR_25, 0)
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withSuperclass(ConstantDescs.CD_Object)
            cb.withMethodBody("<init>", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.aload(0)
                code.invokespecial(ConstantDescs.CD_Object, "<init>", ConstantDescs.MTD_void)
                code.return_()
            }
            if (internalName.endsWith("OrderApp")) {
                cb.withMethodBody(
                    "main",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                    ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC,
                ) { code ->
                    code.return_()
                }
            }
        }

    private fun putEntry(
        jos: JarOutputStream,
        path: String,
        bytes: ByteArray,
    ) {
        val entry =
            JarEntry(path).apply {
                if (path.endsWith(".jar")) {
                    method = ZipEntry.STORED
                    size = bytes.size.toLong()
                    compressedSize = bytes.size.toLong()
                    crc = CRC32().apply { update(bytes) }.value
                }
            }
        jos.putNextEntry(entry)
        jos.write(bytes)
        jos.closeEntry()
    }

    private companion object {
        const val CLASSFILE_MAJOR_25 = 69
    }
}
