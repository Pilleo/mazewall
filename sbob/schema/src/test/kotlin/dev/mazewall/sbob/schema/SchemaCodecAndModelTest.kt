package dev.mazewall.sbob.schema

import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.LocalDate

class SchemaCodecAndModelTest {
    @Test
    fun `exit codes cover disjoint 10 to 25 range and jvm effects contain all 12 domains`() {
        assertEquals(16, ExitCode.entries.size)
        assertEquals(
            16,
            ExitCode.entries
            .map { it.code }
            .toSet()
            .size,
        )
        assertEquals(10, ExitCode.entries.minOf { it.code })
        assertEquals(25, ExitCode.entries.maxOf { it.code })
        assertEquals(12, JvmEffect.entries.size)
        assertTrue(JvmEffect.JVM_EFFECT_IO_URING in JvmEffect.entries)
    }

    @Test
    fun `sha256 validates 64 lowercase hex and matches known empty digest`() {
        val emptyHash = Sha256.hex(ByteArray(0))
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyHash)
        assertTrue(Sha256.isValidHex(emptyHash))
        assertFalse(Sha256.isValidHex(emptyHash.dropLast(2)))
        assertFalse(Sha256.isValidHex(emptyHash.uppercase(java.util.Locale.ROOT)))
    }

    @Test
    fun `runtime profile yaml round trips cleanly and preserves Clause 1_9 extra fields`() {
        val execs = SbobPatternRenderer.renderExecs(PackagingLayout.FAT_JAR, "app.jar", "/app/app.jar")
        val subtract = SbobPatternRenderer.defaultSubtract(PackagingLayout.FAT_JAR, ioUringAbsent = true)
        val doc =
            RuntimeProfileDocument(
                metadata =
                    RuntimeProfileDocument.Metadata(
                        name = "order-service",
                        labels =
                            mapOf(
                                RuntimeProfileDocument.LABEL_SUBJECT_TYPE to "container",
                                RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to "base",
                            ),
                        annotations =
                            mapOf(
                                RuntimeProfileDocument.ANNOTATION_SPEC_VERSION to "0.4.0",
                                RuntimeProfileDocument.ANNOTATION_STATUS to "completed",
                                RuntimeProfileDocument.ANNOTATION_COMPLETION to "partial",
                            ),
                    ),
                spec =
                    RuntimeProfileDocument.Spec(
                        architectures = listOf("amd64"),
                        capabilities = emptyList(),
                        execs = execs,
                        endpoints =
                            listOf(
                                RuntimeProfileDocument.Endpoint(
                                    endpoint = SbobPatternRenderer.formatHttpEndpoint(0, "/api/v1/orders/{id}"),
                                    methods = listOf("GET"),
                                    direction = "inbound",
                                ),
                            ),
                        subtract = subtract,
                        extra = mapOf("xVendorExtension" to JsonPrimitive("preserved")),
                    ),
            )

        val yaml = RuntimeProfileCodec.toYaml(doc)
        val parsed = RuntimeProfileCodec.fromYaml(yaml)
        assertEquals(doc, parsed)
        assertEquals(
            ":0/api/v1/orders/⋯",
            parsed.spec.endpoints
            .single()
            .endpoint,
        )
        assertEquals(JsonPrimitive("preserved"), parsed.spec.extra["xVendorExtension"])
        val parsedSub = checkNotNull(parsed.spec.subtract)
        assertTrue("io_uring_setup" in parsedSub.syscalls)
        assertTrue(parsedSub.execs.any { it.path == "/*/sh" })
    }

    @Test
    fun `pattern renderer rejects double ellipsis in paths and keeps standalone double ellipsis in args`() {
        assertThrows(IllegalArgumentException::class.java) {
            SbobPatternRenderer.requireValidPathPattern("/app/⋯⋯")
        }
        val fallbackExecs = SbobPatternRenderer.renderExecs(PackagingLayout.FAT_JAR, "orders.jar", null)
        assertEquals(2, fallbackExecs.size)
        assertEquals(listOf("⋯⋯", "-jar", "/⋯⋯/orders.jar", "⋯⋯"), fallbackExecs[0].args)
        assertEquals(listOf("⋯⋯", "-jar", "orders.jar", "⋯⋯"), fallbackExecs[1].args)
    }

    @Test
    fun `sbob jvm profile omits referenceDateUtc when no waivers apply and preserves hash across dates`() {
        val sampleHash = Sha256.hexUtf8("sample")
        val base = sampleJvmProfile(sampleHash, waivers = emptyList(), referenceDateUtc = null)
        val yaml = base.toYaml()
        assertFalse(yaml.contains("referenceDateUtc"))
        val roundTripped = SbobJvmProfile.fromYaml(yaml)
        assertNull(roundTripped.audit.referenceDateUtc)
        assertEquals(WriteProfile.W1, roundTripped.processEffects.writeProfile)

        val waived =
            sampleJvmProfile(
                sampleHash,
                waivers = listOf(SbobJvmProfile.AppliedWaiver("WAIVER-1", sampleHash, "2027-01-01")),
                referenceDateUtc = "2026-12-17",
            )
        val waivedYaml = waived.toYaml()
        assertTrue(waivedYaml.contains("referenceDateUtc: \"2026-12-17\""))
        assertFalse(waivedYaml.contains("coveredMethods"))
        assertEquals(waived, SbobJvmProfile.fromYaml(waivedYaml))

        val covered =
            sampleJvmProfile(
                sampleHash,
                waivers =
                    listOf(
                        SbobJvmProfile.AppliedWaiver(
                            "WAIVER-PREFIX",
                            sampleHash,
                            coveredMethods = listOf("org/a/B#c()V", "org/a/B#d()V"),
                        ),
                    ),
                referenceDateUtc = "2026-12-17",
            )
        val coveredYaml = covered.toYaml()
        assertTrue(coveredYaml.contains("coveredMethods"))
        assertEquals(covered, SbobJvmProfile.fromYaml(coveredYaml))
        assertFalse(yaml.contains("boundedLibraryEscapes"))

        val bounded =
            sampleJvmProfile(sampleHash, waivers = emptyList(), referenceDateUtc = null).let {
                it.copy(audit = it.audit.copy(boundedLibraryEscapes = listOf("DYNAMIC_CLASS_FOR_NAME:org/example/Lib#load()V")))
            }
        val boundedYaml = bounded.toYaml()
        assertTrue(boundedYaml.contains("boundedLibraryEscapes"))
        assertEquals(bounded, SbobJvmProfile.fromYaml(boundedYaml))

        assertFalse(yaml.contains("frameworkMetadata"))
        assertFalse(yaml.contains("requiredRuntimeProperties"))
        assertFalse(yaml.contains("runtimePropertiesResourcePaths"))
        val withMeta =
            sampleJvmProfile(
                sampleHash,
                waivers = emptyList(),
                referenceDateUtc = null,
                frameworkMetadata = mapOf("framework" to "demo", "frameworkVersion" to "1.0"),
            ).let {
                it.copy(
                    runtimeInvariants =
                        it.runtimeInvariants.copy(
                            requiredRuntimeProperties = mapOf("app.strict" to "true"),
                            runtimePropertiesResourcePaths = listOf("app.properties"),
                        ),
                )
            }
        val metaYaml = withMeta.toYaml()
        assertTrue(metaYaml.contains("frameworkMetadata"))
        assertTrue(metaYaml.contains("requiredRuntimeProperties"))
        assertTrue(metaYaml.contains("runtimePropertiesResourcePaths"))
        assertEquals(withMeta, SbobJvmProfile.fromYaml(metaYaml))
    }

    @Test
    fun `seal manifest enforces 7-file closed set and bundle merkle root is deterministic`() {
        val h1 = Sha256.hexUtf8("f1")
        val h2 = Sha256.hexUtf8("f2")
        val manifest =
            SbobSealManifest(
                subject = SbobSealManifest.Subject("app.jar", h1),
                artifacts =
                    listOf(
                        SbobSealManifest.ArtifactEntry(SbobSealManifest.PATH_BASE_YAML, "sbob-runtime-profile-base", 100L, h1),
                        SbobSealManifest.ArtifactEntry(SbobSealManifest.PATH_JVM_YAML, "sbob-jvm-companion", 200L, h2),
                    ),
            )
        assertEquals(manifest, SbobSealManifest.fromYaml(manifest.toYaml()))
        assertEquals(7, SbobSealManifest.CLOSED_ENTRY_SET.size)
        assertTrue(SbobSealManifest.PATH_SEAL_YAML in SbobSealManifest.CLOSED_ENTRY_SET)
        assertTrue(SbobSealManifest.PATH_SEAL_SIGNATURE in SbobSealManifest.CLOSED_ENTRY_SET)

        val frags =
            listOf(
                SbobBundleManifest.FragmentDigest("b.yaml", "vendor", h2),
                SbobBundleManifest.FragmentDigest("a.yaml", "base", h1),
            )
        val root1 = SbobBundleManifest.computeMerkleRoot(frags)
        val root2 = SbobBundleManifest.computeMerkleRoot(frags.reversed())
        assertEquals(root1, root2)
        assertNotEquals(h1, root1)
    }

    @Test
    fun `waivers check expiry and yaml parser fails closed on duplicate keys or aliases`() {
        val waiverYaml =
            """
            schemaVersion: "1.5.4"
            waivers:
              - id: W-1
                caller: com/acme/Loader#load()V
                escapeKind: DYNAMIC_CLASS_FOR_NAME
                allowedTargets: [com/acme/PluginA]
                declaredEffects: [JVM_EFFECT_NET_CONNECT_TCP]
                justification: closed plugin enum
                expiresOnUtc: "2026-12-31"
            """.trimIndent()
        val parsed = SbobWaivers.fromYaml(waiverYaml)
        val entry = parsed.waivers.single()
        assertFalse(entry.isExpiredOn(LocalDate.of(2026, 12, 31)))
        assertTrue(entry.isExpiredOn(LocalDate.of(2027, 1, 1)))
        assertEquals(parsed, SbobWaivers.fromYaml(parsed.toYaml()))

        assertThrows(SbobFailureException::class.java) {
            RuntimeProfileCodec.fromYaml("apiVersion: a\napiVersion: b\n")
        }
        assertThrows(SbobFailureException::class.java) {
            RuntimeProfileCodec.fromYaml("a: &x [1]\nb: [*x, *x]\n")
        }
    }

    @Test
    fun `library capability policy round trips YAML and fails closed on invalid coordinates regex or subset`() {
        val summary =
            LibraryCapabilitySummary(
                id = "custom:http",
                module = "com.example:http-client",
                versionPattern = "2\\..*",
                packagePrefixes = listOf("com/example/http/"),
                ceilingEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                steadyStateEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                rationale = "HTTP client only",
            )
        val policy =
            LibraryCapabilityPolicy(
                useBuiltinCatalog = false,
                customSummaries = listOf(summary),
                overrides =
                    listOf(
                        LibraryCapabilityOverride(
                            module = "ch.qos.logback:*",
                            allowEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            allowStartupOnlyEffects = setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            justification = "Allow syslog appender",
                        ),
                        LibraryCapabilityOverride(
                            module = "org.demo:raw",
                            disableSummary = true,
                        ),
                    ),
            )
        val yaml = policy.toYaml()
        assertEquals(policy, LibraryCapabilityPolicy.fromYaml(yaml))
        assertTrue(summary.matchesVersion("2.3.1"))
        assertFalse(summary.matchesVersion("1.9.0"))
        assertFalse(summary.matchesVersion(null))
        assertTrue(Sha256.isValidHex(summary.auditDigest()))
        assertTrue(LibraryCapabilitySummary(id = "any", module = "com.example:*").isGroupWildcard)
        assertTrue(LibraryCapabilitySummary(id = "any", module = "com.example:*").matchesVersion(null))

        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = " ", module = "a:b") }
        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = "bad", module = "no-colon") }
        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = "bad", module = "a:b:c") }
        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = "bad", module = "a:*foo") }
        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = "bad", module = "a*:b") }
        assertThrows(SbobFailureException::class.java) { LibraryCapabilitySummary(id = "bad", module = "a:b", versionPattern = "[unclosed") }
        assertThrows(SbobFailureException::class.java) {
            LibraryCapabilitySummary(
                id = "bad-sub",
                module = "a:b",
                ceilingEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                steadyStateEffects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            )
        }
        assertThrows(SbobFailureException::class.java) {
            LibraryCapabilityPolicy.fromYaml("customSummaries:\n  - id: x\n    module: a:b\n    ceilingEffects: [NO_SUCH_EFFECT]\n")
        }
    }

    @Test
    fun `sbob jvm profile omits appliedLibrarySummaries when empty and round trips entries when present`() {
        val sampleHash = Sha256.hexUtf8("lib-summary")
        val emptyProfile = sampleJvmProfile(sampleHash, waivers = emptyList(), referenceDateUtc = null)
        assertFalse(emptyProfile.toYaml().contains("appliedLibrarySummaries"))

        val withSummary =
            emptyProfile.copy(
                audit =
                    emptyProfile.audit.copy(
                        appliedLibrarySummaries =
                            listOf(
                                SbobJvmProfile.AppliedLibrarySummary(
                                    id = "builtin:io.netty:netty-common",
                                    module = "io.netty:netty-common",
                                    matchedJar = "netty-common-4.2.20.Final.jar",
                                    matchedVersion = "4.2.20.Final",
                                    ceilingEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                                    steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                                    cappedEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                                    sha256 = sampleHash,
                                ),
                            ),
                    ),
            )
        val yaml = withSummary.toYaml()
        assertTrue(yaml.contains("appliedLibrarySummaries"))
        assertEquals(withSummary, SbobJvmProfile.fromYaml(yaml))
    }

    @Test
    fun `sbob jvm profile preserves explicitly empty lists instead of widening to defaults`() {
        val sampleHash = Sha256.hexUtf8("empty-lists")
        val base = sampleJvmProfile(sampleHash, waivers = emptyList(), referenceDateUtc = null)
        val explicitEmpty =
            base.copy(
                runtimeInvariants = base.runtimeInvariants.copy(allowedPackagingLayouts = emptyList()),
                classUniverse = base.classUniverse.copy(allowedJdkHiddenClassCallers = emptyList()),
            )
        val parsed = SbobJvmProfile.fromYaml(explicitEmpty.toYaml())
        assertEquals(emptyList<PackagingLayout>(), parsed.runtimeInvariants.allowedPackagingLayouts)
        assertEquals(emptyList<String>(), parsed.classUniverse.allowedJdkHiddenClassCallers)

        val omittedYaml =
            base
                .toYaml()
                .lines()
                .filterNot {
                    it.trimStart().startsWith("allowedPackagingLayouts:") || it.trimStart().startsWith("allowedJdkHiddenClassCallers:") || it.trimStart().startsWith("- FAT_JAR") ||
                        it.trimStart().startsWith("- java/lang/invoke/") ||
                        it.trimStart().startsWith("- jdk/internal/reflect/")
                }.joinToString("\n")
        val parsedOmitted = SbobJvmProfile.fromYaml(omittedYaml)
        assertEquals(listOf(PackagingLayout.FAT_JAR), parsedOmitted.runtimeInvariants.allowedPackagingLayouts)
        assertEquals(SbobJvmProfile.DEFAULT_HIDDEN_CLASS_CALLERS, parsedOmitted.classUniverse.allowedJdkHiddenClassCallers)
    }

    @Test
    fun `yaml representer double quotes mixed-case reserved words and trailing colons`() {
        val doc =
            RuntimeProfileDocument(
                metadata =
                    RuntimeProfileDocument.Metadata(
                        name = "quote-test",
                        labels =
                            mapOf(
                                "boolTitle" to "True",
                                "boolUpper" to "FALSE",
                                "nullTitle" to "Null",
                                "nanMixed" to ".NaN",
                                "trailingColon" to "foo:",
                            ),
                    ),
                spec = RuntimeProfileDocument.Spec(),
            )
        val yaml = RuntimeProfileCodec.toYaml(doc)
        val parsed = RuntimeProfileCodec.fromYaml(yaml)
        assertEquals(doc.metadata.labels, parsed.metadata.labels)
    }

    @Test
    fun `SbobWaivers rejects blank id, duplicate id, and duplicate exact caller while Sha256 encodeHex works`() {
        val sample = byteArrayOf(0x00, 0x0f, 0xa5.toByte(), 0xff.toByte())
        assertEquals("000fa5ff", Sha256.encodeHex(sample))

        val base =
            SbobWaivers.WaiverEntry(
                id = "W-1",
                caller = "com/acme/A#m()V",
                escapeKind = EscapeKind.DYNAMIC_CLASS_FOR_NAME,
                justification = "test",
            )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobWaivers(waivers = listOf(base.copy(id = " ")))
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobWaivers(waivers = listOf(base, base.copy(caller = "com/acme/B#m()V")))
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobWaivers(waivers = listOf(base, base.copy(id = "W-2")))
            }.exitCode,
        )
    }

    @Test
    fun `round trips v1_7 environmentContract runtime completeness invariants CLASSPATH_DIR and library manifest`() {
        val h = "a".repeat(64)
        val profile =
            sampleJvmProfile(h, emptyList(), "2026-12-25").copy(
                runtimeInvariants =
                    SbobJvmProfile.RuntimeInvariants(
                        allowedPackagingLayouts = listOf(PackagingLayout.CLASSPATH_DIR),
                        minClassfileMajor = 52,
                        maxClassfileMajor = 69,
                        requiresPreviewFeatures = true,
                        requiresNativeAccess = true,
                        forbidImplicitJvmEnvOptions = true,
                    ),
                environmentContract =
                    SbobJvmProfile.EnvironmentContract(
                        appEnvVars = listOf("DB_HOST"),
                        libraryEnvVars = listOf("HOME"),
                        hasUnresolvedEnvLookup = true,
                        readsFullEnvironmentMap = true,
                        appSystemProperties = listOf("app.mode"),
                        librarySystemProperties = listOf("user.dir"),
                        hasUnresolvedSystemPropertyLookup = false,
                        readsFullSystemProperties = false,
                    ),
            )
        val reparsedProfile = SbobJvmProfile.fromYaml(profile.toYaml())
        assertEquals("1.7.0", reparsedProfile.schemaVersion)
        assertEquals(listOf(PackagingLayout.CLASSPATH_DIR), reparsedProfile.runtimeInvariants.allowedPackagingLayouts)
        assertEquals(52, reparsedProfile.runtimeInvariants.minClassfileMajor)
        assertEquals(69, reparsedProfile.runtimeInvariants.maxClassfileMajor)
        assertTrue(reparsedProfile.runtimeInvariants.requiresPreviewFeatures)
        assertTrue(reparsedProfile.runtimeInvariants.requiresNativeAccess)
        assertTrue(reparsedProfile.runtimeInvariants.forbidImplicitJvmEnvOptions)
        assertEquals(profile.environmentContract, reparsedProfile.environmentContract)

        val libManifest =
            SbobLibraryManifest(
                module = "com.example:demo-lib",
                version = "1.2.3",
                jarName = "demo-lib-1.2.3.jar",
                canonicalContentSha256 = h,
                exportedPackages = listOf("com/example/lib/api"),
                ceilingEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                steadyStateEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                environmentContract = SbobJvmProfile.EnvironmentContract(libraryEnvVars = listOf("DEMO_TOKEN")),
                requiresNativeAccess = true,
                bundledNativeLibraries = listOf(SbobJvmProfile.BundledLibrary("META-INF/native/libdemo.so", h, "demo-id")),
                reflectiveEscapes = listOf("DYNAMIC_CLASS_FOR_NAME:com/example/lib/api/Loader#load()V"),
                entrypointEffects =
                    listOf(
                        LibraryEntrypointEffects(
                            method = "com/example/lib/api/Client#fetch()V",
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        ),
                    ),
            )
        val reparsedLib = SbobLibraryManifest.fromYaml(libManifest.toYaml())
        assertEquals(libManifest, reparsedLib)
        val summary = reparsedLib.toCapabilitySummary()
        assertEquals("com.example:demo-lib", summary.module)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), summary.ceilingEffects)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), summary.steadyStateEffects)
    }

    @Test
    fun `enforces fail-closed schemaVersion unknown keys mandatory lists disjoint effects and dot quoting`() {
        val h = "b".repeat(64)
        val valid = sampleJvmProfile(h, emptyList(), "2026-12-25", frameworkMetadata = mapOf("ratio" to ".50"))
        val reparsed = SbobJvmProfile.fromYaml(valid.toYaml())
        assertEquals(".50", reparsed.subject.frameworkMetadata["ratio"])

        val validYaml = valid.toYaml()
        val badVersionYaml = validYaml.replace("schemaVersion: \"1.7.0\"", "schemaVersion: \"1.6.0\"")
        assertTrue(badVersionYaml != validYaml)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.fromYaml(badVersionYaml)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.fromYaml("$validYaml\nunexpectedTopKey: true\n")
            }.exitCode,
        )
        val missingAbsentYaml = validYaml.replace("  absentAndDenied:\n    - JVM_EFFECT_PROCESS_EXEC\n", "")
        assertTrue(missingAbsentYaml != validYaml)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.fromYaml(missingAbsentYaml)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    absentAndDenied = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    steadyStatePostStartupDrop = emptyList(),
                )
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.ScopedEntrypoint(
                    id = "bad",
                    triggerType = TriggerType.WEB_ENDPOINT,
                    executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                    handlerEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    envelopeEffects = emptyList(),
                    deniedEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                )
            }.exitCode,
        )
        val badRatioYaml = validYaml.replace("ratio: \".50\"", "ratio: true")
        assertTrue(badRatioYaml != validYaml)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.fromYaml(badRatioYaml)
            }.exitCode,
        )
        val extraSubjectKeyYaml = validYaml.replace("jarName: orders.jar", "jarName: orders.jar\n  extraKey: 1")
        assertTrue(extraSubjectKeyYaml != validYaml)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SbobJvmProfile.fromYaml(extraSubjectKeyYaml)
            }.exitCode,
        )
    }

    private fun sampleJvmProfile(
        hash: String,
        waivers: List<SbobJvmProfile.AppliedWaiver>,
        referenceDateUtc: String?,
        frameworkMetadata: Map<String, String> = emptyMap(),
    ): SbobJvmProfile =
        SbobJvmProfile(
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    containerJarPath = "/app/app.jar",
                    unsealedArchiveSha256 = hash,
                    canonicalContentSha256 = hash,
                    entryClass = "com/acme/App",
                    frameworkMetadata = frameworkMetadata,
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25.0.5", "linux", "amd64"),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = hash,
                    allowlistSha256 = hash,
                    proxyAllowlistSha256 = hash,
                ),
            jdkModules =
                SbobJvmProfile.JdkModules(
                    appJdkModules = listOf("java.base"),
                    jlinkModules = listOf("java.base", "java.instrument"),
                ),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                ),
            audit =
                SbobJvmProfile.Audit(
                    appliedWaivers = waivers,
                    referenceDateUtc = referenceDateUtc,
                ),
        )
}
