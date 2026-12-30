package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.ProfileProjectionShared
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeProfileCodec
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.lang.constant.ClassDesc
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.DynamicCallSiteDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.file.Path

class SinkSiteManifestAndReconcilerTest {
    @Test
    fun `emits three-tier SinkSiteManifest with BCI, lineNumber, Scheduled root, and JSON round-trip`(
        @TempDir tmp: Path,
    ) {
        val jar = buildShowcaseJar(tmp.resolve("showcase.jar"))
        val res = SbobGenerator.analyze(FatJarUniverse.open(jar))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar), showcaseOptions())

        // @Scheduled appears in manifest attributionRoots but never alters sealed TriggerType/sbob-jvm.yaml
        assertTrue(manifest.attributionRoots.any { it.kind == AttributionRootKind.SCHEDULED_TASK && it.id.contains("BackupJob#upload") })
        assertFalse(res.jvmProfile.scopedEntrypoints.any { it.id.contains("BackupJob#upload") })

        val appSites = manifest.sinkSites.filter { it.tier == SinkSiteTier.APPLICATION }
        val boundarySites = manifest.sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
        val internalSites = manifest.sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_INTERNAL }

        assertTrue(appSites.isNotEmpty(), "Expected Tier 1 APPLICATION sink sites")
        assertTrue(boundarySites.isNotEmpty(), "Expected Tier 2 LIBRARY_BOUNDARY edge")
        assertTrue(internalSites.isNotEmpty(), "Expected Tier 3 LIBRARY_INTERNAL sink site")
        assertEquals(appSites.size + boundarySites.size, manifest.primaryDenominatorSites.size)

        val readSite = appSites.single { it.callerMethod.contains("ReportController#load") }
        assertTrue(readSite.bytecodeIndex >= 0)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in readSite.effects)
        assertEquals(SinkOriginKind.JDK_METHOD_HANDLE, readSite.originKind)

        // JSON round-trip must be byte-identical
        val json = manifest.toJson()
        val decoded = SinkSiteManifest.fromJson(json)
        assertEquals(manifest, decoded)
        assertEquals(json, decoded.toJson())
        assertTrue(manifest.toText().contains("Tier 1: Application Sink Sites"))
        assertTrue(manifest.toText().contains("Tier 2: Library Boundary Edges"))
    }

    @Test
    fun `reconciles ProfileDocument JSON into all 5 states with exact primary coverage ratio`(
        @TempDir tmp: Path,
    ) {
        val jar = buildShowcaseJar(tmp.resolve("reconcile-showcase.jar"))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar), showcaseOptions())

        val profileDocJson =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "opens": ["/etc/resolv.conf", "/data/reports/q4.csv"],
                "fsWritePaths": [],
                "syscalls": ["openat", "connect", "execve"],
                "execs": ["/bin/sh"],
                "connects": ["db.internal:5432", "api.partner.example:443"],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/reports/q4.csv"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString", "lineNumber": 3384 },
                      { "className": "java.lang.invoke.LambdaForm${'$'}DMH", "methodName": "invokeStatic", "lineNumber": -1 },
                      { "className": "java.util.stream.ReferencePipeline${'$'}3${'$'}1", "methodName": "accept", "lineNumber": 212 },
                      { "className": "com.acme.orders.ReportController", "methodName": "load", "lineNumber": 42 }
                    ]
                  },
                  {
                    "syscall": "connect",
                    "paths": ["db.internal:5432"],
                    "stackTrace": [
                      { "className": "java.net.Socket", "methodName": "connect", "lineNumber": 751 },
                      { "className": "com.acme.db.PgDriver", "methodName": "openSocket", "lineNumber": 88 },
                      { "className": "com.acme.orders.OrderRepo", "methodName": "query", "lineNumber": 19 }
                    ]
                  },
                  {
                    "syscall": "connect",
                    "paths": ["api.partner.example:443"],
                    "stackTrace": [
                      { "className": "jdk.internal.net.http.HttpClientImpl", "methodName": "connect", "lineNumber": 900 }
                    ]
                  },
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
                      { "className": "java.lang.ProcessImpl", "methodName": "forkAndExec", "lineNumber": 400 },
                      { "className": "com.acme.rogue.Gadget", "methodName": "boom", "lineNumber": 13 }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false } }
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileProfileDocument(manifest, profileDocJson)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)

        val scoped = report.observations.filterIsInstance<ReconciledObservation.ScopedWitness>()
        val shared = report.observations.filterIsInstance<ReconciledObservation.SharedAsyncWitness>()
        val inferred = report.observations.filterIsInstance<ReconciledObservation.UnattributedAmbient>()
        val plumbing = report.observations.filterIsInstance<ReconciledObservation.JdkImplicitPlumbing>()
        val escapes = report.outOfModelEscapes

        assertEquals(1, scoped.size, "Expected Files::readString via Stream.map to snap as ScopedWitness")
        assertEquals(AttributionRootKind.WEB_ENDPOINT, scoped.single().rootKind)
        assertEquals(1, shared.size, "Expected PgDriver off-stack connect to snap as SharedAsyncWitness")
        assertNotNull(shared.single().boundarySiteId, "Expected Tier 2 LIBRARY_BOUNDARY site to link")
        assertEquals(1, inferred.size, "Expected JDK-only HttpClient stack as UnattributedAmbient")
        assertEquals(MatchConfidence.INFERRED, inferred.single().confidence)
        assertEquals(1, plumbing.size, "Expected /etc/resolv.conf as JdkImplicitPlumbing")
        assertEquals(1, escapes.size, "Expected rogue execve as OutOfModelEscape")

        // 2 primary sites observed (ReportController#load + OrderRepo->PgDriver boundary), 1 inferred-only (BackupJob#upload), 0 strictly unexercised
        assertEquals(3, report.primaryTotalCount)
        assertEquals(2, report.primaryObservedCount)
        assertEquals(1, report.primaryInferredOnlyCount)
        assertEquals(0, report.primaryUnexercisedCount)
        assertTrue(
            report.unexercisedPrimarySites
            .single()
            .callerMethod
            .contains("BackupJob#upload"),
        )

        val text = report.toText()
        assertTrue(text.contains("policy_eligibility=false"))
        assertTrue(text.contains("observed=2/3"))
        assertTrue(text.contains("BackupJob#upload"))
        assertTrue(text.contains("com/acme/rogue/Gadget#boom"))
    }

    @Test
    fun `reconciles mw-jvm-enricher DeltaDocument and single-shot JSON formats`(
        @TempDir tmp: Path,
    ) {
        val jar = buildShowcaseJar(tmp.resolve("enricher-reconcile.jar"))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar), showcaseOptions())

        val deltaJson =
            """
            {
              "schema_version": 1,
              "node": "worker-1",
              "seq": 7,
              "policy_eligibility": false,
              "coverage_complete": false,
              "containers": [
                {
                  "cgroup_id": 42,
                  "jvm_label": "temurin-25",
                  "jvm_build_id": "abc",
                  "jvm_sha256": "def",
                  "observations": [
                    {
                      "class": "net",
                      "syscall": "connect",
                      "behavior_key": "net:tcp:db.internal:5432",
                      "net_proto": "tcp",
                      "net_addr": "db.internal",
                      "net_port": 5432,
                      "frames": [
                        { "frame_type": "hotspot", "function_name": "java.net.Socket.connect", "source_line": 751 },
                        { "frame_type": "hotspot", "function_name": "com.acme.db.PgDriver.openSocket", "source_line": 88 },
                        { "frame_type": "hotspot", "function_name": "com.acme.orders.OrderRepo.query", "source_line": 19 }
                      ]
                    },
                    {
                      "class": "fs",
                      "syscall": "openat",
                      "behavior_key": "fs:/etc/hosts",
                      "path": "/etc/hosts",
                      "open_flags": ["O_RDONLY"],
                      "frames": [
                        { "frame_type": "native", "function_name": "libc_openat", "error_frame": false },
                        { "frame_type": "hotspot", "function_name": "sun.net.dns.ResolverConfigurationImpl.load", "source_line": 120 }
                      ]
                    }
                  ]
                }
              ]
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, deltaJson)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)
        assertEquals(1, report.observations.count { it is ReconciledObservation.SharedAsyncWitness })
        assertEquals(1, report.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })
        assertEquals(0, report.outOfModelEscapes.size)
        assertEquals(1, report.primaryObservedCount)
        assertEquals(3, report.primaryTotalCount)
        assertTrue(report.primaryObservedCoveragePercent > 33.0 && report.primaryObservedCoveragePercent < 34.0)

        val singleShotJson =
            """
            {
              "observations": [
                {
                  "syscall": "openat",
                  "path": "/data/report.csv",
                  "open_flags": ["O_RDONLY"],
                  "frames": [
                    { "frame_type": "hotspot", "function_name": "java.nio.file.Files.readString", "source_line": 3384 },
                    { "frame_type": "hotspot", "function_name": "com.acme.orders.ReportController.load", "source_line": 42 }
                  ]
                }
              ]
            }
            """.trimIndent()
        val singleReport = SinkSiteReconciler.reconcileTraceJson(manifest, singleShotJson)
        assertEquals(1, singleReport.observations.count { it is ReconciledObservation.ScopedWitness })
        assertEquals(0, singleReport.outOfModelEscapes.size)
    }

    private fun buildShowcaseJar(outputJar: Path): Path =
        SyntheticSpringJarBuilder.buildFatJar(outputJar) {
            libClass("pg-driver.jar", "com/acme/db/PgDriver") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "openSocket", "()V") { code ->
                    code.aconst_null()
                    code.aconst_null()
                    code.invokevirtual(
                        ClassDesc.ofInternalName("java/net/Socket"),
                        "connect",
                        MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                    )
                    code.return_()
                }
            }
            appClass("com/acme/orders/OrderRepo") { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "query", "()V") { code ->
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/db/PgDriver"),
                        "openSocket",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.return_()
                }
            }
            appClass("com/acme/orders/ReportController") { cb ->
                val getAnn = SyntheticSpringJarBuilder.annotation("com/acme/test/Endpoint")
                SyntheticSpringJarBuilder.addVoidMethod(cb, "load", "()V", visibleAnnotations = listOf(getAnn)) { code ->
                    val bsm =
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.STATIC,
                            ClassDesc.ofInternalName("java/lang/invoke/LambdaMetafactory"),
                            "metafactory",
                            MethodTypeDesc.ofDescriptor(
                                "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;" +
                                    "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)" +
                                    "Ljava/lang/invoke/CallSite;",
                            ),
                        )
                    val target =
                        MethodHandleDesc.ofMethod(
                            DirectMethodHandleDesc.Kind.STATIC,
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        )
                    code.invokedynamic(
                        DynamicCallSiteDesc.of(
                            bsm,
                            "apply",
                            MethodTypeDesc.ofDescriptor("()Ljava/util/function/Function;"),
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/Object;)Ljava/lang/Object;"),
                            target,
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        ),
                    )
                    code.pop()
                    code.return_()
                }
            }
            appClass("com/acme/orders/BackupJob") { cb ->
                val schedAnn = SyntheticSpringJarBuilder.annotation("com/acme/test/Cron")
                SyntheticSpringJarBuilder.addVoidMethod(cb, "upload", "()V", visibleAnnotations = listOf(schedAnn)) { code ->
                    code.aconst_null()
                    code.aconst_null()
                    code.invokevirtual(
                        ClassDesc.ofInternalName("java/net/Socket"),
                        "connect",
                        MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                    )
                    code.return_()
                }
            }
            appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                    code.invokestatic(
                        ClassDesc.ofInternalName("com/acme/orders/OrderRepo"),
                        "query",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.new_(ClassDesc.ofInternalName("com/acme/orders/BackupJob"))
                    code.dup()
                    code.invokespecial(
                        ClassDesc.ofInternalName("com/acme/orders/BackupJob"),
                        "<init>",
                        MethodTypeDesc.ofDescriptor("()V"),
                    )
                    code.pop()
                    code.return_()
                }
            }
        }

    private fun showcaseOptions(): GeneratorOptions {
        val loadSig = MethodSignature("com/acme/orders/ReportController", "load", "()V")
        val uploadSig = MethodSignature("com/acme/orders/BackupJob", "upload", "()V")
        return GeneratorOptions(
            frameworkAdapters =
                listOf(
                    SyntheticSpringJarBuilder.testAdapter(
                        id = "showcase-adapter",
                        extractFn = { _, _ ->
                            FrameworkContribution(
                                entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                                phaseARootClasses = setOf("com/acme/orders/ReportController", "com/acme/orders/BackupJob"),
                                steadyStateRootMethods = setOf(loadSig, uploadSig),
                                scopedCandidates =
                                    listOf(
                                        ScopedEntrypointCandidate(
                                            loadSig.toString(),
                                            loadSig,
                                            io.mazewall.sbob.schema.TriggerType.WEB_ENDPOINT,
                                            null,
                                        ),
                                    ),
                                scheduledMethods = setOf(uploadSig),
                                discoveredEndpoints =
                                    listOf(
                                        DiscoveredHttpEndpoint(
                                            io.mazewall.sbob.schema.SbobPatternRenderer
                                                .formatHttpEndpoint(0, "/report"),
                                            listOf("GET"),
                                            loadSig,
                                        ),
                                    ),
                            )
                        },
                    ),
                ),
        )
    }

    @Test
    fun `parses connectEndpoint, computes steady-state coverage, and synthesizes non-governing admission draft`(
        @TempDir tmp: Path,
    ) {
        val jar = buildShowcaseJar(tmp.resolve("admission.jar"))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar), showcaseOptions())
        val profileJson =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "opens": ["/etc/app/secret.txt", "/etc/resolv.conf"],
                "fsWritePaths": [],
                "syscalls": ["openat", "connect"],
                "execs": [],
                "connects": ["10.0.0.9:5432"],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "connect",
                    "paths": [],
                    "connectEndpoint": "10.0.0.9:5432",
                    "stackTrace": [
                      {"className": "java.net.Socket", "methodName": "connect", "lineNumber": 650},
                      {"className": "com.acme.orders.BackupJob", "methodName": "upload", "lineNumber": 18}
                    ]
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/etc/resolv.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      {"className": "sun.net.dns.ResolverConfigurationImpl", "methodName": "loadConfig", "lineNumber": 1}
                    ]
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/etc/shadow"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      {"className": "com.evil.Injected", "methodName": "steal", "lineNumber": 9}
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, profileJson)
        assertEquals(1, report.outOfModelEscapes.size)
        assertTrue(report.steadyStatePrimaryTotalCount > 0)
        assertEquals(1, report.steadyStatePrimaryObservedCount)
        assertTrue(report.toText().contains("steadyStateCoverage: observed=1/${report.steadyStatePrimaryTotalCount}"))
        assertTrue(report.toJson().contains("\"steadyStatePrimaryObservedCount\": 1"))

        val draftYaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, "orders-admission-draft")
        assertTrue(draftYaml.contains("sbob/fragment-class: admission"), draftYaml)
        assertTrue(draftYaml.contains("policy-eligibility: \"false\""), draftYaml)
        assertFalse(draftYaml.contains("sbob/managed-by: User"), draftYaml)
        assertFalse(draftYaml.contains("/etc/shadow"), "OutOfModelEscape must never enter admission draft")
        assertFalse(draftYaml.contains("/etc/resolv.conf"), "JDK plumbing must never enter admission draft")

        val decoded = RuntimeProfileCodec.fromYaml(draftYaml)
        assertEquals("orders-admission-draft", decoded.metadata.name)
        assertEquals(1, decoded.spec.egress.size)
        assertEquals(
            "10.0.0.9",
            decoded.spec.egress
            .single()
            .ipAddress,
        )
        assertEquals(
            5432,
            decoded.spec.egress
            .single()
            .ports
            .single()
            .port,
        )
    }

    @Test
    fun `extracts bounded StaticLiteral hints for constant FS and network calls and round-trips through JSON`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("literals.jar")) {
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        // Files.readString(Path.of("/etc/app/defaults.conf"))
                        SyntheticSpringJarBuilder.ldcString(code, "/etc/app/defaults.conf")
                        code.iconst_0()
                        code.anewarray(ClassDesc.ofInternalName("java/lang/String"))
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Path"),
                            "of",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;[Ljava/lang/String;)Ljava/nio/file/Path;"),
                        )
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        )
                        code.pop()

                        // new FileInputStream("/var/data/a.txt")
                        code.new_(ClassDesc.ofInternalName("java/io/FileInputStream"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "/var/data/a.txt")
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/FileInputStream"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;)V"),
                        )
                        code.pop()

                        // new RandomAccessFile("/var/data/b.bin", "r")
                        code.new_(ClassDesc.ofInternalName("java/io/RandomAccessFile"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "/var/data/b.bin")
                        SyntheticSpringJarBuilder.ldcString(code, "r")
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/io/RandomAccessFile"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)V"),
                        )
                        code.pop()

                        // socket.connect(new InetSocketAddress("backup.internal", 8443), 100)
                        code.aconst_null()
                        code.new_(ClassDesc.ofInternalName("java/net/InetSocketAddress"))
                        code.dup()
                        SyntheticSpringJarBuilder.ldcString(code, "backup.internal")
                        code.sipush(8443)
                        code.invokespecial(
                            ClassDesc.ofInternalName("java/net/InetSocketAddress"),
                            "<init>",
                            MethodTypeDesc.ofDescriptor("(Ljava/lang/String;I)V"),
                        )
                        code.bipush(100)
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/net/Socket"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;I)V"),
                        )
                        code.return_()
                    }
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "dynamicRead", "(Ljava/nio/file/Path;)V") { code ->
                        code.aload(0)
                        code.invokestatic(
                            ClassDesc.ofInternalName("java/nio/file/Files"),
                            "readString",
                            MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
                        )
                        code.pop()
                        code.return_()
                    }
                }
            }
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))
        val byCallee = manifest.sinkSites.associateBy { it.sinkCallee }
        assertEquals(
            StaticHoleArgument.StaticLiteral("/etc/app/defaults.conf"),
            byCallee["java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;"]?.argumentHint,
        )
        assertEquals(
            StaticHoleArgument.StaticLiteral("/var/data/a.txt"),
            byCallee["java/io/FileInputStream#<init>(Ljava/lang/String;)V"]?.argumentHint,
        )
        assertEquals(
            StaticHoleArgument.StaticLiteral("/var/data/b.bin"),
            byCallee["java/io/RandomAccessFile#<init>(Ljava/lang/String;Ljava/lang/String;)V"]?.argumentHint,
        )
        assertEquals(
            StaticHoleArgument.StaticLiteral("backup.internal:8443"),
            byCallee["java/net/Socket#connect(Ljava/net/SocketAddress;I)V"]?.argumentHint,
        )
        assertTrue(manifest.toText().contains("literal=backup.internal:8443"))
        assertEquals(manifest, SinkSiteManifest.fromJson(manifest.toJson()))
    }

    @Test
    fun `prevents escape masking via enclosing boundary empty stacks internal JDK frames and unrecognized frames`() {
        val report = SinkSiteReconciler.reconcile(escapeMaskingManifest(), escapeMaskingObservations())
        assertEquals(6, report.outOfModelEscapes.size)
        val matchedIds =
            report.observations
                .filterIsInstance<ReconciledObservation.ScopedWitness>()
                .flatMap { it.sinkSiteIds } +
                report.observations
                    .filterIsInstance<ReconciledObservation.SharedAsyncWitness>()
                    .flatMap { it.sinkSiteIds }
        assertTrue("s-read-2" in matchedIds)
        assertTrue("s-read" in matchedIds)
        assertTrue("s-native" in matchedIds)
    }

    private fun escapeMaskingManifest(): SinkSiteManifest =
        SinkSiteManifest(
            jarName = "guard.jar",
            profileName = "guard",
            canonicalContentSha256 = "f".repeat(64),
            attributionRoots =
                listOf(
                    AttributionRoot(
                        id = "root:ctrl",
                        kind = AttributionRootKind.WEB_ENDPOINT,
                        method = "com/acme/Ctrl#handle()V",
                        reachableSinkSiteIds = listOf("s-boundary", "s-read", "s-read-2"),
                    ),
                ),
            sinkSites =
                listOf(
                    SinkSite(
                        id = "s-boundary",
                        tier = SinkSiteTier.LIBRARY_BOUNDARY,
                        callerMethod = "com/acme/Ctrl#handle()V",
                        sinkCallee = "com/acme/lib/Helper#entry()V",
                        bytecodeIndex = 2,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "jar:lib.jar",
                        phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        reachableFromRoots = listOf("root:ctrl"),
                    ),
                    SinkSite(
                        id = "s-read",
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/Ctrl#read()V",
                        sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                        bytecodeIndex = 4,
                        lineNumber = 40,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "application",
                        phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        reachableFromRoots = listOf("root:ctrl"),
                    ),
                    SinkSite(
                        id = "s-read-2",
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/Ctrl#read()V",
                        sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                        bytecodeIndex = 12,
                        lineNumber = 52,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "application",
                        phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        reachableFromRoots = listOf("root:ctrl"),
                    ),
                    SinkSite(
                        id = "s-native",
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/Ctrl#loadNative()V",
                        sinkCallee = "java/lang/System#load(Ljava/lang/String;)V",
                        bytecodeIndex = 8,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "application",
                        phase = SinkReachabilityWindow.PHASE_A_STARTUP_ONLY,
                        effects = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                    ),
                ),
        )

    private fun escapeMaskingObservations(): List<RuntimeObservation> =
        listOf(
            // Unmodeled library frame under Ctrl#handle must NOT be masked by s-boundary.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/shadow"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.nio.file.Files", "readString"),
                        RuntimeStackFrame("com.acme.evil.UnmodeledLib", "steal"),
                        RuntimeStackFrame("com.acme.Ctrl", "handle"),
                    ),
            ),
            // Empty stack must fail closed even though primary sites share FS_READ.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/secret"),
                stackTrace = emptyList(),
            ),
            // Lambda-only stack without non-JDK caller must fail closed.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/secret2"),
                stackTrace = listOf(RuntimeStackFrame("com.acme.Ctrl\$\$Lambda/0x00080001", "apply")),
            ),
            // Unrecognized sink frame on Ctrl#read must NOT fall back to s-read.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/secret3"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("com.acme.unknown.CustomSink", "open"),
                        RuntimeStackFrame("com.acme.Ctrl", "read"),
                    ),
            ),
            // Legitimate $$ class name must NOT collide with com/acme/Ctrl.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/etc/secret4"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.nio.file.Files", "readString"),
                        RuntimeStackFrame("com.acme.Ctrl\$\$Rogue", "read"),
                    ),
            ),
            // Internal JDK frame UnixNativeDispatcher#open0 reconciles to Files#readString.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/data/a.txt"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("sun.nio.fs.UnixNativeDispatcher", "open0"),
                        RuntimeStackFrame("com.acme.Ctrl", "read", bytecodeIndex = 12, lineNumber = 52),
                    ),
            ),
            // Lambda trampoline + java.lang.reflect dispatcher skip down to exact site narrowed by BCI/line.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/data/b.txt"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.nio.file.Files", "readString"),
                        RuntimeStackFrame(listOf("java", "lang", "reflect", "Method").joinToString("."), "invoke"),
                        RuntimeStackFrame("com.acme.Ctrl\$\$Lambda/0x00080002", "apply"),
                        RuntimeStackFrame("com.acme.Ctrl", "read", bytecodeIndex = 4, lineNumber = 40),
                    ),
            ),
            // openat(FS_READ) of .so under System#load reconciles to NATIVE_LIB_LOAD; O_WRONLY fails closed.
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/opt/app/libnative.so"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.lang.System", "load"),
                        RuntimeStackFrame("com.acme.Ctrl", "loadNative"),
                    ),
            ),
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                resources = listOf("/opt/app/libnative.so"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.lang.System", "load"),
                        RuntimeStackFrame("com.acme.Ctrl", "loadNative"),
                    ),
            ),
        )

    @Test
    fun `sanitizes ANSI and control chars in report toText and validates manifest fromJson and ProfileProjectionShared`() {
        val manifest =
            SinkSiteManifest(
                jarName = "evil\u001b[31m\r\n.jar",
                profileName = "evil",
                canonicalContentSha256 = "0".repeat(64),
                attributionRoots = emptyList(),
                sinkSites = emptyList(),
            )
        val report =
            SinkSiteReconciler.reconcile(
                manifest,
                listOf(
                    RuntimeObservation(
                        syscall = "execve\u001b]0;pwn\u0007",
                        effects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        resources = listOf("/bin/sh\r\nSPOOF"),
                        stackTrace = listOf(RuntimeStackFrame("com.acme.Evil\u001b[2J", "run")),
                    ),
                ),
            )
        val text = report.toText()
        assertFalse('\u001b' in text)
        assertFalse('\u0007' in text)
        assertFalse(text.contains("\r"))
        assertFalse(text.contains("\nSPOOF"))

        val validJson = manifest.toJson()
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
            SinkSiteManifest.fromJson(validJson.replace("\"0.1.0\"", "\"9.9.9\""))
        }
        val dupSiteJson =
            """
            {
              "schemaVersion": "0.1.0",
              "jarName": "a.jar",
              "profileName": "a",
              "canonicalContentSha256": "${"0".repeat(64)}",
              "sinkSites": [
                { "id": "dup", "tier": "APPLICATION", "callerMethod": "a#m()V", "sinkCallee": "b#n()V", "bytecodeIndex": 0, "originKind": "JDK_CATALOG", "originLabel": "x", "phase": "PHASE_B_AMBIENT", "effects": ["JVM_EFFECT_FS_READ"] },
                { "id": "dup", "tier": "APPLICATION", "callerMethod": "a#m()V", "sinkCallee": "b#n()V", "bytecodeIndex": 1, "originKind": "JDK_CATALOG", "originLabel": "x", "phase": "PHASE_B_AMBIENT", "effects": ["JVM_EFFECT_FS_READ"] }
              ]
            }
            """.trimIndent()
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
            SinkSiteManifest.fromJson(dupSiteJson)
        }
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException::class.java) {
            SinkSiteManifest.fromJson("""{"schemaVersion":"0.1.0","jarName":"a","profileName":"a","canonicalContentSha256":"0","sinkSites":{}}""")
        }

        // C4 & I33 ProfileProjectionShared checks
        org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
            ProfileProjectionShared.formatSortedLines(listOf("com/acme/A\ncom/evil/B"))
        }
        org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
            ProfileProjectionShared.formatProxyTuples(setOf(listOf("com/acme/A,com/evil/B")))
        }
        assertEquals(
            "com/acme/A,com/acme/B\n",
            ProfileProjectionShared.formatProxyTuples(
                setOf(listOf("com/acme/B", "com/acme/A"), listOf("com/acme/A", "com/acme/B")),
            ),
        )
        assertEquals(
            "my-app",
            ProfileProjectionShared.sanitizeProfileName("MY__APP.JAR", "fallback"),
        )
        val noMainBase =
            ProfileProjectionShared.buildBaseProfile(
                ProfileProjectionShared.BaseProfileRequest(
                    jarName = "MY__APP.JAR",
                    canonicalContentSha256 = "0".repeat(64),
                    options = GeneratorOptions(packagingLayout = io.mazewall.sbob.schema.PackagingLayout.CLASSPATH_DIR),
                    provenance = "test",
                    waiverCount = 0,
                    jvmProfileSha256 = "0".repeat(64),
                    defaultProfileName = "fallback",
                    launcherMainClass = null,
                    ioUringAbsent = true,
                ),
            )
        assertTrue(noMainBase.spec.execs.isEmpty(), "Must not emit wide-open wildcard execs when launcherMainClass is null")
        org.junit.jupiter.api.Assertions.assertThrows(io.mazewall.sbob.schema.SbobFailureException::class.java) {
            ProfileProjectionShared.buildBaseProfile(
                ProfileProjectionShared.BaseProfileRequest(
                    jarName = "app.jar",
                    canonicalContentSha256 = "0".repeat(64),
                    options = GeneratorOptions(profileName = "   "),
                    provenance = "test",
                    waiverCount = 0,
                    jvmProfileSha256 = "0".repeat(64),
                    defaultProfileName = "fallback",
                    ioUringAbsent = true,
                ),
            )
        }
    }

    @Test
    fun `includes LIBRARY_BOUNDARY inside AttributionRoot reachability and witness map`(
        @TempDir tmp: Path,
    ) {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve("boundary-root.jar")) {
                libClass("pg-driver.jar", "com/acme/db/PgDriver") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "openSocket", "()V") { code ->
                        code.aconst_null()
                        code.aconst_null()
                        code.invokevirtual(
                            ClassDesc.ofInternalName("java/net/Socket"),
                            "connect",
                            MethodTypeDesc.ofDescriptor("(Ljava/net/SocketAddress;)V"),
                        )
                        code.return_()
                    }
                }
                appClass("com/acme/orders/BoundaryController") { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "handle", "()V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/db/PgDriver"),
                            "openSocket",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
                appClass(SyntheticSpringJarBuilder.DEFAULT_START_CLASS) { cb ->
                    SyntheticSpringJarBuilder.addVoidMethod(cb, "main", "([Ljava/lang/String;)V") { code ->
                        code.invokestatic(
                            ClassDesc.ofInternalName("com/acme/orders/BoundaryController"),
                            "handle",
                            MethodTypeDesc.ofDescriptor("()V"),
                        )
                        code.return_()
                    }
                }
            }
        val handleSig = MethodSignature("com/acme/orders/BoundaryController", "handle", "()V")
        val opts =
            GeneratorOptions(
                frameworkAdapters =
                    listOf(
                        SyntheticSpringJarBuilder.testAdapter(
                            id = "boundary-adapter",
                            extractFn = { _, _ ->
                                FrameworkContribution(
                                    entryClassInternal = SyntheticSpringJarBuilder.DEFAULT_START_CLASS,
                                    phaseARootClasses = setOf("com/acme/orders/BoundaryController"),
                                    steadyStateRootMethods = setOf(handleSig),
                                    scopedCandidates =
                                        listOf(
                                            ScopedEntrypointCandidate(
                                                "boundary-root",
                                                handleSig,
                                                io.mazewall.sbob.schema.TriggerType.WEB_ENDPOINT,
                                                null,
                                            ),
                                        ),
                                )
                            },
                        ),
                    ),
            )
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar), opts)
        val boundarySite = manifest.sinkSites.single { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
        val root = manifest.attributionRoots.single { it.id == "boundary-root" }
        assertTrue(boundarySite.id in root.reachableSinkSiteIds)
        assertTrue(root.witnessesBySinkSiteId.containsKey(boundarySite.id))
    }

    @Test
    fun `disambiguates overloaded caller and sink descriptors from ProfileDocument v1 JSON`() {
        val manifest =
            SinkSiteManifest(
                jarName = "overload-desc.jar",
                profileName = "overload-desc",
                canonicalContentSha256 = "a".repeat(64),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-str",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/Overload#load(Ljava/lang/String;)V",
                            reachableSinkSiteIds = listOf("s-str"),
                        ),
                        AttributionRoot(
                            id = "r-int",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/Overload#load(I)V",
                            reachableSinkSiteIds = listOf("s-int"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-str",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/Overload#load(Ljava/lang/String;)V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-str"),
                        ),
                        SinkSite(
                            id = "s-int",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/Overload#load(I)V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;",
                            bytecodeIndex = 8,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-int"),
                        ),
                    ),
            )

        val exactDoc =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/by-int.txt"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      {
                        "className": "java.nio.file.Files",
                        "methodName": "readString",
                        "descriptor": "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;"
                      },
                      {
                        "className": "com.acme.Overload",
                        "methodName": "load",
                        "descriptor": "(I)V"
                      }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false, "warnings": [] } }
            }
            """.trimIndent()
        val exactReport = SinkSiteReconciler.reconcileProfileDocument(manifest, exactDoc)
        val exactWitness = exactReport.observations.single() as ReconciledObservation.ScopedWitness
        assertEquals(listOf("s-int"), exactWitness.sinkSiteIds)
        assertEquals("r-int", exactWitness.rootId)
        assertTrue(exactReport.outOfModelEscapes.isEmpty())

        // Wrong descriptor for an existing owner#name must fail closed as OutOfModelEscape
        val mismatchedDescDoc = exactDoc.replace("(I)V", "(Z)V")
        val mismatchedReport = SinkSiteReconciler.reconcileProfileDocument(manifest, mismatchedDescDoc)
        assertEquals(1, mismatchedReport.outOfModelEscapes.size)
        assertEquals(0, mismatchedReport.primaryObservedCount)

        // Omitting descriptor preserves backward-compatible owner#name fallback
        val legacyDoc =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/legacy.txt"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString" },
                      { "className": "com.acme.Overload", "methodName": "load" }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false, "warnings": [] } }
            }
            """.trimIndent()
        val legacyReport = SinkSiteReconciler.reconcileProfileDocument(manifest, legacyDoc)
        assertTrue(legacyReport.outOfModelEscapes.isEmpty())
        assertEquals(2, legacyReport.primaryObservedCount)
    }

    @Test
    fun `surfaces trace health warnings and blocks MODE_B_LIVE_CANDIDATE recommendation`() {
        val manifest =
            SinkSiteManifest(
                jarName = "health.jar",
                profileName = "health",
                canonicalContentSha256 = "b".repeat(64),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-load",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/HealthApp#read()V",
                            reachableSinkSiteIds = listOf("s-read"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-read",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/HealthApp#read()V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-load"),
                        ),
                    ),
            )

        fun docWithWarnings(warnings: List<String>): String {
            val warningsJson = warnings.joinToString(",") { "\"$it\"" }
            return """
                {
                  "formatVersion": 1,
                  "behavior": {
                    "stackProfile": [
                      {
                        "syscall": "openat",
                        "paths": ["/data/ok.txt"],
                        "openFlagsEvidenceValue": 0,
                        "stackTrace": [
                          {
                            "className": "java.nio.file.Files",
                            "methodName": "readString",
                            "descriptor": "(Ljava/nio/file/Path;)Ljava/lang/String;"
                          },
                          {
                            "className": "com.acme.HealthApp",
                            "methodName": "read",
                            "descriptor": "()V"
                          }
                        ]
                      }
                    ]
                  },
                  "coverage": { "integrity": { "complete": false, "warnings": [$warningsJson] } }
                }
                """.trimIndent()
        }

        // Healthy run (torn_or_unavailable:0) produces MODE_B_LIVE_CANDIDATE
        val cleanReport =
            SinkSiteReconciler.reconcileProfileDocument(
                manifest,
                docWithWarnings(listOf("stack_origin_counts=captured:3,torn_or_unavailable:0")),
            )
        assertTrue(cleanReport.traceHealthWarnings.isEmpty())
        assertEquals(
            EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE,
            cleanReport.enforcementAdvice.single().target,
        )

        // Each unhealthy trace warning blocks MODE_B_LIVE_CANDIDATE and surfaces in text/JSON
        val unhealthyWarnings =
            listOf(
                "stack_slot_saturation=slot_overflows:1,dict_entry_overflows:0,dict_string_overflows:0,truncated_frames:0",
                "stack_origin_counts=captured:3,torn_or_unavailable:2",
                "JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable",
            )
        for (warning in unhealthyWarnings) {
            val report = SinkSiteReconciler.reconcileProfileDocument(manifest, docWithWarnings(listOf(warning)))
            assertEquals(listOf(warning), report.traceHealthWarnings)
            assertEquals(
                EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY,
                report.enforcementAdvice.single().target,
                "Expected unhealthy warning '$warning' to block MODE_B_LIVE_CANDIDATE",
            )
            assertTrue(report.toText().contains(warning))
            assertTrue(report.toJson().contains("traceHealthWarnings"))
            assertTrue(report.toJson().contains(warning))
        }
    }
}
