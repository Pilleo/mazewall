package io.mazewall.sbob.core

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
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))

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
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))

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

        // 2 primary sites observed (ReportController#load + OrderRepo->PgDriver boundary), 1 unexercised (BackupJob#upload)
        assertEquals(3, report.primaryTotalCount)
        assertEquals(2, report.primaryObservedCount)
        assertEquals(1, report.primaryUnexercisedCount)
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
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))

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
                val getAnn = SyntheticSpringJarBuilder.annotation("org/springframework/web/bind/annotation/GetMapping")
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
                val schedAnn = SyntheticSpringJarBuilder.annotation("org/springframework/scheduling/annotation/Scheduled")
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

    @Test
    fun `parses connectEndpoint, computes steady-state coverage, and synthesizes non-governing admission draft`(
        @TempDir tmp: Path,
    ) {
        val jar = buildShowcaseJar(tmp.resolve("admission.jar"))
        val manifest = SbobGenerator.sinkSites(FatJarUniverse.open(jar))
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
}
