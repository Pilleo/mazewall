package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// @ref: docs/architecture/proposal-sbob-static-generator.md

class MultiFormatReconcileParityTest {
    @Test
    fun `all four trace formats produce identical bindings advice and admission draft yaml`() {
        val manifest = parityManifest()

        val profileDocJson =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "fsWritePaths": ["/tmp/work/out.tmp"],
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/app/config/service.conf"],
                    "openFlagsEvidenceValue": 524288,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString" },
                      { "className": "com.acme.parity.ParityApp", "methodName": "readConfig" }
                    ]
                  },
                  {
                    "syscall": "openat",
                    "paths": ["/tmp/work/out.tmp"],
                    "openFlagsEvidenceValue": 524865,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "writeString" },
                      { "className": "com.acme.parity.ParityApp", "methodName": "writeTempFile" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val deltaJson =
            """
            {
              "schema_version": 1,
              "node": "node-1",
              "seq": 1,
              "window_start_ns": 100,
              "window_end_ns": 200,
              "policy_eligibility": false,
              "coverage_complete": false,
              "containers": [
                {
                  "container_id": "cid-parity",
                  "cgroup_id": 7,
                  "jvm_label": "temurin-25",
                  "jvm_build_id": "b",
                  "jvm_sha256": "s",
                  "quality_counts": { "resolved": 2 },
                  "observations": [
                    {
                      "class": "open",
                      "syscall": "openat",
                      "path": "/app/config/service.conf",
                      "open_flags": ["O_CLOEXEC", "O_RDONLY"],
                      "frames": [
                        { "frame_type": "native", "function_name": "libc.so.6+0x114a30" },
                        { "frame_type": "jvm", "function_name": "java.lang.String java.nio.file.Files.readString(java.nio.file.Path)" },
                        { "frame_type": "jvm", "function_name": "java.lang.String com.acme.parity.ParityApp.readConfig(java.nio.file.Path)" }
                      ]
                    },
                    {
                      "class": "open",
                      "syscall": "openat",
                      "path": "/tmp/work/out.tmp",
                      "open_flags": ["O_CLOEXEC", "O_WRONLY", "O_CREAT"],
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.writeString(java.nio.file.Path, java.lang.CharSequence)" },
                        { "frame_type": "jvm", "function_name": "void com.acme.parity.ParityApp.writeTempFile(java.nio.file.Path)" }
                      ]
                    }
                  ]
                }
              ]
            }
            """.trimIndent()

        val kubescapeEnrichmentJson =
            """
            {
              "schema_version": 1,
              "policy_eligibility": false,
              "coverage_complete": false,
              "processed_delta_files": ["d1.json"],
              "workloads": [
                {
                  "partition_key": "default/parity/app",
                  "identity": { "namespace": "default", "workload_name": "parity", "container_name": "app" },
                  "pod_uid": "pod-1",
                  "container_id": "cid-parity",
                  "cgroup_id": 7,
                  "jvm_label": "temurin-25",
                  "jvm_build_id": "b",
                  "jvm_sha256": "s",
                  "quality_counts": { "resolved": 2 },
                  "matched_observations": [
                    {
                      "kubescape_section": "opens",
                      "kubescape_target": "/app/config/service.conf",
                      "observation": {
                        "class": "open",
                        "syscall": "openat",
                        "path": "/app/config/service.conf",
                        "open_flags": ["O_CLOEXEC", "O_RDONLY"],
                        "frames": [
                          { "frame_type": "jvm", "function_name": "java.lang.String java.nio.file.Files.readString(java.nio.file.Path)" },
                          { "frame_type": "jvm", "function_name": "java.lang.String com.acme.parity.ParityApp.readConfig(java.nio.file.Path)" }
                        ]
                      }
                    }
                  ],
                  "unmatched_observations": [
                    {
                      "class": "open",
                      "syscall": "openat",
                      "path": "/tmp/work/out.tmp",
                      "open_flags": ["O_CLOEXEC", "O_WRONLY", "O_CREAT"],
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.writeString(java.nio.file.Path, java.lang.CharSequence)" },
                        { "frame_type": "jvm", "function_name": "void com.acme.parity.ParityApp.writeTempFile(java.nio.file.Path)" }
                      ]
                    }
                  ]
                }
              ]
            }
            """.trimIndent()

        val igEnricherNdjson =
            """
            {"schema":"mw-ig-event.v1","container_name":"app","syscall":"openat","open_flags":["O_CLOEXEC","O_RDONLY"],"path":"/app/config/service.conf","frames":[{"frame_type":"native","function_name":"libc.so.6+0x1234"},{"frame_type":"jvm","function_name":"java.nio.file.Files.readString"},{"frame_type":"jvm","function_name":"com.acme.parity.ParityApp.readConfig"}]}
            {"schema":"mw-ig-event.v1","container_name":"app","syscall":"openat","open_flags":524865,"path":"/tmp/work/out.tmp","ustack":["libnio.so+0x9f","java.nio.file.Files.writeString","com.acme.parity.ParityApp.writeTempFile"]}
            """.trimIndent()

        val reportProfile = SinkSiteReconciler.reconcileTraceJson(manifest, profileDocJson)
        val reportDelta = SinkSiteReconciler.reconcileTraceJson(manifest, deltaJson)
        val reportKubescape = SinkSiteReconciler.reconcileTraceJson(manifest, kubescapeEnrichmentJson)
        val reportIg = SinkSiteReconciler.reconcileTraceJson(manifest, igEnricherNdjson)

        val expectedBindings = reportProfile.siteBindings
        assertEquals(expectedBindings, reportDelta.siteBindings)
        assertEquals(expectedBindings, reportKubescape.siteBindings)
        assertEquals(expectedBindings, reportIg.siteBindings)

        val expectedAdvice = reportProfile.enforcementAdvice
        assertEquals(expectedAdvice, reportDelta.enforcementAdvice)
        assertEquals(expectedAdvice, reportKubescape.enforcementAdvice)
        assertEquals(expectedAdvice, reportIg.enforcementAdvice)

        val expectedYaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(reportProfile, "parity-draft")
        assertEquals(expectedYaml, SinkSiteReconciler.synthesizeAdmissionDraftYaml(reportDelta, "parity-draft"))
        assertEquals(expectedYaml, SinkSiteReconciler.synthesizeAdmissionDraftYaml(reportKubescape, "parity-draft"))
        assertEquals(expectedYaml, SinkSiteReconciler.synthesizeAdmissionDraftYaml(reportIg, "parity-draft"))
    }

    @Test
    fun `parses standard ig -o json array with k8s containerName fname flags and ustack`() {
        val manifest = parityManifest()
        val igArray =
            """
            [
              {
                "k8s": { "containerName": "app" },
                "syscall": "openat",
                "fname": "/app/config/service.conf",
                "flagsRaw": 524288,
                "ustack": ["libc.so.6+0x42", "[unknown]", "java.nio.file.Files.readString", "com.acme.parity.ParityApp.readConfig"]
              },
              {
                "runtime": { "containerName": "sidecar" },
                "syscall": "openat",
                "filename": "/etc/ignored.conf",
                "flags": ["O_RDONLY"],
                "ustack": "com.acme.other.Sidecar.load"
              }
            ]
            """.trimIndent()

        val ambiguous = assertThrows(SbobFailureException::class.java) {
            SinkSiteReconciler.parseIgStackEventsJson(igArray)
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ambiguous.exitCode)

        val missing = assertThrows(SbobFailureException::class.java) {
            SinkSiteReconciler.parseIgStackEventsJson(igArray, containerName = "does-not-exist")
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, missing.exitCode)

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, igArray, containerName = "app")
        assertEquals(1, report.primaryObservedCount)
        assertTrue(report.outOfModelEscapes.isEmpty(), "Unexpected escapes: ${report.outOfModelEscapes}")
        val readObs = checkNotNull(report.siteBindings.first { it.siteId == "s-read" }.valueState as ObservedValueState.Observed)
        assertEquals(listOf("/app/config/service.conf"), readObs.values)
    }

    @Test
    fun `fails closed on blank malformed empty and unrecognized trace schemas`() {
        val invalidPayloads =
            listOf(
                "",
                "   \n\t ",
                "not-json",
                "{broken json",
                "[]",
                "{}",
                """{"unknown_field": true}""",
                """[{"foo": "bar"}]""",
            )
        for (payload in invalidPayloads) {
            val ex = assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson(payload)
            }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode, "Expected ERR_INVALID_CONFIGURATION for: $payload")
        }
    }

    @Test
    fun `enforces container selector across DeltaDocument and Kubescape EnrichmentDocument`() {
        val multiDelta =
            """
            {
              "schema_version": 1,
              "containers": [
                { "container_id": "cid-a", "cgroup_id": 1, "observations": [] },
                { "container_id": "cid-b", "cgroup_id": 2, "observations": [] }
              ]
            }
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson(multiDelta)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson(multiDelta, containerName = "cid-missing")
            }.exitCode,
        )
        assertTrue(SinkSiteReconciler.parseRuntimeTraceJson(multiDelta, containerName = "cid-a").isEmpty())

        val multiKubescape =
            """
            {
              "schema_version": 1,
              "workloads": [
                {
                  "partition_key": "ns/w1/api",
                  "identity": { "container_name": "api" },
                  "matched_observations": [],
                  "unmatched_observations": [
                    { "syscall": "openat", "path": "/etc/a.conf", "open_flags": ["O_RDONLY"], "frames": [] }
                  ]
                },
                {
                  "partition_key": "ns/w2/worker",
                  "identity": { "container_name": "worker" },
                  "matched_observations": [],
                  "unmatched_observations": []
                }
              ]
            }
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeEnrichmentJson(multiKubescape)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeEnrichmentJson(multiKubescape, containerName = "unknown")
            }.exitCode,
        )
        val apiObs = SinkSiteReconciler.parseKubescapeEnrichmentJson(multiKubescape, containerName = "api")
        assertEquals(1, apiObs.size)
        assertEquals(listOf("/etc/a.conf"), apiObs.single().resources)
        val fallbackObs = SinkSiteReconciler.parseKubescapeEnrichmentJson(multiKubescape, containerName = "ns/w1/api")
        assertEquals(1, fallbackObs.size)
    }

    @Test
    fun `parses real live mw-ig-enricher NDJSON excerpt filtering native and raw frames`() {
        val liveNdjson =
            """
            {"schema":"mw-ig-event.v1","container_name":"mw-ig-sbob-e2e-424136","syscall":"openat","open_flags":["O_CREAT","O_TRUNC","O_WRONLY"],"path":"/tmp/mw-probe-23.txt","frames":["0x7fba7f082802","0x7fba7f0fd9e7","0x7fba7c03598c"]}
            {"schema":"mw-ig-event.v1","container_name":"mw-ig-sbob-e2e-424136","syscall":"openat","open_flags":["O_CREAT","O_TRUNC","O_WRONLY"],"path":"/tmp/mw-probe-24.txt","frames":["libc.so.6+0xac801","libc.so.6+0xa039b","libnio.so+0xe98b","int sun.nio.fs.UnixNativeDispatcher.open0(long, int, int)","java.nio.file.Path java.nio.file.Files.writeString(java.nio.file.Path, java.lang.CharSequence, java.nio.file.OpenOption[])","void Probe.main(java.lang.String[])","StubRoutines (initialstubs)","libjvm.so+0xa3007f"]}
            {"schema":"mw-ig-event.v1","container_name":"mw-ig-sbob-e2e-424136","syscall":"openat","open_flags":["O_RDONLY"],"path":"/tmp/mw-probe-24.txt","frames":["libc.so.6+0xac801","int sun.nio.fs.UnixNativeDispatcher.open0(long, int, int)","java.lang.String java.nio.file.Files.readString(java.nio.file.Path)","void Probe.main(java.lang.String[])","StubRoutines (initialstubs)"]}
            {"schema":"mw-ig-event.v1","container_name":"mw-ig-sbob-e2e-424136","syscall":"unlink","path":"/tmp/mw-probe-24.txt","frames":["libc.so.6+0x128aca","libnio.so+0xf9f3","void sun.nio.fs.UnixNativeDispatcher.unlink0(long)","boolean java.nio.file.Files.deleteIfExists(java.nio.file.Path)","void Probe.main(java.lang.String[])","StubRoutines (initialstubs)"]}
            """.trimIndent()
        val parsed = SinkSiteReconciler.parseRuntimeTraceJson(liveNdjson, containerName = "mw-ig-sbob-e2e-424136")
        assertEquals(4, parsed.size)
        assertTrue(parsed[0].stackTrace.isEmpty(), "Raw hex addresses must be filtered out")

        val writeObs = parsed[1]
        assertEquals("openat", writeObs.syscall)
        assertEquals(listOf("/tmp/mw-probe-24.txt"), writeObs.resources)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), writeObs.effects)
        assertEquals(
            listOf("sun.nio.fs.UnixNativeDispatcher#open0", "java.nio.file.Files#writeString", "Probe#main"),
            writeObs.stackTrace.map { "${it.className}#${it.methodName}" },
        )

        val readObs = parsed[2]
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), readObs.effects)
        assertTrue(readObs.stackTrace.any { it.className == "Probe" && it.methodName == "main" })

        val unlinkObs = parsed[3]
        assertEquals("unlink", unlinkObs.syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE), unlinkObs.effects)
        assertTrue(unlinkObs.stackTrace.any { it.className == "java.nio.file.Files" && it.methodName == "deleteIfExists" })
    }

    private fun parityManifest(): SinkSiteManifest =
        SinkSiteManifest(
            jarName = "parity-app.jar",
            profileName = "parity-app",
            canonicalContentSha256 = "b".repeat(64),
            sinkSites =
                listOf(
                    SinkSite(
                        id = "s-read",
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/parity/ParityApp#readConfig(Ljava/nio/file/Path;)Ljava/lang/String;",
                        sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                        bytecodeIndex = 1,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "test",
                        phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        reachableFromRoots = listOf("root-read"),
                        witnessChain = listOf("readConfig", "readString"),
                    ),
                    SinkSite(
                        id = "s-write",
                        tier = SinkSiteTier.APPLICATION,
                        callerMethod = "com/acme/parity/ParityApp#writeTempFile(Ljava/nio/file/Path;)V",
                        sinkCallee = "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                        bytecodeIndex = 2,
                        originKind = SinkOriginKind.JDK_CATALOG,
                        originLabel = "test",
                        phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        reachableFromRoots = listOf("root-write"),
                        witnessChain = listOf("writeTempFile", "writeString"),
                    ),
                ),
            attributionRoots =
                listOf(
                    AttributionRoot(
                        id = "root-read",
                        method = "com/acme/parity/ParityApp#readConfig(Ljava/nio/file/Path;)Ljava/lang/String;",
                        kind = AttributionRootKind.WEB_ENDPOINT,
                        reachableSinkSiteIds = listOf("s-read"),
                    ),
                    AttributionRoot(
                        id = "root-write",
                        method = "com/acme/parity/ParityApp#writeTempFile(Ljava/nio/file/Path;)V",
                        kind = AttributionRootKind.WEB_ENDPOINT,
                        reachableSinkSiteIds = listOf("s-write"),
                    ),
                ),
        )
}
