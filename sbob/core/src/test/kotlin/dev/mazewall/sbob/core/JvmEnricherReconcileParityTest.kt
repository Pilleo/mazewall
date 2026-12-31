package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

// @ref: docs/architecture/proposal-sbob-static-generator.md

class JvmEnricherReconcileParityTest {
    @Test
    fun `parses single-shot mw-jvm-enricher JSON with bitmask open_flags, native frames, demangled HotSpot names, and fs mutations`() {
        val manifest = testManifest()
        val singleShotJson =
            """
            {
              "schema_version": 1,
              "policy_eligibility": false,
              "coverage_complete": false,
              "observations": [
                {
                  "syscall": "openat",
                  "open_flags": 524288,
                  "path": "/app/config/service.conf",
                  "frames": [
                    { "frame_type": "native", "function_name": "libc.so.6+0x114a30" },
                    { "frame_type": "jvm", "function_name": "java.lang.String java.nio.file.Files.readString(java.nio.file.Path)" },
                    { "frame_type": "jvm", "function_name": "java.lang.String com.acme.e2e.E2eProbeApp.readConfig(java.nio.file.Path)" }
                  ]
                },
                {
                  "syscall": "openat",
                  "open_flags": 524865,
                  "path": "/tmp/work/out.tmp",
                  "frames": [
                    { "frame_type": "native", "function_name": "libnio.so+0x9f10" },
                    { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.writeString(java.nio.file.Path, java.lang.CharSequence, java.nio.file.OpenOption[])" },
                    { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.writeTempFile(java.nio.file.Path)" }
                  ]
                },
                {
                  "syscall": "mkdir",
                  "path": "/tmp/work/dir",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.createDirectory(java.nio.file.Path, java.nio.file.attribute.FileAttribute[])" },
                    { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.createWorkDir(java.nio.file.Path)" }
                  ]
                },
                {
                  "syscall": "rename",
                  "path": "/tmp/work/out.tmp",
                  "new_path": "/tmp/work/renamed.tmp",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.move(java.nio.file.Path, java.nio.file.Path, java.nio.file.CopyOption[])" },
                    { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.moveTempFile(java.nio.file.Path, java.nio.file.Path)" }
                  ]
                },
                {
                  "syscall": "unlink",
                  "path": "/tmp/work/renamed.tmp",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void java.nio.file.Files.delete(java.nio.file.Path)" },
                    { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.deleteTempFile(java.nio.file.Path)" }
                  ]
                },
                {
                  "syscall": "openat",
                  "open_flags": 0,
                  "path": "/etc/ld.so.cache",
                  "frames": [
                    { "frame_type": "native", "function_name": "ld-linux-x86-64.so.2+0x1234" }
                  ]
                },
                {
                  "syscall": "openat",
                  "open_flags": 0,
                  "path": "/proc/<num>/status",
                  "frames": [
                    { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.readConfig(java.nio.file.Path)" }
                  ]
                }
              ]
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, singleShotJson)
        assertFalse(report.policyEligibility)
        assertFalse(report.governing)
        // Native-only /etc/ld.so.cache has no Java frame and now fails closed per C20/C21.
        assertEquals(1, report.outOfModelEscapes.size)
        assertEquals(listOf("/etc/ld.so.cache"), report.outOfModelEscapes.single().resources)
        assertEquals(0, report.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })

        val bindings = report.siteBindings.associateBy { it.siteId }
        val readObs = checkNotNull(bindings["s-read"]).valueState as ObservedValueState.Observed
        assertEquals(listOf("/app/config/service.conf", "/proc/<num>/status"), readObs.values)
        val writeObs = checkNotNull(bindings["s-write"]).valueState as ObservedValueState.Observed
        assertEquals(listOf("/tmp/work/out.tmp"), writeObs.values)
        val renameObs = checkNotNull(bindings["s-move"]).valueState as ObservedValueState.Observed
        assertEquals(listOf("/tmp/work/out.tmp", "/tmp/work/renamed.tmp"), renameObs.values)
        val draftYaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, "enricher-parity-draft")
        assertTrue(draftYaml.contains("policy-eligibility: \"false\""))
    }

    @Test
    fun `parses DeltaDocument JSON with string-array open_flags and class=fs observations`() {
        val manifest = testManifest()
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
                  "container_id": "cid-1",
                  "cgroup_id": 42,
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
                        { "frame_type": "jvm", "function_name": "java.lang.String java.nio.file.Files.readString(java.nio.file.Path)" },
                        { "frame_type": "jvm", "function_name": "java.lang.String com.acme.e2e.E2eProbeApp.readConfig(java.nio.file.Path)" }
                      ]
                    },
                    {
                      "class": "fs",
                      "syscall": "rename",
                      "path": "/tmp/work/a.tmp",
                      "new_path": "/tmp/work/b.tmp",
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.nio.file.Path java.nio.file.Files.move(java.nio.file.Path, java.nio.file.Path, java.nio.file.CopyOption[])" },
                        { "frame_type": "jvm", "function_name": "void com.acme.e2e.E2eProbeApp.moveTempFile(java.nio.file.Path, java.nio.file.Path)" }
                      ]
                    }
                  ]
                }
              ]
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, deltaJson)
        assertTrue(report.outOfModelEscapes.isEmpty(), "Unexpected escapes: ${report.outOfModelEscapes}")
        assertEquals(2, report.primaryObservedCount)
        assertEquals(
            EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE,
            report.enforcementAdvice.single { it.siteId == "s-read" }.target,
        )
        assertEquals(
            EnforcementTargetRecommendation.PORTAL_ISOLATION_REQUIRED,
            report.enforcementAdvice.single { it.siteId == "s-move" }.target,
        )

        val sensitiveProcReport =
            SinkSiteReconciler.reconcile(
                manifest,
                listOf(
                    RuntimeObservation(
                        syscall = "openat",
                        effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                        resources = listOf("/proc/1/environ"),
                        stackTrace = listOf(RuntimeStackFrame("com.acme.Rogue", "dumpEnv")),
                    ),
                    RuntimeObservation(
                        syscall = "openat",
                        effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                        resources = listOf("/proc/<num>/cmdline"),
                        stackTrace = listOf(RuntimeStackFrame("com.acme.Rogue", "dumpCmdline")),
                    ),
                ),
            )
        assertEquals(2, sensitiveProcReport.outOfModelEscapes.size)
        assertEquals(0, sensitiveProcReport.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })
    }

    @Test
    fun `accepts normalized lambda and proxy frames falls back on blank net_proto and empty frames and preserves unix and ported addresses`() {
        val json =
            """
            {
              "observations": [
                {
                  "syscall": "connect",
                  "net_proto": "  ",
                  "proto": "udp",
                  "net_addr": "127.0.0.1:8080",
                  "net_port": 8080,
                  "frames": [],
                  "ustack": [
                    "com.acme.App${'$'}${'$'}Lambda/<hex>.apply",
                    "jdk.proxy.<Proxy>.invoke"
                  ]
                },
                {
                  "syscall": "connect",
                  "net_proto": "unix",
                  "net_addr": "unix:/tmp/app.sock",
                  "net_port": 0,
                  "frames": []
                },
                {
                  "syscall": "execve",
                  "exec_args": ["/usr/bin/env", "FOO=bar", "id"],
                  "frames": []
                }
              ]
            }
            """.trimIndent()
        val obs = SinkSiteReconciler.parseJvmEnricherJson(json)
        assertEquals(3, obs.size)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), obs[0].effects)
        assertEquals(listOf("127.0.0.1:8080"), obs[0].resources)
        assertEquals(2, obs[0].stackTrace.size)
        assertEquals("com.acme.App\$\$Lambda/<hex>", obs[0].stackTrace[0].className)
        assertEquals("jdk.proxy.<Proxy>", obs[0].stackTrace[1].className)
        assertEquals(listOf("unix:/tmp/app.sock"), obs[1].resources)
        assertEquals(listOf("/usr/bin/env"), obs[2].resources)
    }

    @Test
    fun `rejects multi-container pod_uid collision and multi-workload container_name collision`() {
        val samePodDelta =
            """
            {
              "schema_version": 1,
              "containers": [
                { "pod_uid": "pod-shared", "cgroup_id": 11, "observations": [] },
                { "pod_uid": "pod-shared", "cgroup_id": 22, "observations": [] }
              ]
            }
            """.trimIndent()
        val podCollision =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                SinkSiteReconciler.parseJvmEnricherJson(samePodDelta)
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, podCollision.exitCode)
        assertTrue(SinkSiteReconciler.parseJvmEnricherJson(samePodDelta, containerName = "11").isEmpty())

        val sameNameWorkloads =
            """
            {
              "workloads": [
                { "partition_key": "ns1/api/app", "identity": { "container_name": "app" }, "matched_observations": [], "unmatched_observations": [] },
                { "partition_key": "ns2/worker/app", "identity": { "container_name": "app" }, "matched_observations": [], "unmatched_observations": [] }
              ]
            }
            """.trimIndent()
        val workloadCollision =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeEnrichmentJson(sameNameWorkloads)
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, workloadCollision.exitCode)
        val namedCollision =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeEnrichmentJson(sameNameWorkloads, containerName = "app")
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, namedCollision.exitCode)
        assertTrue(SinkSiteReconciler.parseKubescapeEnrichmentJson(sameNameWorkloads, containerName = "ns1/api/app").isEmpty())
    }

    private fun testManifest(): SinkSiteManifest =
        SinkSiteManifest(
            jarName = "e2e-probe.jar",
            profileName = "e2e-probe",
            canonicalContentSha256 = "a".repeat(64),
            sinkSites =
                listOf(
                    site(
                        "s-read",
                        "com/acme/e2e/E2eProbeApp#readConfig(Ljava/nio/file/Path;)Ljava/lang/String;",
                        "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                        listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        listOf("root-read"),
                    ),
                    site(
                        "s-write",
                        "com/acme/e2e/E2eProbeApp#writeTempFile(Ljava/nio/file/Path;)V",
                        "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;",
                        listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        listOf("root-write"),
                    ),
                    site(
                        "s-mkdir",
                        "com/acme/e2e/E2eProbeApp#createWorkDir(Ljava/nio/file/Path;)V",
                        "java/nio/file/Files#createDirectory(Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;",
                        listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        listOf("root-mkdir"),
                    ),
                    site(
                        "s-move",
                        "com/acme/e2e/E2eProbeApp#moveTempFile(Ljava/nio/file/Path;Ljava/nio/file/Path;)V",
                        "java/nio/file/Files#move(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;",
                        listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        listOf("root-move"),
                    ),
                    site(
                        "s-del",
                        "com/acme/e2e/E2eProbeApp#deleteTempFile(Ljava/nio/file/Path;)V",
                        "java/nio/file/Files#delete(Ljava/nio/file/Path;)V",
                        listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        listOf("root-del"),
                    ),
                ),
            attributionRoots =
                listOf(
                    AttributionRoot("root-read", "com/acme/e2e/E2eProbeApp#readConfig(Ljava/nio/file/Path;)Ljava/lang/String;", AttributionRootKind.WEB_ENDPOINT, listOf("s-read")),
                    AttributionRoot("root-write", "com/acme/e2e/E2eProbeApp#writeTempFile(Ljava/nio/file/Path;)V", AttributionRootKind.WEB_ENDPOINT, listOf("s-write")),
                    AttributionRoot("root-mkdir", "com/acme/e2e/E2eProbeApp#createWorkDir(Ljava/nio/file/Path;)V", AttributionRootKind.WEB_ENDPOINT, listOf("s-mkdir")),
                    AttributionRoot("root-move", "com/acme/e2e/E2eProbeApp#moveTempFile(Ljava/nio/file/Path;Ljava/nio/file/Path;)V", AttributionRootKind.WEB_ENDPOINT, listOf("s-move")),
                    AttributionRoot("root-del", "com/acme/e2e/E2eProbeApp#deleteTempFile(Ljava/nio/file/Path;)V", AttributionRootKind.WEB_ENDPOINT, listOf("s-del")),
                ),
        )

    private fun site(
        id: String,
        caller: String,
        callee: String,
        effects: List<JvmEffect>,
        roots: List<String>,
    ): SinkSite =
        SinkSite(
            id = id,
            tier = SinkSiteTier.APPLICATION,
            callerMethod = caller,
            sinkCallee = callee,
            bytecodeIndex = 1,
            originKind = SinkOriginKind.JDK_CATALOG,
            originLabel = "test",
            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
            effects = effects,
            reachableFromRoots = roots,
            witnessChain = listOf(caller, callee),
        )
}
