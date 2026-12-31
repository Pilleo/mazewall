package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.SyscallEffectMapper
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.SbobFailureException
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

    @Test
    fun `brackets ipv6 endpoints and normalizes collapsed path tokens into admission draft yaml`() {
        val manifest =
            SinkSiteManifest(
                jarName = "net-app.jar",
                profileName = "net-app",
                canonicalContentSha256 = "c".repeat(64),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-connect",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/net/NetApp#connect()V",
                            sinkCallee = "java/net/Socket#connect(Ljava/net/SocketAddress;)V",
                            bytecodeIndex = 1,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "test",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            reachableFromRoots = listOf("r-net"),
                            witnessChain = listOf("connect"),
                        ),
                        SinkSite(
                            id = "s-open",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/net/NetApp#openFile()V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 2,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "test",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-net"),
                            witnessChain = listOf("openFile"),
                        ),
                        SinkSite(
                            id = "s-exec",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/net/NetApp#execHelper()V",
                            sinkCallee = "java/lang/ProcessBuilder#start()Ljava/lang/Process;",
                            bytecodeIndex = 3,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "test",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            reachableFromRoots = listOf("r-net"),
                            witnessChain = listOf("execHelper"),
                        ),
                    ),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-net",
                            method = "com/acme/net/NetApp#connect()V",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            reachableSinkSiteIds = listOf("s-connect", "s-open", "s-exec"),
                        ),
                    ),
            )
        val delta =
            """
            {
              "schema_version": 1,
              "containers": [
                {
                  "container_id": "cid-net",
                  "observations": [
                    {
                      "syscall": "connect",
                      "net_proto": "tcp",
                      "net_addr": "::1",
                      "net_port": 5432,
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.net.Socket.connect" },
                        { "frame_type": "jvm", "function_name": "com.acme.net.NetApp.connect" }
                      ]
                    },
                    {
                      "syscall": "connect",
                      "net_proto": "tcp",
                      "net_addr": "2001:db8::1",
                      "net_port": 15432,
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.net.Socket.connect" },
                        { "frame_type": "jvm", "function_name": "com.acme.net.NetApp.connect" }
                      ]
                    },
                    {
                      "syscall": "openat",
                      "path": "/var/data/<num>/<uuid>/<hex>/item.json",
                      "open_flags": ["O_RDONLY"],
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.nio.file.Files.readString" },
                        { "frame_type": "jvm", "function_name": "com.acme.net.NetApp.openFile" }
                      ]
                    },
                    {
                      "syscall": "execve",
                      "path": "/opt/bin/worker-<num>-<hex>",
                      "frames": [
                        { "frame_type": "jvm", "function_name": "java.lang.ProcessBuilder.start" },
                        { "frame_type": "jvm", "function_name": "com.acme.net.NetApp.execHelper" }
                      ]
                    }
                  ]
                }
              ]
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileTraceJson(manifest, delta)
        val yaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, "ipv6-draft")
        val decoded = RuntimeProfileCodec.fromYaml(yaml)

        assertEquals(listOf("/var/data/\u22EF/\u22EF/\u22EF/item.json"), decoded.spec.opens.map { it.path })
        assertEquals(listOf("/opt/bin/worker-\u22EF-\u22EF"), decoded.spec.execs.map { it.path })
        val egressByIp = decoded.spec.egress.associateBy { it.ipAddress }
        val ipv6LoopbackPort = egressByIp.getValue("::1").ports.single()
        val ipv6DocPort = egressByIp.getValue("2001:db8::1").ports.single()
        assertEquals(5432, ipv6LoopbackPort.port)
        assertEquals(15432, ipv6DocPort.port)
    }

    @Test
    fun `rejects native symbols and reports empty-stack escape clearly`() {
        val manifest = parityManifest()
        val nativeNdjson =
            """
            {"schema":"mw-ig-event.v1","container_name":"app","syscall":"execve","path":"/bin/sh","frames":["open64@@GLIBC_2.34","inflate.part.0","foo.cold","std::vector::push_back","libnio.so+0xe98b","0x7fff1234"]}
            """.trimIndent()

        val parsed = SinkSiteReconciler.parseIgStackEventsJson(nativeNdjson, containerName = "app")
        assertTrue(parsed.single().stackTrace.isEmpty(), "Expected all native/clone symbols to be rejected: ${parsed.single().stackTrace}")

        val report = SinkSiteReconciler.reconcile(manifest, parsed)
        val escapeReason = report.outOfModelEscapes.single().reason
        assertEquals(1, report.outOfModelEscapes.size)
        assertTrue(escapeReason.startsWith("Unattributed/native-only stack"))

        val lambdaNdjson =
            """
            {"schema":"mw-ig-event.v1","container_name":"app","syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/hosts","frames":["void com.acme.parity.ParityApp${'$'}${'$'}Lambda/0x00000008000c0800.lambda${'$'}main${'$'}0()","java.lang.invoke.LambdaForm${'$'}MH/0x0000000800080400.invoke()"]}
            """.trimIndent()
        val lambdaParsed = SinkSiteReconciler.parseIgStackEventsJson(lambdaNdjson, containerName = "app")
        assertEquals(2, lambdaParsed.single().stackTrace.size)
        assertEquals("com.acme.parity.ParityApp\$\$Lambda/0x00000008000c0800", lambdaParsed.single().stackTrace[0].className)
        assertEquals("lambda\$main\$0", lambdaParsed.single().stackTrace[0].methodName)
        assertEquals("java.lang.invoke.LambdaForm\$MH/0x0000000800080400", lambdaParsed.single().stackTrace[1].className)
    }

    @Test
    fun `maps O_ACCMODE 3 conservatively to read and write mutate`() {
        val expected = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        assertEquals(expected, SyscallEffectMapper.openEffectsFromBitmask(3L))
        assertEquals(expected, SyscallEffectMapper.openEffectsFromFlagNames(listOf("O_ACCMODE_3")))
    }

    @Test
    fun `classifies unreachable overloaded root as SharedAsyncWitness`() {
        val manifest =
            SinkSiteManifest(
                jarName = "overload.jar",
                profileName = "overload",
                canonicalContentSha256 = "d".repeat(64),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-target",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/Overload#doRead()V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 1,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "test",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-other"),
                            witnessChain = listOf("doRead"),
                        ),
                    ),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-unrelated",
                            method = "com/acme/Overload#entry(Ljava/lang/String;)V",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            reachableSinkSiteIds = listOf("s-never-matched"),
                        ),
                    ),
            )
        val obs =
            RuntimeObservation(
                syscall = "openat",
                effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                resources = listOf("/app/data/input.txt"),
                stackTrace =
                    listOf(
                        RuntimeStackFrame("java.nio.file.Files", "readString"),
                        RuntimeStackFrame("com.acme.Overload", "doRead"),
                        RuntimeStackFrame("com.acme.Overload", "entry"),
                    ),
            )
        val report = SinkSiteReconciler.reconcile(manifest, listOf(obs))
        assertTrue(report.observations.single() is ReconciledObservation.SharedAsyncWitness)
    }

    @Test
    fun `fails closed on mixed unattributed ig events and bare runtime json`() {
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson("""{"runtime":"jvm"}""")
            }.exitCode,
        )

        val mixedNdjson =
            """
            {"schema":"mw-ig-event.v1","syscall":"openat","path":"/etc/a","open_flags":["O_RDONLY"],"frames":[]}
            {"schema":"mw-ig-event.v1","container_name":"app","syscall":"openat","path":"/etc/b","open_flags":["O_RDONLY"],"frames":[]}
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseIgStackEventsJson(mixedNdjson)
            }.exitCode,
        )
    }

    @Test
    fun `disambiguates host_pid_fallback containers in DeltaDocument`() {
        val delta =
            """
            {
              "schema_version": 1,
              "containers": [
                {
                  "host_pid_fallback": "pid:101",
                  "cgroup_id": 0,
                  "observations": [
                    { "syscall": "openat", "path": "/etc/one", "open_flags": ["O_RDONLY"], "frames": [] }
                  ]
                },
                {
                  "host_pid_fallback": "pid:202",
                  "cgroup_id": 0,
                  "observations": [
                    { "syscall": "openat", "path": "/etc/two", "open_flags": ["O_RDONLY"], "frames": [] }
                  ]
                }
              ]
            }
            """.trimIndent()

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseJvmEnricherJson(delta)
            }.exitCode,
        )
        val selected = SinkSiteReconciler.parseJvmEnricherJson(delta, containerName = "pid:202")
        assertEquals(1, selected.size)
        assertEquals(listOf("/etc/two"), selected.single().resources)
    }

    @Test
    fun `parses pretty single IG object with user_stack preserves multiline syntax error and disambiguates pods`() {
        val prettySingle =
            """
            {
              "schema": "mw-ig-event.v1",
              "container_name": "app",
              "syscall": "openat",
              "open_flags": ["O_RDONLY"],
              "path": "/etc/app.conf",
              "frames": [],
              "user_stack": ["java.nio.file.Files.readString", "com.acme.parity.ParityApp.readConfig"]
            }
            """.trimIndent()
        val parsed = SinkSiteReconciler.parseRuntimeTraceJson(prettySingle)
        assertEquals(1, parsed.size)
        assertEquals(2, parsed.single().stackTrace.size)

        val brokenMultiline = "{\n  \"schema\": \"mw-ig-event.v1\",\n  \"broken\": \n}"
        val ex =
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson(brokenMultiline)
            }
        assertTrue(ex.message.orEmpty().contains("Malformed runtime trace JSON"), "Got: ${ex.message}")

        val multiPod =
            """
            {"schema":"mw-ig-event.v1","k8s":{"namespace":"ns-a","podName":"p1","containerName":"app"},"syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/a"}
            {"schema":"mw-ig-event.v1","k8s":{"namespace":"ns-b","podName":"p2","containerName":"app"},"syscall":"openat","open_flags":["O_RDONLY"],"path":"/etc/b"}
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseIgStackEventsJson(multiPod)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseIgStackEventsJson(multiPod, containerName = "app")
            }.exitCode,
        )
        val singlePod = SinkSiteReconciler.parseIgStackEventsJson(multiPod, containerName = "ns-a/p1/app")
        assertEquals(listOf("/etc/a"), singlePod.single().resources)
    }

    @Test
    fun `admission draft splits exec path and args prevents adjacent ellipses rejects unsafe targets and deduplicates neighbors`() {
        val report =
            SinkSiteReconciliationReport(
                jarName = "draft.jar",
                canonicalContentSha256 = "e".repeat(64),
                primaryTotalCount = 0,
                primaryObservedCount = 0,
                primaryInferredOnlyCount = 0,
                primaryUnexercisedCount = 0,
                siteBindings = emptyList(),
                unexercisedPrimarySites = emptyList(),
                observations =
                    listOf(
                        ReconciledObservation.SharedAsyncWitness(
                            sinkSiteIds = emptyList(),
                            boundarySiteId = null,
                            candidateRootIds = emptyList(),
                            syscall = "execve",
                            effects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            resources = listOf("/usr/bin/helper --mode fast", "/opt/bin/run-<num><hex>", "/tmp/../evil"),
                        ),
                        ReconciledObservation.SharedAsyncWitness(
                            sinkSiteIds = emptyList(),
                            boundarySiteId = null,
                            candidateRootIds = emptyList(),
                            syscall = "openat",
                            effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            resources = listOf("/var/data/<num><hex>/item", "/etc/*", "/etc/../shadow", "/bad\npath"),
                        ),
                        ReconciledObservation.SharedAsyncWitness(
                            sinkSiteIds = emptyList(),
                            boundarySiteId = null,
                            candidateRootIds = emptyList(),
                            syscall = "connect",
                            effects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            resources = listOf("*", "[fe80::1%eth0]:443", "db.internal:5432", " db.internal:5432 ", "bad\rhost:80"),
                        ),
                    ),
                outOfModelEscapes = emptyList(),
            )
        val draft = SinkSiteReconciler.synthesizeAdmissionDraft(report, "hardened-draft")
        assertEquals(listOf("/var/data/\u22EF/item"), draft.spec.opens.map { it.path })
        assertEquals(listOf("/opt/bin/run-\u22EF", "/usr/bin/helper"), draft.spec.execs.map { it.path })
        val helperExec = draft.spec.execs.single { it.path == "/usr/bin/helper" }
        assertEquals(listOf("--mode", "fast"), helperExec.args)
        val runExec = draft.spec.execs.single { it.path == "/opt/bin/run-\u22EF" }
        assertEquals(listOf("\u22EF\u22EF"), runExec.args)
        assertEquals(1, draft.spec.egress.size)
        val egressNeighbor = draft.spec.egress.single()
        assertEquals("db.internal", egressNeighbor.dns)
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
