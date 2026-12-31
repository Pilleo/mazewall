package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.core.AttributionRoot
import dev.mazewall.sbob.core.AttributionRootKind
import dev.mazewall.sbob.core.EnforcementTargetRecommendation
import dev.mazewall.sbob.core.ObservedValueState
import dev.mazewall.sbob.core.SinkOriginKind
import dev.mazewall.sbob.core.SinkReachabilityWindow
import dev.mazewall.sbob.core.SinkSite
import dev.mazewall.sbob.core.SinkSiteManifest
import dev.mazewall.sbob.core.SinkSiteReconciler
import dev.mazewall.sbob.core.SinkSiteTier
import dev.mazewall.sbob.core.StaticHoleArgument
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class CrossProfilerParityTest {
    private val manifest: SinkSiteManifest =
        SinkSiteManifest(
            jarName = "parity-probe.jar",
            profileName = "parity-probe",
            canonicalContentSha256 = "a".repeat(64),
            attributionRoots =
                listOf(
                    AttributionRoot(
                        id = "root:main",
                        kind = AttributionRootKind.WEB_ENDPOINT,
                        method = "com/acme/parity/ParityProbeApp#main([Ljava/lang/String;)V",
                        reachableSinkSiteIds =
                            listOf(
                                "site:read",
                                "site:write",
                                "site:mkdir",
                                "site:move",
                                "site:delete",
                                "site:bind",
                                "site:connect-tcp",
                                "site:connect-udp",
                                "site:exec",
                                "site:failover",
                            ),
                    ),
                ),
            sinkSites =
                listOf(
                    site("site:read", "readConfig", "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;", JvmEffect.JVM_EFFECT_FS_READ),
                    site("site:write", "writeTempFile", "java/nio/file/Files#writeString(Ljava/nio/file/Path;Ljava/lang/CharSequence;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    site("site:mkdir", "createWorkDir", "java/nio/file/Files#createDirectory(Ljava/nio/file/Path;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    site("site:move", "moveTempFile", "java/nio/file/Files#move(Ljava/nio/file/Path;Ljava/nio/file/Path;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    site("site:delete", "deleteTempFile", "java/nio/file/Files#delete(Ljava/nio/file/Path;)V", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    site("site:bind", "bindServer", "java/net/ServerSocket#bind(Ljava/net/SocketAddress;)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
                    site("site:connect-tcp", "connectPeer", "java/net/Socket#connect(Ljava/net/SocketAddress;I)V", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                    site("site:connect-udp", "sendUdp", "java/nio/channels/DatagramChannel#connect(Ljava/net/SocketAddress;)Ljava/nio/channels/DatagramChannel;", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
                    site("site:exec", "runEcho", "java/lang/ProcessBuilder#start()Ljava/lang/Process;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    site(
                        "site:failover",
                        "failoverConnect",
                        "java/net/Socket#connect(Ljava/net/SocketAddress;I)V",
                        JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                        argumentHint = StaticHoleArgument.StaticLiteral("failover.internal:8443"),
                    ),
                ),
        )

    private fun site(
        id: String,
        methodName: String,
        callee: String,
        effect: JvmEffect,
        argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    ): SinkSite =
        SinkSite(
            id = id,
            tier = SinkSiteTier.APPLICATION,
            callerMethod = "com/acme/parity/ParityProbeApp#$methodName()V",
            sinkCallee = callee,
            bytecodeIndex = 0,
            effects = listOf(effect),
            originKind = SinkOriginKind.JDK_CATALOG,
            originLabel = "jdk-catalog",
            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
            reachableFromRoots = listOf("root:main"),
            argumentHint = argumentHint,
        )

    private val profileDocumentV1Json =
        """
        {
          "version": 1,
          "behavior": {
            "opens": ["/app/config/service.conf"],
            "fsWritePaths": ["/app/work/src.tmp", "/app/work/dst.tmp", "/app/work/subdir-0"],
            "syscalls": ["OPENAT", "MKDIRAT", "RENAMEAT2", "UNLINKAT", "BIND", "CONNECT", "EXECVE"],
            "execs": ["/bin/echo"],
            "connects": ["127.0.0.1:18080", "127.0.0.1:19999"],
            "ioUringOps": [],
            "sbobEvidence": {
              "connectProtocols": {
                "127.0.0.1:18080": ["TCP"],
                "127.0.0.1:19999": ["UDP"]
              }
            },
            "stackProfile": [
              { "syscall": "OPENAT", "paths": ["/app/config/service.conf"], "openFlagsEvidenceValue": 0, "stackTrace": [{ "className": "sun.nio.fs.UnixNativeDispatcher", "methodName": "open0" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "readConfig" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "OPENAT", "paths": ["/app/work/src.tmp"], "openFlagsEvidenceValue": 577, "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "writeTempFile" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "MKDIRAT", "paths": ["/app/work/subdir-0"], "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "createWorkDir" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "RENAMEAT2", "paths": ["/app/work/src.tmp", "/app/work/dst.tmp"], "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "moveTempFile" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "UNLINKAT", "paths": ["/app/work/dst.tmp"], "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "deleteTempFile" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "BIND", "bindEndpoint": "127.0.0.1:18080", "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "bindServer" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "CONNECT", "connectEndpoint": "127.0.0.1:18080", "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "connectPeer" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "CONNECT", "connectEndpoint": "127.0.0.1:19999", "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "sendUdp" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] },
              { "syscall": "EXECVE", "paths": ["/bin/echo"], "stackTrace": [{ "className": "com.acme.parity.ParityProbeApp", "methodName": "runEcho" }, { "className": "com.acme.parity.ParityProbeApp", "methodName": "main" }] }
            ]
          }
        }
        """.trimIndent()

    private val jvmEnricherObservationsJson =
        """
        [
          { "syscall": "openat", "path": "/app/config/service.conf", "open_flags": ["O_RDONLY"], "frames": [{ "frame_type": "hotspot", "function_name": "sun.nio.fs.UnixNativeDispatcher.open0" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.readConfig" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "openat", "path": "/app/work/src.tmp", "open_flags": ["O_WRONLY", "O_CREAT", "O_TRUNC"], "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.writeTempFile" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "mkdirat", "path": "/app/work/subdir-0", "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.createWorkDir" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "renameat2", "path": "/app/work/src.tmp", "new_path": "/app/work/dst.tmp", "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.moveTempFile" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "unlinkat", "path": "/app/work/dst.tmp", "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.deleteTempFile" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "bind", "net_proto": "tcp", "net_addr": "127.0.0.1", "net_port": 18080, "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.bindServer" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "connect", "net_proto": "tcp", "net_addr": "127.0.0.1", "net_port": 18080, "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.connectPeer" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "connect", "net_proto": "udp", "net_addr": "127.0.0.1", "net_port": 19999, "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.sendUdp" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] },
          { "syscall": "execve", "path": "/bin/echo", "frames": [{ "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.runEcho" }, { "frame_type": "hotspot", "function_name": "com.acme.parity.ParityProbeApp.main" }] }
        ]
        """.trimIndent()

    private val jvmEnricherSingleShotJson = """{ "observations": $jvmEnricherObservationsJson }"""
    private val jvmEnricherDeltaJson = """{ "containers": [{ "container_id": "parity-app", "observations": $jvmEnricherObservationsJson }] }"""
    private val kubescapeMergedJson = """{ "workloads": [{ "identity": { "container_name": "parity-app" }, "unmatched_observations": $jvmEnricherObservationsJson }] }"""
    private val igNdjson =
        jvmEnricherObservationsJson
            .removePrefix("[")
            .removeSuffix("]")
            .lines()
            .map { it.trim().removeSuffix(",") }
            .filter { it.isNotEmpty() }
            .joinToString("\n") { line ->
                line.replaceFirst("{", """{"schema":"mw-ig-event.v1","container_name":"parity-app",""")
            }

    @Test
    fun `all four trace formats reconcile and project identically`() {
        val inputs =
            listOf(
                "profile-doc-v1" to profileDocumentV1Json,
                "jvm-enricher-single" to jvmEnricherSingleShotJson,
                "jvm-enricher-delta" to jvmEnricherDeltaJson,
                "kubescape-merged" to kubescapeMergedJson,
                "ig-enricher-ndjson" to igNdjson,
            )

        data class Snapshot(
            val label: String,
            val observedIds: Set<String>,
            val valuesBySite: Map<String, List<String>>,
            val adviceTargets: Map<String, EnforcementTargetRecommendation>,
            val opens: Set<String>,
            val execs: Set<String>,
            val egress: Set<String>,
            val allowedFsRead: Set<String>,
            val allowedFsWrite: Set<String>,
        )

        val snapshots =
            inputs.map { (label, raw) ->
                val report = SinkSiteReconciler.reconcileTraceJson(manifest, raw)
                assertFalse(report.policyEligibility, "$label policyEligibility must be false")
                assertFalse(report.governing, "$label governing must be false")
                assertTrue(report.outOfModelEscapes.isEmpty(), "$label escapes: ${report.outOfModelEscapes}")
                assertEquals(9, report.primaryObservedCount, "$label observed count")

                val draftYaml = SinkSiteReconciler.synthesizeAdmissionDraftYaml(report, "parity-draft")
                assertTrue(draftYaml.contains("policy-eligibility: \"false\""), "$label draft missing policy-eligibility=false")
                assertFalse(draftYaml.contains("sbob/managed-by: User"), "$label draft stamped User")
                val doc = SbobParser.parseRuntimeProfile(draftYaml)
                val projected = SbobParser.project(doc)
                assertFalse(projected.report.isGoverningDocument, "$label projected draft must not be governing")

                Snapshot(
                    label = label,
                    observedIds =
                        report.siteBindings
                            .filter { it.valueState is ObservedValueState.Observed }
                            .map { it.siteId }
                            .toSet(),
                    valuesBySite =
                        report.siteBindings.associate { binding ->
                            val vals = (binding.valueState as? ObservedValueState.Observed)?.values.orEmpty()
                            binding.siteId to vals
                        },
                    adviceTargets = report.enforcementAdvice.associate { it.siteId to it.target },
                    opens = doc.spec.opens
                        .map { "${it.path}:${it.flags.sorted()}" }
                        .toSet(),
                    execs = doc.spec.execs
                        .map { it.path }
                        .toSet(),
                    egress = doc.spec.egress
                        .map { "${it.ipAddress ?: it.dns}:${it.ports.map { p -> "${p.protocol}:${p.port}" }.sorted()}" }
                        .toSet(),
                    allowedFsRead = projected.policy.allowedFsReadPaths
                        .map { it.toString() }
                        .toSet(),
                    allowedFsWrite = projected.policy.allowedFsWritePaths
                        .map { it.toString() }
                        .toSet(),
                )
            }

        val baseline = snapshots.first()
        assertEquals(EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE, baseline.adviceTargets["site:read"])
        assertEquals(EnforcementTargetRecommendation.UNEXERCISED_STEADY_STATE, baseline.adviceTargets["site:failover"])

        for (candidate in snapshots.drop(1)) {
            assertEquals(baseline.observedIds, candidate.observedIds, "${candidate.label} observedIds mismatch")
            assertEquals(baseline.valuesBySite, candidate.valuesBySite, "${candidate.label} valuesBySite mismatch")
            assertEquals(baseline.adviceTargets, candidate.adviceTargets, "${candidate.label} adviceTargets mismatch")
            assertEquals(baseline.opens, candidate.opens, "${candidate.label} opens mismatch")
            assertEquals(baseline.execs, candidate.execs, "${candidate.label} execs mismatch")
            assertEquals(baseline.egress, candidate.egress, "${candidate.label} egress mismatch")
            assertEquals(baseline.allowedFsRead, candidate.allowedFsRead, "${candidate.label} allowedFsRead mismatch")
            assertEquals(baseline.allowedFsWrite, candidate.allowedFsWrite, "${candidate.label} allowedFsWrite mismatch")
        }
    }

    @Test
    fun `removing a static sink site fails closed across all four formats`() {
        val reducedManifest =
            manifest.copy(
                sinkSites = manifest.sinkSites.filterNot { it.id == "site:connect-udp" },
            )
        val inputs =
            listOf(
                "profile-doc-v1" to profileDocumentV1Json,
                "jvm-enricher-single" to jvmEnricherSingleShotJson,
                "jvm-enricher-delta" to jvmEnricherDeltaJson,
                "kubescape-merged" to kubescapeMergedJson,
                "ig-enricher-ndjson" to igNdjson,
            )
        for ((label, raw) in inputs) {
            val report = SinkSiteReconciler.reconcileTraceJson(reducedManifest, raw)
            assertEquals(1, report.outOfModelEscapes.size, "$label must fail closed on missing UDP site")
            assertEquals("connect", report.outOfModelEscapes.single().syscall, "$label escape syscall")
        }
    }
}
