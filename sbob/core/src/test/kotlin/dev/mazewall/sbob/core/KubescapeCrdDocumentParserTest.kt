package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class KubescapeCrdDocumentParserTest {
    private val symMain = "sym:0123456789abcdef0123456789abcdef"
    private val symRead = "sym:11111111111111111111111111111111"
    private val symNet = "sym:22222222222222222222222222222222"
    private val symNative = "sym:33333333333333333333333333333333"

    @Test
    fun `parses flat ContainerProfile YAML and reverses root-to-leaf to leaf-first`() {
        val yaml =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            metadata:
              name: app-profile
              labels:
                kubescape.io/workload-container-name: app
            spec:
              callStackSymbols:
                "$symMain":
                  frameType: hotspot
                  className: com/acme/App
                  methodName: main
                  sourceFile: App.java
                  line: 10
                "$symRead":
                  frameType: hotspot
                  functionName: com.acme.App.readConfig
                  sourceFile: App.java
                  line: 42
                "$symNative":
                  frameType: native
                  functionName: libc.so.6+0x1234
              identifiedCallStacks:
                - callID: open-1
                  context:
                    syscall: openat
                    path: /app/config/service.conf
                    openFlags:
                      - O_RDONLY
                  callStack:
                    root:
                      frame:
                        fileID: "$symMain"
                        lineno: "10"
                      children:
                        - frame:
                            fileID: "$symNative"
                          children:
                            - frame:
                                fileID: "$symRead"
                                lineno: "42"
            """.trimIndent()

        val obs = SinkSiteReconciler.parseRuntimeTraceJson(yaml, containerName = "app")
        assertEquals(1, obs.size)
        val first = obs.single()
        assertEquals("openat", first.syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), first.effects)
        assertEquals(listOf("/app/config/service.conf"), first.resources)
        // Native frame filtered out; remaining frames reversed to leaf-first.
        assertEquals(
            listOf(
                RuntimeStackFrame("com.acme.App", "readConfig", "App.java", 42),
                RuntimeStackFrame("com.acme.App", "main", "App.java", 10),
            ),
            first.stackTrace,
        )
    }

    @Test
    fun `parses JSON ApplicationProfile and branching callStack tree`() {
        val json =
            """
            {
              "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
              "kind": "ApplicationProfile",
              "metadata": { "name": "app" },
              "spec": {
                "callStackSymbols": {
                  "$symMain": { "frameType": "hotspot", "className": "com/acme/App", "methodName": "main", "line": 1 },
                  "$symRead": { "frameType": "hotspot", "className": "com/acme/App", "methodName": "readConfig", "line": 20 },
                  "$symNet": { "frameType": "hotspot", "className": "com/acme/App", "methodName": "connectPeer", "line": 30 }
                },
                "identifiedCallStacks": [
                  {
                    "callID": "net-1",
                    "context": {
                      "syscall": "connect",
                      "netProto": "tcp",
                      "endpoint": "127.0.0.1:8080"
                    },
                    "callStack": {
                      "root": {
                        "frame": { "fileID": "$symMain" },
                        "children": [
                          { "frame": { "fileID": "$symRead" } },
                          { "frame": { "fileID": "$symNet" } }
                        ]
                      }
                    }
                  }
                ]
              }
            }
            """.trimIndent()

        val obs = SinkSiteReconciler.parseRuntimeTraceJson(json)
        assertEquals(2, obs.size)
        assertTrue(obs.all { it.syscall == "connect" })
        assertTrue(obs.all { JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in it.effects })
        assertTrue(obs.all { it.resources == listOf("127.0.0.1:8080") })
        assertEquals("readConfig", obs[0].stackTrace.first().methodName)
        assertEquals("main", obs[0].stackTrace.last().methodName)
        assertEquals("connectPeer", obs[1].stackTrace.first().methodName)
    }

    @Test
    fun `selects container across multi-container sections and rejects ambiguity`() {
        val yaml =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            metadata:
              name: pod-profile
            spec:
              callStackSymbols:
                "$symMain":
                  frameType: hotspot
                  className: com/acme/App
                  methodName: main
              containers:
                - name: app
                  identifiedCallStacks:
                    - callID: c1
                      context:
                        syscall: execve
                        path: /bin/echo
                      callStack:
                        root:
                          frame:
                            fileID: "$symMain"
              initContainers:
                - name: init-db
                  identifiedCallStacks:
                    - callID: c2
                      context:
                        syscall: openat
                        path: /tmp/init
                        openFlags: [O_WRONLY]
                      callStack:
                        root:
                          frame:
                            fileID: "$symMain"
            """.trimIndent()

        val ambiguous =
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(yaml)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ambiguous.exitCode)

        val unmatched =
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(yaml, containerName = "missing")
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, unmatched.exitCode)

        val appObs = SinkSiteReconciler.parseKubescapeCrdDocument(yaml, containerName = "app")
        assertEquals(1, appObs.size)
        assertEquals("execve", appObs.single().syscall)
        assertEquals(listOf("/bin/echo"), appObs.single().resources)

        val initObs = SinkSiteReconciler.parseKubescapeCrdDocument(yaml, containerName = "init-db")
        assertEquals(1, initObs.size)
        assertEquals("openat", initObs.single().syscall)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in initObs.single().effects)
    }

    @Test
    fun `fails closed on missing symbol, malformed key, alias bomb, depth limit, and bad headers`() {
        val missingSym =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            spec:
              callStackSymbols: {}
              identifiedCallStacks:
                - callID: c1
                  context:
                    syscall: openat
                    path: /etc/hosts
                    openFlags: [O_RDONLY]
                  callStack:
                    root:
                      frame:
                        fileID: "$symMain"
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(missingSym)
            }.exitCode,
        )

        val badKey =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            spec:
              callStackSymbols:
                "sym:nothex":
                  frameType: hotspot
                  className: com/acme/App
                  methodName: main
              identifiedCallStacks: []
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(badKey)
            }.exitCode,
        )

        val aliasBomb =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            spec:
              a: &a ["x"]
              b: *a
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseRuntimeTraceJson(aliasBomb)
            }.exitCode,
        )

        val deepNode = buildDeepStackYaml(depth = 260)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(deepNode)
            }.exitCode,
        )

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument("apiVersion: v1\nkind: Pod\nspec: {}")
            }.exitCode,
        )

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument("   ")
            }.exitCode,
        )

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument("- item")
            }.exitCode,
        )

        val duplicateKey =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            kind: ContainerProfile
            spec: {}
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(duplicateKey)
            }.exitCode,
        )

        val flowBomb = "[".repeat(650) + "]".repeat(650)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(flowBomb)
            }.exitCode,
        )

        val quotedHeaders =
            """
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1"
            'kind': "ContainerProfile"
            spec:
              note: http://example.com#frag
              identifiedCallStacks: []
            """.trimIndent()
        assertTrue(SinkSiteReconciler.parseRuntimeTraceJson(quotedHeaders).isEmpty())

        val nonScalarPath =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            spec:
              identifiedCallStacks:
                - context:
                    syscall: openat
                    path: { nested: true }
                  callStack:
                    root: {}
            """.trimIndent()
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                SinkSiteReconciler.parseKubescapeCrdDocument(nonScalarPath)
            }.exitCode,
        )
    }

    @Test
    fun `matches ProfileDocument parser reconciliation on identical observations`() {
        val manifest =
            SinkSiteManifest(
                jarName = "parity.jar",
                profileName = "parity",
                canonicalContentSha256 = "deadbeef",
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "root-main",
                            kind = AttributionRootKind.STARTUP_ENTRYPOINT,
                            method = "com/acme/App#main([Ljava/lang/String;)V",
                            reachableSinkSiteIds = listOf("site-open"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "site-open",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/App#readConfig()V",
                            sinkCallee = "java/io/FileInputStream#<init>(Ljava/lang/String;)V",
                            bytecodeIndex = 12,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "java/io/FileInputStream#<init>",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                        ),
                    ),
            )
        val profileDoc =
            """
            {
              "behavior": {
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/app/config/service.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "com.acme.App", "methodName": "readConfig" },
                      { "className": "com.acme.App", "methodName": "main" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()
        val crdYaml =
            """
            apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
            kind: ContainerProfile
            metadata:
              name: app
            spec:
              callStackSymbols:
                "$symMain":
                  frameType: hotspot
                  className: com/acme/App
                  methodName: main
                "$symRead":
                  frameType: hotspot
                  className: com/acme/App
                  methodName: readConfig
              identifiedCallStacks:
                - callID: open-1
                  context:
                    syscall: openat
                    path: /app/config/service.conf
                    openFlags: [O_RDONLY]
                  callStack:
                    root:
                      frame:
                        fileID: "$symMain"
                      children:
                        - frame:
                            fileID: "$symRead"
            """.trimIndent()

        val profReport = SinkSiteReconciler.reconcileTraceJson(manifest, profileDoc)
        val crdReport = SinkSiteReconciler.reconcileTraceJson(manifest, crdYaml)
        assertEquals(profReport.primaryObservedCount, crdReport.primaryObservedCount)
        assertEquals(profReport.outOfModelEscapes.size, crdReport.outOfModelEscapes.size)
        assertEquals(profReport.siteBindings.map { it.siteId to it.valueState }, crdReport.siteBindings.map { it.siteId to it.valueState })
        assertEquals(profReport.enforcementAdvice, crdReport.enforcementAdvice)
    }

    private fun buildDeepStackYaml(depth: Int): String =
        buildString {
            appendLine("apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1")
            appendLine("kind: ContainerProfile")
            appendLine("spec:")
            appendLine("  callStackSymbols:")
            appendLine("    \"$symMain\":")
            appendLine("      frameType: hotspot")
            appendLine("      className: com/acme/App")
            appendLine("      methodName: main")
            appendLine("  identifiedCallStacks:")
            appendLine("    - callID: deep")
            appendLine("      context:")
            appendLine("        syscall: openat")
            appendLine("        path: /tmp/x")
            appendLine("        openFlags: [O_RDONLY]")
            appendLine("      callStack:")
            append("        root: ")
            repeat(depth) {
                append("{frame: {fileID: \"$symMain\"}, children: [")
            }
            append("{frame: {fileID: \"$symMain\"}}")
            repeat(depth) {
                append("]}")
            }
        }

    @Test
    fun `accepts BOM-prefixed CRD YAML and rejects disallowed tags and cyclic anchors`() {
        val bomYaml =
            "\uFEFF" +
                """
                apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
                kind: ContainerProfile
                metadata:
                  name: bom-profile
                spec:
                  identifiedCallStacks: []
                """.trimIndent()
        assertTrue(SinkSiteReconciler.parseRuntimeTraceJson(bomYaml).isEmpty())
        assertTrue(SinkSiteReconciler.parseKubescapeCrdDocument(bomYaml).isEmpty())

        val rejected =
            listOf(
                """
                apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
                kind: ContainerProfile
                spec:
                  tags: !!set
                    ? a
                    ? b
                """.trimIndent(),
                """
                apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
                kind: ContainerProfile
                spec:
                  extra: !!java.util.Optional
                    value: x
                """.trimIndent(),
                """
                apiVersion: spdx.softwarecomposition.kubescape.io/v1beta1
                kind: ContainerProfile
                spec:
                  a: &a
                    b: *a
                """.trimIndent(),
            )
        for (sample in rejected) {
            val ex =
                assertThrows(SbobFailureException::class.java, {
                    SinkSiteReconciler.parseKubescapeCrdDocument(sample)
                }, "Expected rejection for:\n$sample")
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }
}
