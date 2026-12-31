package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ProfileDocumentParityTest {
    @Test
    fun `profile document v1 normalizes uppercase openat into MODE_B_LIVE_CANDIDATE`() {
        val manifest =
            SinkSiteManifest(
                jarName = "parity.jar",
                profileName = "parity",
                canonicalContentSha256 = "0".repeat(64),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "root:main",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/ParityApp#handle()V",
                            reachableSinkSiteIds = listOf("site:read"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "site:read",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/ParityApp#readConfig(Ljava/nio/file/Path;)Ljava/lang/String;",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "jdk-catalog",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            reachableFromRoots = listOf("root:main"),
                        ),
                    ),
            )
        val profileJson =
            """
            {
              "version": 1,
              "behavior": {
                "opens": ["/app/config/service.conf"],
                "fsWritePaths": [],
                "syscalls": ["OPENAT"],
                "execs": [],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "OPENAT",
                    "paths": ["/app/config/service.conf"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "sun.nio.fs.UnixNativeDispatcher", "methodName": "open0" },
                      { "className": "java.nio.file.Files", "methodName": "readString" },
                      { "className": "com.acme.ParityApp", "methodName": "readConfig" },
                      { "className": "com.acme.ParityApp", "methodName": "handle" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileProfileDocument(manifest, profileJson)

        assertTrue(report.outOfModelEscapes.isEmpty(), "Expected no escapes, got: ${report.outOfModelEscapes}")
        assertEquals(1, report.primaryObservedCount)
        assertEquals(
            EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE,
            report.enforcementAdvice.single().target,
        )
    }

    @Test
    fun `profile document v1 maps unique UDP connect protocol and bindEndpoint accurately`() {
        val profileJson =
            """
            {
              "version": 1,
              "behavior": {
                "opens": [],
                "fsWritePaths": [],
                "syscalls": ["CONNECT", "BIND"],
                "execs": [],
                "connects": ["127.0.0.1:19999", "127.0.0.1:8080"],
                "ioUringOps": [],
                "sbobEvidence": {
                  "connectProtocols": {
                    "127.0.0.1:19999": ["UDP"],
                    "127.0.0.1:8080": ["TCP", "UDP"]
                  }
                },
                "stackProfile": [
                  {
                    "syscall": "CONNECT",
                    "connectEndpoint": "127.0.0.1:19999",
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "sendUdp" }
                    ]
                  },
                  {
                    "syscall": "CONNECT",
                    "connectEndpoint": "127.0.0.1:8080",
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "connectAmbiguous" }
                    ]
                  },
                  {
                    "syscall": "BIND",
                    "bindEndpoint": "127.0.0.1:9090",
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "bindServer" }
                    ]
                  },
                  {
                    "syscall": "BIND",
                    "bindEndpoint": "unix:/tmp/app.sock",
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "bindUnix" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val obs = SinkSiteReconciler.parseProfileDocumentJson(profileJson)
        assertEquals(4, obs.size)
        assertEquals("connect", obs[0].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), obs[0].effects)
        assertEquals(listOf("127.0.0.1:19999"), obs[0].resources)

        assertEquals("connect", obs[1].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), obs[1].effects)

        assertEquals("bind", obs[2].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN), obs[2].effects)
        assertEquals(listOf("127.0.0.1:9090"), obs[2].resources)

        assertEquals("bind", obs[3].syscall)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET), obs[3].effects)
        assertEquals(listOf("unix:/tmp/app.sock"), obs[3].resources)
    }

    @Test
    fun `jspawnhelper exec requires canonical JDK lib path ProcessImpl frame and modeled PROCESS_EXEC`() {
        val manifestWithExec =
            SinkSiteManifest(
                jarName = "parity.jar",
                profileName = "parity",
                canonicalContentSha256 = "0".repeat(64),
                attributionRoots = emptyList(),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "site:exec",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/ParityApp#spawnTool()V",
                            sinkCallee = "java/lang/ProcessBuilder#start()Ljava/lang/Process;",
                            bytecodeIndex = 1,
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "jdk-catalog",
                            phase = SinkReachabilityWindow.PHASE_B_AMBIENT,
                        ),
                    ),
            )
        val profileJson =
            """
            {
              "version": 1,
              "behavior": {
                "opens": [],
                "fsWritePaths": [],
                "syscalls": ["EXECVE", "EXECVEAT"],
                "execs": ["/opt/java/openjdk/lib/jspawnhelper", "/tmp/jspawnhelper", "/bin/sh"],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "EXECVE",
                    "paths": ["/opt/java/openjdk/lib/jspawnhelper"],
                    "stackTrace": [
                      { "className": "java.lang.ProcessImpl", "methodName": "forkAndExec" },
                      { "className": "com.acme.ParityApp", "methodName": "runEcho" }
                    ]
                  },
                  {
                    "syscall": "EXECVEAT",
                    "paths": ["/usr/lib/jvm/java-25/lib/jspawnhelper"],
                    "stackTrace": []
                  },
                  {
                    "syscall": "EXECVE",
                    "paths": ["/tmp/jspawnhelper"],
                    "stackTrace": [
                      { "className": "java.lang.ProcessImpl", "methodName": "forkAndExec" },
                      { "className": "com.acme.ParityApp", "methodName": "runSpoofed" }
                    ]
                  },
                  {
                    "syscall": "EXECVE",
                    "paths": ["/bin/sh"],
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "runShell" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val report = SinkSiteReconciler.reconcileProfileDocument(manifestWithExec, profileJson)

        val plumbing = report.observations.filterIsInstance<ReconciledObservation.JdkImplicitPlumbing>()
        assertEquals(1, plumbing.size)
        assertEquals("jdk-jspawnhelper", plumbing.single().ruleId)
        assertEquals(3, report.outOfModelEscapes.size)

        val manifestWithoutExec = manifestWithExec.copy(sinkSites = emptyList())
        val unmodeledReport = SinkSiteReconciler.reconcileProfileDocument(manifestWithoutExec, profileJson)
        assertEquals(0, unmodeledReport.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })
        assertEquals(4, unmodeledReport.outOfModelEscapes.size)
    }

    @Test
    fun `bind transportProtocol UDP drops prctl and classifies jdk loader readlink on opt java`() {
        val profileJson =
            """
            {
              "version": 1,
              "behavior": {
                "opens": [],
                "fsWritePaths": [],
                "syscalls": ["BIND", "PRCTL", "READLINK"],
                "execs": [],
                "connects": [],
                "ioUringOps": [],
                "stackProfile": [
                  {
                    "syscall": "BIND",
                    "bindEndpoint": "[::]:0",
                    "transportProtocol": "UDP",
                    "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "sendUdp" }]
                  },
                  {
                    "syscall": "PRCTL",
                    "stackTrace": [{ "className": "<untracked_descendant_thread>", "methodName": "run" }]
                  },
                  {
                    "syscall": "READLINK",
                    "paths": ["/opt", "/opt/java"],
                    "stackTrace": [
                      { "className": "jdk.internal.loader.NativeLibraries", "methodName": "loadLibrary" },
                      { "className": "java.net.ServerSocket", "methodName": "setReuseAddress" },
                      { "className": "com.acme.ParityApp", "methodName": "bindServer" }
                    ]
                  },
                  {
                    "syscall": "READLINK",
                    "paths": ["/opt/java"],
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "directReadlink" }
                    ]
                  }
                ]
              }
            }
            """.trimIndent()

        val obs = SinkSiteReconciler.parseProfileDocumentJson(profileJson)
        assertEquals(3, obs.size, "prctl must be omitted as benign floor syscall")
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM), obs[0].effects)

        val manifest =
            SinkSiteManifest(
                jarName = "parity.jar",
                profileName = "parity",
                canonicalContentSha256 = "0".repeat(64),
                attributionRoots = emptyList(),
                sinkSites = emptyList(),
            )
        val report = SinkSiteReconciler.reconcile(manifest, listOf(obs[1], obs[2]))
        assertEquals(
            "jdk-internal-security-or-loader",
            (report.observations[0] as ReconciledObservation.JdkImplicitPlumbing).ruleId,
        )
        assertTrue(
            report.observations[1] is ReconciledObservation.OutOfModelEscape,
            "Direct app readlink on /opt/java without leading JDK loader frame must fail closed",
        )
    }

    @Test
    fun `honors openFlagsUnknownSymbols preserves bci flags kernel abuse syscalls and narrows plumbing paths`() {
        val profileJson =
            """
            {
              "version": 1,
              "behavior": {
                "fsWritePaths": ["/tmp/rw.dat"],
                "stackProfile": [
                  {
                    "syscall": "OPENAT",
                    "paths": ["/tmp/unknown-flags.dat"],
                    "openFlagsEvidenceValue": 0,
                    "openFlagsUnknownSymbols": ["O_FUTURE_WRITE"],
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString", "bci": 17 }
                    ]
                  },
                  {
                    "syscall": "OPENAT",
                    "paths": ["/tmp/rw.dat"],
                    "stackTrace": [
                      { "className": "com.acme.ParityApp", "methodName": "openRw" }
                    ]
                  },
                  { "syscall": "fork", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "fork" }] },
                  { "syscall": "vfork", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "vfork" }] },
                  { "syscall": "ptrace", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "ptrace" }] },
                  { "syscall": "bpf", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "bpf" }] },
                  { "syscall": "mount", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "mount" }] },
                  { "syscall": "unshare", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "unshare" }] },
                  { "syscall": "setns", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "setns" }] },
                  { "syscall": "chroot", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "chroot" }] },
                  { "syscall": "init_module", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "mod" }] },
                  { "syscall": "kexec_load", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "kexec" }] },
                  { "syscall": "userfaultfd", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "uffd" }] },
                  { "syscall": "memfd_secret", "stackTrace": [{ "className": "com.acme.ParityApp", "methodName": "memfd" }] }
                ]
              }
            }
            """.trimIndent()
        val obs = SinkSiteReconciler.parseProfileDocumentJson(profileJson)
        assertEquals(14, obs.size)
        val expectedRw = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        assertEquals(expectedRw, obs[0].effects)
        assertEquals(17, obs[0].stackTrace.single().bytecodeIndex)
        assertEquals(expectedRw, obs[1].effects)
        assertTrue(obs.drop(2).all { it.effects.isEmpty() })

        val emptyManifest =
            SinkSiteManifest(
                jarName = "p.jar",
                profileName = "p",
                canonicalContentSha256 = "0".repeat(64),
                attributionRoots = emptyList(),
                sinkSites = emptyList(),
            )
        val plumbingBypassAttempts =
            listOf(
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/etc/ssl/certs/../../../etc/shadow"),
                    stackTrace = listOf(RuntimeStackFrame("sun.security.ssl.X509TrustManagerImpl", "load")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/etc/pki/tls/private/server.key"),
                    stackTrace = listOf(RuntimeStackFrame("sun.security.ssl.X509TrustManagerImpl", "load")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/proc/1234/maps"),
                    stackTrace = listOf(RuntimeStackFrame("jdk.internal.misc.VM", "read")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/app/rogue.jar"),
                    stackTrace = listOf(RuntimeStackFrame("java.lang.ClassLoader", "load")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/etc/hosts\u0000ignored"),
                    stackTrace = listOf(RuntimeStackFrame("sun.net.dns.ResolverConfigurationImpl", "load")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/etc/pki/tls/certs/ca-bundle.crt"),
                    stackTrace = listOf(RuntimeStackFrame("sun.security.ssl.X509TrustManagerImpl", "load")),
                ),
                RuntimeObservation(
                    syscall = "openat",
                    effects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                    resources = listOf("/proc/self/status"),
                    stackTrace = listOf(RuntimeStackFrame("jdk.internal.misc.VM", "read")),
                ),
            )
        val report = SinkSiteReconciler.reconcile(emptyManifest, plumbingBypassAttempts)
        assertEquals(5, report.outOfModelEscapes.size)
        assertEquals(2, report.observations.count { it is ReconciledObservation.JdkImplicitPlumbing })

        val badShape = """{"behavior": {"stackProfile": "not-an-array"}}"""
        val ex =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                SinkSiteReconciler.parseProfileDocumentJson(badShape)
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }
}
