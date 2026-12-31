package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class SbobProjectorTest {
    @Test
    fun `shop-shaped RuntimeProfile YAML round-trips including Clause 1_9 unknown fields and JSON codec`(
        @TempDir tempDir: Path,
    ) {
        val yaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            subject: container
            xTopVendor: top-level-extension
            metadata:
              name: checkout-service
              labels:
                sbob/subject-type: container
              annotations:
                sbob/spec-version: "0.4.0"
                sbob/managed-by: User
            spec:
              architectures:
                - amd64
              capabilities: []
              syscalls:
                - read
                - openat
                - newfstatat
              execs:
                - path: /usr/bin/env
                  args:
                    - "⋯⋯"
              opens:
                - path: /etc/ssl/certs/*
                  flags:
                    - O_RDONLY
                    - O_CLOEXEC
              egress:
                - identifier: payment-api
                  type: external
                  dnsNames:
                    - api.payments.example
                  ports:
                    - name: TCP-443
                      protocol: TCP
                      port: 443
              xSpecVendor:
                flag: true
            """.trimIndent()

        val doc = SbobParser.parseRuntimeProfile(yaml)
        assertEquals("checkout-service", doc.metadata.name)
        assertEquals(JsonPrimitive("top-level-extension"), doc.extra["xTopVendor"])

        val roundTripped = SbobParser.parseRuntimeProfile(SbobParser.toYaml(doc))
        assertEquals(doc, roundTripped)

        val jsonText = SbobParser.toJson(doc)
        assertTrue(jsonText.contains("xTopVendor"))
        assertEquals(doc, SbobParser.parseRuntimeProfile(jsonText))

        val yamlFile = tempDir.resolve("shop.sbob.yaml")
        Files.writeString(yamlFile, yaml, StandardCharsets.UTF_8)
        assertEquals(doc, SbobParser.parseRuntimeProfile(yamlFile))

        val stream = ByteArrayInputStream(yaml.toByteArray(StandardCharsets.UTF_8))
        assertEquals(doc, SbobParser.parseRuntimeProfile(stream))
    }

    @Test
    fun `envelope and grouping errors fail loudly`() {
        val wrongKind =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: Pod
            metadata:
              name: bad
            spec: {}
            """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { SbobParser.parseRuntimeProfile(wrongKind) }

        val wrongApi =
            """
            apiVersion: v1
            kind: RuntimeProfile
            metadata:
              name: bad
            spec: {}
            """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { SbobParser.parseRuntimeProfile(wrongApi) }

        val mismatchedSubject =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            subject: host
            metadata:
              name: mismatch
              labels:
                sbob/subject-type: container
            spec: {}
            """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { SbobParser.parseRuntimeProfile(mismatchedSubject) }

        val malformedYaml = "apiVersion: [unclosed"
        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) { SbobParser.parseRuntimeProfile(malformedYaml) }

        val groupedYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            subject: pod
            metadata:
              name: web-pod
            spec:
              containers:
                - name: app
                  syscalls:
                    - read
            """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { SbobParser.projectYaml(groupedYaml) }
        assertThrows(IllegalArgumentException::class.java) { SbobParser.projectYaml(groupedYaml, container = "missing") }

        val ungroupedYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: single
            spec:
              syscalls:
                - read
            """.trimIndent()
        assertThrows(IllegalArgumentException::class.java) { SbobParser.projectYaml(ungroupedYaml, container = "app") }
    }

    @Test
    fun `grouped document projects only selected container and reports governance`() {
        val groupedYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            subject: pod
            metadata:
              name: pod-profile
            spec:
              syscalls:
                - connect
              opens:
                - path: /etc/top-level-ignored
                  flags: [O_RDONLY]
              containers:
                - name: app
                  opens:
                    - path: /etc/app.conf
                      flags: [O_RDONLY]
              initContainers:
                - name: migrate
                  opens:
                    - path: /tmp/migrate
                      flags: [O_WRONLY, O_CREAT]
            """.trimIndent()

        val allowBase =
            WorkerPolicyBuilder
                .denyList()
                .defaultAction(SeccompAction.ACT_ERRNO())
                .build()
        val appProjection = SbobParser.projectYaml(groupedYaml, base = allowBase, container = "app")
        assertFalse(appProjection.report.isGoverningDocument)
        assertTrue(appProjection.report.hasUnenforcedEntries)
        assertTrue(appProjection.report.entries.any { it.category == SbobProjectionCategory.GOVERNANCE })
        assertTrue(appProjection.policy.allowedFsReadPaths.any { it.value == "/etc/app.conf" })
        assertFalse(appProjection.policy.allowedFsReadPaths.any { it.value == "/etc/top-level-ignored" })
        assertFalse(appProjection.policy.isSyscallAllowed(Syscall.CONNECT))

        val initProjection = SbobParser.projectYaml(groupedYaml, base = allowBase, container = "migrate")
        assertTrue(initProjection.policy.allowedFsWritePaths.any { it.value == "/tmp/migrate" })
    }

    @Test
    fun `absent syscalls never kill JVM, floor stays intact despite subtract, and Linux names are lowercase`() {
        val absentSectionsYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: empty-sections
              annotations:
                sbob/managed-by: User
            spec: {}
            """.trimIndent()
        val allowListBase =
            ProcessPolicyBuilder
                .denyList()
                .defaultAction(SeccompAction.ACT_ERRNO())
                .build()
        val emptyProj = SbobParser.projectYaml(absentSectionsYaml, base = allowListBase, denyExecutableMappings = true)
        assertTrue(emptyProj.report.isGoverningDocument)
        assertFalse(emptyProj.policy.definition.allowMmapExec)
        for (floorSys in Policy.JVM_FLOOR_SYSCALLS) {
            assertTrue(emptyProj.policy.isSyscallAllowed(floorSys), "Missing JVM floor syscall $floorSys")
        }
        assertEquals(5, emptyProj.report.entries.count { it.category == SbobProjectionCategory.SECTION_ABSENT })

        val syscallYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: syscall-rules
            spec:
              syscalls:
                - newfstatat
                - OPENAT
                - unknown_future_call
              subtract:
                syscalls:
                  - futex
                  - socket
                  - BAD_UPPER
            """.trimIndent()
        val proj =
            SbobParser.projectYaml(
                syscallYaml,
                base = ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .block(Syscall.OPENAT)
                    .build(),
                denyExecutableMappings = false,
            )
        assertTrue(proj.policy.definition.allowMmapExec)
        assertTrue(proj.policy.isSyscallAllowed(Syscall.FSTATAT))
        assertTrue(proj.policy.isSyscallAllowed(Syscall.FUTEX))
        assertFalse(proj.policy.isSyscallAllowed(Syscall.OPENAT))
        assertFalse(proj.policy.isSyscallAllowed(Syscall.SOCKET))
        assertTrue(
            proj.report.entries.any {
                it.category == SbobProjectionCategory.JVM_FLOOR &&
                    it.disposition == SbobProjectionDisposition.IGNORED
            },
        )
        assertTrue(
            proj.report.entries.any {
                it.category == SbobProjectionCategory.SYSCALL &&
                    it.disposition == SbobProjectionDisposition.NOT_ENFORCED &&
                    "OPENAT" in it.source
            },
        )

        val starYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: star-syscalls
            spec:
              syscalls:
                - "*"
              subtract:
                syscalls:
                  - "*"
            """.trimIndent()
        val starProj = SbobParser.projectYaml(starYaml, base = allowListBase)
        assertTrue(starProj.policy.isSyscallAllowed(Syscall.FUTEX))
        assertFalse(starProj.policy.isSyscallAllowed(Syscall.CONNECT))
        assertTrue(starProj.report.hasWidenedGrants)
    }

    @Test
    fun `Chapter 2 path patterns widen wildcards, skip dead double-ellipsis, preserve dots, and handle hole subtracts`(
        @TempDir tempDir: Path,
    ) {
        val threeDots = "..."
        val unicodeEllipsis = "\u2026"
        val yaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: path-patterns
            spec:
              opens:
                - path: /etc/*
                  flags: [O_RDONLY]
                  processes: [/usr/bin/app]
                - path: /var/log/⋯
                  flags: [O_WRONLY, O_CREAT]
                - path: /tmp/⋯⋯
                  flags: [O_RDONLY]
                - path: /opt/data/$threeDots
                  flags: [O_RDONLY]
                - path: /opt/data/$unicodeEllipsis
                  flags: [O_RDONLY]
                - path: config/local.conf
                  flags: [O_RDWR]
                - path: /etc/secret.txt
                  flags: [O_RDONLY]
                - path: /etc/ignored.flag
                  flags: [O_CLOEXEC]
              subtract:
                opens:
                  - path: /etc/secret.txt
                    flags: [O_RDONLY]
                  - path: /etc/shadow
                  - path: /var/log/*
            """.trimIndent()

        val proj = SbobParser.projectYaml(yaml, baseCwd = tempDir)
        val reads = proj.policy.allowedFsReadPaths.mapTo(linkedSetOf()) { it.value }
        val writes = proj.policy.allowedFsWritePaths.mapTo(linkedSetOf()) { it.value }

        assertTrue("/etc" in reads)
        assertTrue("/opt/data/$threeDots" in reads)
        assertTrue("/opt/data/$unicodeEllipsis" in reads)
        assertTrue(tempDir.resolve("config/local.conf").toString() in reads)
        assertTrue(tempDir.resolve("config/local.conf").toString() in writes)
        assertTrue("/var/log" in writes)
        assertFalse(reads.any { it.contains("⋯⋯") })
        assertFalse(reads.contains("/etc/ignored.flag"))

        val report = proj.report.entries
        assertTrue(report.any { it.category == SbobProjectionCategory.OPEN_CONSTRAINT && it.disposition == SbobProjectionDisposition.WIDENED })
        assertTrue(report.any { it.category == SbobProjectionCategory.OPEN_PATH && it.disposition == SbobProjectionDisposition.WIDENED && "directory inode" in it.detail })
        assertTrue(report.any { it.category == SbobProjectionCategory.OPEN_PATH && it.disposition == SbobProjectionDisposition.WIDENED && "nested paths" in it.detail })
        assertTrue(report.any { it.category == SbobProjectionCategory.OPEN_PATH && it.disposition == SbobProjectionDisposition.NOT_ENFORCED && "⋯⋯" in it.source })
        assertTrue(report.any { it.category == SbobProjectionCategory.OPEN_PATH && it.disposition == SbobProjectionDisposition.IGNORED })
        assertTrue(report.any { it.category == SbobProjectionCategory.SUBTRACT_UNENFORCED && "/etc/shadow" in it.source })
        assertTrue(report.any { it.category == SbobProjectionCategory.SUBTRACT_UNENFORCED && "/var/log/*" in it.source })

        val rootYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: root-pattern
            spec:
              opens:
                - path: /*
                  flags: [O_RDONLY]
            """.trimIndent()
        val withRoot = SbobParser.projectYaml(rootYaml)
        assertTrue("/" in withRoot.policy.allowedFsReadPaths.map { it.value })
        assertTrue(withRoot.report.entries.any { it.category == SbobProjectionCategory.OPEN_PATH && "unrestricted" in it.detail })

        val rootBase = WorkerPolicyBuilder.denyList().allowFsRead("/").build()
        val alreadyRoot = SbobParser.projectYaml(rootYaml, base = rootBase)
        assertEquals(setOf("/"), alreadyRoot.policy.allowedFsReadPaths.mapTo(linkedSetOf()) { it.value })
    }

    @Test
    fun `exec projection grants execute paths, enables execve, ignores arg subtracts, and enforces path-wide subtracts`() {
        val yaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: exec-rules
            spec:
              execs:
                - path: /usr/bin/curl
                  args: ["--silent", "⋯⋯"]
                - path: /bin/sh
                - path: /tmp/⋯⋯
              subtract:
                execs:
                  - path: /usr/bin/curl
                    args: ["--insecure"]
                  - path: /bin/sh
            """.trimIndent()
        val base = ProcessPolicyBuilder.denyList().blockProcessCreation().build()
        val proj = SbobParser.projectYaml(yaml, base = base)

        assertTrue(proj.policy.isSyscallAllowed(Syscall.EXECVE))
        assertTrue(proj.policy.isSyscallAllowed(Syscall.EXECVEAT))
        assertEquals(setOf(SandboxedPath.of("/usr/bin/curl", allowNonExistent = true)), proj.policy.allowedFsExecutePaths)
        assertTrue(
            proj.report.entries.any {
                it.category == SbobProjectionCategory.SUBTRACT_UNENFORCED && "/usr/bin/curl" in it.source
            },
        )
        assertTrue(
            proj.report.entries.any {
                it.category == SbobProjectionCategory.EXEC_PATH &&
                    it.disposition == SbobProjectionDisposition.IGNORED &&
                    "/bin/sh" in it.source
            },
        )
        assertTrue(
            proj.report.entries.any {
                it.category == SbobProjectionCategory.EXEC_PATH &&
                    it.disposition == SbobProjectionDisposition.NOT_ENFORCED &&
                    "/tmp/⋯⋯" in it.source
            },
        )
    }

    @Test
    fun `network projection handles TCP connect and bind ports including 0, avoids empty net mask, and reports non-TCP or unsupported sections`() {
        val tcpYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: network-tcp
            spec:
              capabilities:
                - CAP_NET_BIND_SERVICE
              endpoints:
                - endpoint: ":8080/health"
                  methods: [GET]
                  direction: inbound
              seccompProfile:
                type: RuntimeDefault
              rulePolicies:
                R0001:
                  action: allow
              egress:
                - identifier: api
                  dnsNames: [api.example.com]
                  ports:
                    - protocol: TCP
                      port: 443
                    - protocol: TCP
                      port: 8443
                    - protocol: UDP
                      port: 53
                - identifier: zero-port
                  ports:
                    - protocol: TCP
                      port: 0
              ingress:
                - identifier: http
                  ipAddresses: [10.0.0.1/32]
                  ports:
                    - protocol: TCP
                      port: 8080
              subtract:
                capabilities: [CAP_SYS_ADMIN]
                endpoints:
                  - endpoint: ":8080/admin"
                    methods: [POST]
                    direction: inbound
                egress:
                  - ports:
                      - protocol: TCP
                        port: 8443
                  - dnsNames: [evil.example]
                    ports:
                      - protocol: TCP
                        port: 443
            """.trimIndent()
        val proj = SbobParser.projectYaml(tcpYaml)
        assertEquals(TcpPortPolicy.allow(0, 443), proj.policy.tcpConnectPolicy)
        assertEquals(TcpPortPolicy.allow(8080), proj.policy.tcpBindPolicy)
        assertTrue(proj.report.requiresLandlockNetAbi4)
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.CAPABILITY })
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.ENDPOINT })
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.SECCOMP_PROFILE })
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.RULE_POLICY })
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.NETWORK_UNENFORCED })
        assertTrue(proj.report.entries.any { it.category == SbobProjectionCategory.LANDLOCK_ABI })

        val udpOnlyYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: udp-only
            spec:
              egress:
                - identifier: dns
                  ports:
                    - protocol: UDP
                      port: 53
            """.trimIndent()
        val udpProj = SbobParser.projectYaml(udpOnlyYaml)
        assertEquals(TcpPortPolicy.Unrestricted, udpProj.policy.tcpConnectPolicy)
        assertEquals(TcpPortPolicy.Unrestricted, udpProj.policy.tcpBindPolicy)
        assertFalse(udpProj.report.requiresLandlockNetAbi4)
    }

    @Test
    fun `SbobParser parseToPolicy parses RuntimeProfile YAML and rejects legacy private JSON`(
        @TempDir tempDir: Path,
    ) {
        val yaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: dispatch-yaml
            spec:
              opens:
                - path: /etc/hosts
                  flags: [O_RDONLY]
              syscalls:
                - openat
            """.trimIndent()

        val stringPolicy = SbobParser.parseToPolicy(
            yaml,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        assertTrue(stringPolicy.allowedFsReadPaths.any { it.value == "/etc/hosts" })
        assertTrue(stringPolicy.isSyscallAllowed(Syscall.OPENAT))

        val yamlFile = tempDir.resolve("dispatch.yaml")
        Files.writeString(yamlFile, yaml, StandardCharsets.UTF_8)
        assertTrue(
            SbobParser
                .parseToPolicy(
                    yamlFile,
                    ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
                ).isSyscallAllowed(Syscall.OPENAT),
        )

        yaml.byteInputStream(StandardCharsets.UTF_8).use { stream ->
            val streamPolicy = SbobParser.parseToPolicy(
                stream,
                ProcessPolicyBuilder
                .denyList()
                .blockNetwork()
                .blockProcessCreation()
                .build(),
            )
            assertTrue(streamPolicy.allowedFsReadPaths.any { it.value == "/etc/hosts" })
            assertTrue(streamPolicy.isSyscallAllowed(Syscall.OPENAT))
        }

        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
            SbobParser.parseToPolicy("""{"opens":["/etc/passwd"]}""")
        }
    }
}
