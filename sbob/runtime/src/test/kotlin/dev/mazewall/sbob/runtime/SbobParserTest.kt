package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.restrictFurtherWith
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path

class SbobParserTest {
    private fun profileYaml(
        name: String = "test-profile",
        body: String = "",
    ): String =
        if (body.isBlank()) {
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: $name
            spec: {}
            """.trimIndent()
        } else {
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: $name
            spec:
            """.trimIndent() + "\n" + body.prependIndent("  ")
        }

    @Test
    fun `a base read root cannot become a write root through pruning`(
        @TempDir root: Path,
    ) {
        val base = WorkerPolicyBuilder.denyList().allowFsRead(root.toString()).build()
        val child = root.resolve("learned.txt")
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: "$child"
                        flags: [O_WRONLY]
                    """.trimIndent(),
            )
        val learned = SbobParser.parseToPolicy(yaml, base)
        assertEquals(setOf(child.toString()), learned.allowedFsWritePaths.map { it.value }.toSet())
        assertFalse(learned.allowedFsWritePaths.any { it.value == root.toString() })
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    fun `pruning preserves a learned symlink target and a ceiling excludes outside authority`(
        @TempDir root: Path,
    ) {
        val approved = Files.createDirectory(root.resolve("approved"))
        val outside = Files.writeString(root.resolve("outside.txt"), "owned outside canary")
        val alias = Files.createSymbolicLink(approved.resolve("alias"), outside)
        val base = WorkerPolicyBuilder.denyList().allowFsRead(approved.toString()).build()
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: "$alias"
                        flags: [O_RDONLY]
                    """.trimIndent(),
            )
        val learned = SbobParser.parseToPolicy(yaml, base)
        assertTrue(learned.allowedFsReadPaths.any { it.value == outside.toRealPath().toString() })
        val restricted = learned.restrictFurtherWith(base)
        assertFalse(restricted.allowedFsReadPaths.any { it.value == outside.toString() })
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    fun `pruning learned paths never discards an invalid explicitly requested base resource`(
        @TempDir root: Path,
    ) {
        val missing = root.resolve("explicitly-required.txt")
        val base =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead(root.toString())
                .allowFsRead(SandboxedPath.of(missing.toString(), allowNonExistent = true))
                .build()
        val learned = SbobParser.parseToPolicy(profileYaml(), base)
        assertTrue(SandboxedPath.of(missing.toString(), allowNonExistent = true) in learned.allowedFsReadPaths)
        assertFalse(Files.exists(missing))
        assertThrows(java.nio.file.NoSuchFileException::class.java) {
            SandboxedPath.of(missing.toString(), allowNonExistent = false)
        }
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    fun `learned children already covered by explicit base roots do not require stale files`(
        @TempDir root: Path,
    ) {
        val base =
            WorkerPolicyBuilder
                .denyList()
                .allowFsRead(root.toString())
                .allowFsWrite(root.toString())
                .build()
        val child = root.resolve("absent-next-run.txt")
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: "$child"
                        flags: [O_RDWR]
                    syscalls:
                      - openat
                    """.trimIndent(),
            )
        val learned = SbobParser.parseToPolicy(yaml, base)
        assertFalse(Files.exists(child), "Policy preparation must not create the learned file")
        assertEquals(setOf(root.toRealPath().toString()), learned.allowedFsReadPaths.map { it.value }.toSet())
        assertEquals(setOf(root.toRealPath().toString()), learned.allowedFsWritePaths.map { it.value }.toSet())
        learned.allowedFsReadPaths.forEach { assertTrue(Files.exists(Path.of(it.value))) }
        learned.allowedFsWritePaths.forEach { assertTrue(Files.exists(Path.of(it.value))) }
    }

    @Test
    fun `test parsing simple sbob yaml`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /etc/hostname
                        flags: [O_RDONLY]
                      - path: /tmp/foo/bar
                        flags: [O_RDONLY]
                      - path: /tmp/write.txt
                        flags: [O_WRONLY, O_CREAT]
                    syscalls:
                      - open
                      - write
                      - connect
                    """.trimIndent(),
            )

        val base = ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build()
        val policy = SbobParser.parseToPolicy(yaml, base)

        assertEquals(SeccompAction.ACT_ALLOW, policy.defaultAction)
        assertTrue(policy.isSyscallAllowed(Syscall.OPEN))
        assertTrue(policy.isSyscallAllowed(Syscall.WRITE))
        assertTrue(policy.isSyscallAllowed(Syscall.CONNECT))

        assertTrue(policy.allowedFsReadPaths.any { it.value == "/etc/hostname" })
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/tmp/foo/bar" })
        assertTrue(policy.allowedFsWritePaths.any { it.value == "/tmp/write.txt" })
    }

    @Test
    fun `test parsing from file`(
        @TempDir tempDir: Path,
    ) {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /etc/hosts
                        flags: [O_RDONLY]
                    syscalls:
                      - openat
                    """.trimIndent(),
            )
        val file = tempDir.resolve("sbob.yaml")
        Files.writeString(file, yaml)

        val policy = SbobParser.parseToPolicy(
            file,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/etc/hosts" })
        assertTrue(policy.isSyscallAllowed(Syscall.OPENAT))
    }

    @Test
    fun `test parsing from stream`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /etc/hosts
                        flags: [O_RDONLY]
                    syscalls:
                      - open
                    """.trimIndent(),
            )
        val stream = ByteArrayInputStream(yaml.toByteArray())
        val policy = SbobParser.parseToPolicy(
            stream,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/etc/hosts" })
        assertTrue(policy.isSyscallAllowed(Syscall.OPEN))
    }

    @Test
    fun `test parsing with allow list base`() {
        val yaml =
            profileYaml(
                body =
                    """
                    syscalls:
                      - open
                      - read
                    """.trimIndent(),
            )
        val base =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ERRNO())
                .allow(Syscall.WRITE)
                .build()
        val policy = SbobParser.parseToPolicy(yaml, base)

        assertEquals(SeccompAction.ACT_ERRNO(), policy.defaultAction)
        assertTrue(policy.isSyscallAllowed(Syscall.OPEN))
        assertTrue(policy.isSyscallAllowed(Syscall.READ))
        assertTrue(policy.isSyscallAllowed(Syscall.WRITE))
    }

    @Test
    fun `test escaped json strings`() {
        val json =
            """
            {
              "apiVersion": "profiles.sbob/v1beta1",
              "kind": "RuntimeProfile",
              "metadata": { "name": "escaped-strings" },
              "spec": {
                "opens": [
                  { "path": "/tmp/space\\path", "flags": ["O_RDONLY"] },
                  { "path": "/tmp/quote\"path", "flags": ["O_RDONLY"] }
                ]
              }
            }
            """.trimIndent()
        val policy = SbobParser.parseToPolicy(json)
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/tmp/space\\path" })
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/tmp/quote\"path" })
    }

    @Test
    fun `test subpath pruning`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /tmp
                        flags: [O_RDONLY]
                      - path: /tmp/foo
                        flags: [O_RDONLY]
                      - path: /var/log
                        flags: [O_RDONLY]
                      - path: /var/log/app.log
                        flags: [O_RDONLY]
                    """.trimIndent(),
            )

        val policy = SbobParser.parseToPolicy(yaml)

        val readPaths = policy.allowedFsReadPaths.map { it.value }.toSet()
        assertEquals(setOf("/tmp", "/var/log"), readPaths)
    }

    @Test
    fun `test path pruning does not over-match siblings`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /etc/hosts
                        flags: [O_RDONLY]
                      - path: /etc/hostname
                        flags: [O_RDONLY]
                    """.trimIndent(),
            )

        val policy = SbobParser.parseToPolicy(yaml)
        val readPaths = policy.allowedFsReadPaths.map { it.value }.toSet()
        assertEquals(setOf("/etc/hosts", "/etc/hostname"), readPaths)
    }

    @Test
    fun `test parsing empty sbob`() {
        val policy = SbobParser.parseToPolicy(profileYaml())
        assertTrue(policy.allowedFsReadPaths.isEmpty())
        assertTrue(policy.allowedFsWritePaths.isEmpty())
    }

    @Test
    fun `test invalid syscall name ignored`() {
        val yaml =
            profileYaml(
                body =
                    """
                    syscalls:
                      - invalid_syscall
                      - open
                    """.trimIndent(),
            )
        val policy = SbobParser.parseToPolicy(
            yaml,
            ProcessPolicyBuilder
            .denyList()
            .blockNetwork()
            .blockProcessCreation()
            .build(),
        )
        assertTrue(policy.isSyscallAllowed(Syscall.OPEN))
    }

    @Test
    fun `SBoB removes an observed syscall from an allow-by-default blacklist`() {
        val blacklist =
            ProcessPolicyBuilder
                .denyList()
                .denyExecutableMappings()
                .defaultAction(SeccompAction.ACT_ALLOW)
                .block(Syscall.EXECVE)
                .build()

        val yaml =
            profileYaml(
                body =
                    """
                    syscalls:
                      - execve
                      - unknown_syscall
                    """.trimIndent(),
            )
        val policy = SbobParser.parseToPolicy(yaml, blacklist)

        assertFalse(policy.syscallActions.containsKey(Syscall.EXECVE))
    }

    @ParameterizedTest(name = "malformed SBoB variant {index} is rejected")
    @ValueSource(
        strings = [
            """{"key": "val""",
            """{"key": ["val"]""",
            """{"key" ["val"]}""",
            """{"key": "val"} junk""",
            """{"key": "val", , "key2": "val2"}""",
            ":\n  - bad",
        ],
    )
    fun `malformed SBoB manifests are rejected`(input: String) {
        assertThrows(Exception::class.java) { SbobParser.parseToPolicy(input) }
    }

    @ParameterizedTest(name = "legacy private JSON variant {index} is rejected")
    @ValueSource(
        strings = [
            "{}",
            """{"opens":["/etc/passwd"]}""",
            """{"syscalls":["openat"]}""",
            """{"fsWritePaths":["/tmp/x"]}""",
        ],
    )
    fun `legacy private BillOfBehavior JSON is rejected across entry points`(legacyJson: String) {
        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) { SbobParser.parseToPolicy(legacyJson) }
        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) { SbobParser.parseRuntimeProfile(legacyJson) }
        assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) { SbobParser.projectYaml(legacyJson) }
    }

    @Test
    fun `relative SBoB paths require an explicit working directory and resolve beneath it`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: config/settings.json
                        flags: [O_RDONLY]
                    """.trimIndent(),
            )
        assertThrows(IllegalArgumentException::class.java) {
            SbobParser.parseToPolicy(yaml)
        }

        val policy =
            SbobParser.parseToPolicy(
                yaml,
                baseCwd = Path.of("/opt/app"),
            )

        assertTrue(policy.allowedFsReadPaths.any { it.value == "/opt/app/config/settings.json" })
    }

    @Test
    fun `SBoB normalizes paths before pruning covered descendants`() {
        val yaml =
            profileYaml(
                body =
                    """
                    opens:
                      - path: /etc
                        flags: [O_RDONLY]
                      - path: /etc/passwd
                        flags: [O_RDONLY]
                      - path: /var/log
                        flags: [O_RDONLY]
                      - path: /var/log/syslog
                        flags: [O_RDONLY]
                      - path: /tmp/../tmp/foo
                        flags: [O_RDONLY]
                    """.trimIndent(),
            )
        val policy = SbobParser.parseToPolicy(yaml)

        assertEquals(setOf("/etc", "/var/log", "/tmp/foo"), policy.allowedFsReadPaths.map { it.value }.toSet())
    }

    @Test
    fun `test complex json structures with unknown fields`() {
        val json = """
            {
                "apiVersion": "profiles.sbob/v1beta1",
                "kind": "RuntimeProfile",
                "metadata": {
                    "name": "complex-json",
                    "extra_meta": { "key": "value" }
                },
                "extra_root": [ [ "a", "b" ], { "boolean_val": true, "null_val": null, "int_val": 12345 } ],
                "spec": {
                    "opens": [
                        { "path": "/tmp/app_data_[1]/cache", "flags": ["O_RDONLY"] },
                        { "path": "/tmp/\"escaped\"", "flags": ["O_WRONLY"] },
                        { "path": "/tmp/\\slash", "flags": ["O_WRONLY"] },
                        { "path": "/tmp/\n\r\t\b\f\/foo", "flags": ["O_WRONLY"] }
                    ]
                }
            }
        """.trimIndent()

        val policy = SbobParser.parseToPolicy(json)
        assertTrue(policy.allowedFsReadPaths.any { it.value == "/tmp/app_data_[1]/cache" })
        assertTrue(policy.allowedFsWritePaths.any { it.value == "/tmp/\"escaped\"" })
        assertTrue(policy.allowedFsWritePaths.any { it.value == "/tmp/\\slash" })
        assertTrue(policy.allowedFsWritePaths.any { it.value == "/tmp/\n\r\t\b\u000C/foo" })
    }

    @Test
    fun `test that SbobParser contains Landlock symlink swapping warning KDoc`() {
        var rootDir = java.io.File(".").absoluteFile
        while (rootDir.parentFile != null && !java.io.File(rootDir, "enforcer").exists()) {
            rootDir = rootDir.parentFile
        }

        val sbobParserFile = java.io.File(rootDir, "sbob/runtime/src/main/kotlin/dev/mazewall/sbob/runtime/SbobParser.kt")
        assertTrue(sbobParserFile.exists(), "SbobParser.kt should be found at ${sbobParserFile.absolutePath}")

        val content = sbobParserFile.readText()
        assertTrue(content.contains("symlink swapping"), "SbobParser.kt should document symlink swapping incompatibility")
        assertTrue(content.contains("Capistrano"), "SbobParser.kt should document Capistrano-style deployments")
        assertTrue(content.contains("umbrella directory"), "SbobParser.kt should recommend profiling the parent umbrella directory")
    }
}
