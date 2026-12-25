package io.mazewall.ffi.internal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Optional
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ProductionDeploymentVerifierTest {
    private val coreWitnesses =
        arrayOf(
            "io.mazewall.ffi.internal.LiveStackBootstrap",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
        )

    private val requiredV2Flags =
        listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "--enable-native-access=ALL-UNNAMED",
        )

    @Test
    fun `checkRequiredFlags accepts unique matches and rejects missing or duplicate flags`() {
        val required = listOf("-Xshare:off", "-XX:+DisableAttachMechanism")
        ProductionDeploymentVerifier.checkRequiredFlags(
            listOf("-Xmx64m", "-Xshare:off", "-XX:+DisableAttachMechanism"),
            required,
            true,
        )

        val missing =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.checkRequiredFlags(listOf("-Xshare:off"), required, true)
            }
        assertTrue(missing.message.orEmpty().contains("-XX:+DisableAttachMechanism"))

        val hidden =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.checkRequiredFlags(listOf("-Xshare:off"), required, false)
            }
        assertEquals("live deployment: required flag", hidden.message)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkRequiredFlags(
                listOf("-Xshare:off", "-Xshare:off", "-XX:+DisableAttachMechanism"),
                required,
                true,
            )
        }
    }

    @Test
    fun `checkNoForbiddenVmArguments rejects overrides and respects allowJavaAgent`() {
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(
            listOf("-Xshare:off", "-XX:+DisableAttachMechanism"),
            false,
            "forbidden",
        )
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(
            listOf("-javaagent:/opt/agent.jar"),
            true,
            "forbidden",
        )

        val forbiddenArgs =
            listOf(
                "-XX:-DisableAttachMechanism",
                "-XX:+EnableDynamicAgentLoading",
                "-XX:+EnableJVMCI",
                "-Xshare:on",
                "-Xshare:auto",
                "-p",
                "-agentlib:jdwp",
                "-Xrunhprof",
                "-XX:SharedArchiveFile=/tmp/a.jsa",
                "-Djava.system.class.loader=com.example.Loader",
                "--patch-module=java.base=/tmp",
                "--module-path=/tmp",
                "-p=/tmp",
                "-Xbootclasspath/a:/tmp",
            )
        for (arg in forbiddenArgs) {
            val ex =
                assertFailsWith<UnsupportedOperationException>("expected rejection for $arg") {
                    ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf(arg), false, "rejected:$arg")
                }
            assertEquals("rejected:$arg", ex.message)
        }

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf("-javaagent:/opt/a.jar"), false, "no-agent")
        }
    }

    @Test
    fun `sha256File hashes content and enforces maxBytes`(
        @TempDir dir: Path,
    ) {
        val file = dir.resolve("payload.bin")
        val content = "mazewall-verifier-sha256".encodeToByteArray()
        Files.write(file, content)
        val expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content))

        assertEquals(expected, ProductionDeploymentVerifier.sha256File(file, 1024L, "too large"))
        assertEquals(expected, ProductionDeploymentVerifier.sha256File(file, -1L, "too large"))

        val ex =
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.sha256File(file, 4L, "too large")
            }
        assertEquals("too large", ex.message)
    }

    @Test
    fun `measureClasspath rejects duplicates aliases and manifest Class-Path`(
        @TempDir dir: Path,
    ) {
        val jar1 = writeJar(dir.resolve("a.jar"), entries = mapOf("pkg/Foo.class" to byteArrayOf(1)))
        val jar2 = writeJar(dir.resolve("b.jar"), entries = mapOf("pkg/Foo.class" to byteArrayOf(2)))
        val manifestJar = writeJar(dir.resolve("c.jar"), manifestClassPath = "a.jar")

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jar1.toString(), jar1.toString()), mutableListOf(), mutableListOf())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jar1.toString(), jar2.toString()), mutableListOf(), mutableListOf())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(manifestJar.toString()), mutableListOf(), mutableListOf())
        }
    }

    @Test
    fun `validateAndCopyProjection rejects NUL oversized and excess fields`() {
        val valid = listOf("mazewall-observed-java/2", "CLOSED_V1", "ONLY")
        assertEquals(valid, ProductionDeploymentVerifier.validateAndCopyProjection(valid).toList())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("bad\u0000field"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("x".repeat(4097)))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(List(2049) { "x" })
        }
    }

    @Test
    fun `observeCheckedV2 rejects non-Linux non-amd64 blank runtime and bad routes`(
        @TempDir dir: Path,
    ) {
        val agent = Files.write(dir.resolve("libmazewall_live_stack.so"), byteArrayOf(1)).toRealPath()
        val id =
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "sha256:${"a".repeat(64)}",
                listOf(LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "a".repeat(64), "ab", "src")),
                requiredV2Flags + "-agentpath:$agent=live-stack=only",
                listOf(agent.toString(), agent.toString()),
                "helper",
                emptyList(),
                emptyList(),
                listOf(2, 257),
                Optional.empty(),
            )
        val badOs = env(dir, osName = "Darwin", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badOs)
        }
        val badArch = env(dir, osArch = "aarch64", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badArch)
        }
        val blankVersion = env(dir, runtimeVersion = "", args = id.effectiveVmArguments())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, blankVersion)
        }
        val badAgent = env(dir, args = requiredV2Flags)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, coreWitnesses, badAgent)
        }
    }

    private fun env(
        dir: Path,
        runtimeVersion: String = "25.0.0",
        vmName: String = "OpenJDK 64-Bit Server VM",
        vendor: String = "Ubuntu",
        osName: String = "Linux",
        osArch: String = "amd64",
        args: List<String> = requiredV2Flags,
        classpath: List<String> = emptyList(),
    ): ProductionDeploymentVerifier.ObservationEnv =
        ProductionDeploymentVerifier.ObservationEnv(
            runtimeVersion,
            vmName,
            vendor,
            osName,
            osArch,
            dir.toRealPath(),
            args,
            classpath,
            ProductionDeploymentVerifier.WitnessLookup { name -> Class.forName(name, false, ClassLoader.getSystemClassLoader()) },
        )

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray> = emptyMap(),
        manifestClassPath: String? = null,
    ): Path {
        val manifest =
            Manifest().apply {
                mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
                if (manifestClassPath != null) mainAttributes[Attributes.Name.CLASS_PATH] = manifestClassPath
            }
        JarOutputStream(Files.newOutputStream(path), manifest).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        return path.toRealPath()
    }
}
