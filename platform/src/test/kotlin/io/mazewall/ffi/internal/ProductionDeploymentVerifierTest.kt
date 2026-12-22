package io.mazewall.ffi.internal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Optional
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ProductionDeploymentVerifierTest {
    @Suppress("unused")
    private class ValidFixture {
        companion object {
            @JvmStatic
            fun main(args: Array<String>) = Unit
        }
    }

    @Suppress("unused")
    private class ValidBridge {
        companion object {
            @JvmStatic
            fun run(args: Array<String>) = Unit
        }
    }

    @Suppress("unused")
    private class BadFixtureReturn {
        companion object {
            @JvmStatic
            fun main(args: Array<String>): Int = 0
        }
    }

    @Suppress("unused")
    private class NonStaticBridge {
        fun run(args: Array<String>) = Unit
    }

    @Test
    fun `checkRequiredFlags accepts unique matches and rejects missing or duplicate flags`() {
        val required = listOf("-Xshare:off", "-XX:+DisableAttachMechanism")
        ProductionDeploymentVerifier.checkRequiredFlags(
            listOf("-Xmx64m", "-Xshare:off", "-XX:+DisableAttachMechanism"),
            required,
            true,
        )

        val missing = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkRequiredFlags(listOf("-Xshare:off"), required, true)
        }
        assertTrue(missing.message.orEmpty().contains("-XX:+DisableAttachMechanism"))

        val hidden = assertFailsWith<UnsupportedOperationException> {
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

        val forbiddenArgs = listOf(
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
            val ex = assertFailsWith<UnsupportedOperationException>("expected rejection for $arg") {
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

        val ex = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.sha256File(file, 4L, "too large")
        }
        assertEquals("too large", ex.message)
    }

    @Test
    fun `checkFixtureSignature and checkBridgeSignature validate public static void methods`() {
        ProductionDeploymentVerifier.checkFixtureSignature(ValidFixture::class.java)
        ProductionDeploymentVerifier.checkBridgeSignature(ValidBridge::class.java)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkFixtureSignature(BadFixtureReturn::class.java)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkBridgeSignature(NonStaticBridge::class.java)
        }
    }

    @Test
    fun `buildNativeProjectionV1 formats roles and rejects invalid profiles routes and artifacts`() {
        val baseRoles = listOf(
            "agent",
            "java",
            "libjvm",
            "libjava",
            "libnio",
            "libc",
            "loader",
            "libstdc++",
            "libgcc_s",
            "libm",
            "libdl",
            "libpthread",
            "librt",
            "libnet",
            "libjli",
            "libjimage",
            "libmanagement",
            "libmanagement_ext",
            "libsyslookup",
            "libzip",
            "libsimdsort",
            "libinstrument",
        )
        val artifacts = baseRoles.associateWith { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/opt/$role.so", "00".repeat(32), "aabbccdd", "sha256:" + "11".repeat(32))
        }

        val closed = ProductionDeploymentVerifier.buildNativeProjectionV1(
            artifacts,
            "v1",
            LiveStackBootstrap.Profile.CLOSED_V1,
            true,
            3,
            false,
            false,
            false,
        )
        assertEquals(listOf("v1", "closed", "zip-absent", "simd-absent", "3"), closed.take(5))
        assertEquals(5 + 18 * 3, closed.size)

        val retransform = ProductionDeploymentVerifier.buildNativeProjectionV1(
            artifacts,
            "v1",
            LiveStackBootstrap.Profile.RETRANSFORM_TEST_V1,
            false,
            1,
            true,
            true,
            true,
        )
        assertEquals(listOf("v1", "retransform", "zip-present", "simd-present", "1"), retransform.take(5))
        assertTrue(retransform.contains("libsyslookup"))
        assertTrue(retransform.contains("libzip"))
        assertTrue(retransform.contains("libsimdsort"))
        assertTrue(retransform.contains("libinstrument"))

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.RETRANSFORM_TEST_V1, true, 1, false, false, false)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 0, false, false, false)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 4, false, false, false)
        }

        val badPath = artifacts + ("agent" to LiveStackBootstrap.ArtifactIdentity("agent", "/opt/../agent.so", "00".repeat(32), "aabbccdd", "ev"))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(badPath, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 1, false, false, false)
        }

        val badBuildId = artifacts + ("agent" to LiveStackBootstrap.ArtifactIdentity("agent", "/opt/agent.so", "00".repeat(32), "XYZ", "ev"))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(badBuildId, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 1, false, false, false)
        }
    }

    @Test
    fun `checkManagedPrefix validates role sets optional zip simd classpath order and path structure`() {
        val baseNative = listOf("agent", "java")
        val allRoles = baseNative + ProductionDeploymentVerifier.MANAGED_ROLES
        val artifactsList = allRoles.map { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/managed/$role.jar", "00".repeat(32), "sha256:" + "00".repeat(32), "ev")
        }
        val artifactsMap = artifactsList.associateBy { it.role }
        val classpath = ProductionDeploymentVerifier.MANAGED_ROLES.map { "/managed/$it.jar" }
        val identity = LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "sha256:" + "11".repeat(32),
            artifactsList,
            listOf("-Xshare:off"),
            classpath,
            "helper",
            listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0x10)),
            listOf(LiveStackBootstrap.DependencyTarget("libnio", 0x20, "libc", 0x30)),
            listOf(2, 257),
            Optional.empty(),
        )

        ProductionDeploymentVerifier.checkManagedPrefix(identity, artifactsMap, classpath, baseNative, false)

        val withZip = artifactsList + LiveStackBootstrap.ArtifactIdentity("libzip", "/managed/libzip.so", "00".repeat(32), "aabb", "ev")
        val identityWithZip = LiveStackBootstrap.LiveDeploymentIdentity(
            identity.profile,
            identity.variant,
            identity.sourceEvidenceId,
            withZip,
            identity.effectiveVmArguments,
            classpath,
            identity.helperArtifactId,
            identity.bindingTargets,
            identity.dependencyTargets,
            identity.routeSubset,
            identity.retransformFixture,
        )
        ProductionDeploymentVerifier.checkManagedPrefix(identityWithZip, withZip.associateBy { it.role }, classpath, baseNative, true)

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedPrefix(identity, artifactsMap, classpath.reversed(), baseNative, false)
        }

        val badRoles = allRoles.map { role ->
            val p = if (role == "helper") "/managed/../helper.jar" else "/managed/$role.jar"
            LiveStackBootstrap.ArtifactIdentity(role, p, "00".repeat(32), "aabb", "ev")
        }
        val badCp = ProductionDeploymentVerifier.MANAGED_ROLES.map { if (it == "helper") "/managed/../helper.jar" else "/managed/$it.jar" }
        val badIdentity = LiveStackBootstrap.LiveDeploymentIdentity(
            identity.profile,
            identity.variant,
            identity.sourceEvidenceId,
            badRoles,
            identity.effectiveVmArguments,
            badCp,
            identity.helperArtifactId,
            identity.bindingTargets,
            identity.dependencyTargets,
            identity.routeSubset,
            identity.retransformFixture,
        )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedPrefix(badIdentity, badRoles.associateBy { it.role }, badCp, baseNative, false)
        }
    }
}
