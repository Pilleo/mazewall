package io.mazewall.ffi.internal

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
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

    @ParameterizedTest
    @ValueSource(
        strings = [
            "relative/agent.so",
            "/opt/agent.so/",
            "/opt//agent.so",
            "/opt/a\u0000b.so",
            "/opt/./agent.so",
            "/opt/../agent.so",
        ],
    )
    fun `buildNativeProjectionV1 rejects invalid projectionPath forms`(badPath: String) {
        val artifacts = projectionArtifacts().toMutableMap()
        artifacts["agent"] = LiveStackBootstrap.ArtifactIdentity("agent", badPath, "00".repeat(32), "aabb", "ev")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 1, false, false, false)
        }
    }

    @Test
    fun `buildNativeProjectionV1 rejects projectionPath over 4096 bytes and bad projectionBuild`() {
        val artifacts = projectionArtifacts().toMutableMap()
        val overAscii = "/" + "a".repeat(4096)
        val overUtf8 = "/" + "\u00e9".repeat(2050)
        for (path in listOf(overAscii, overUtf8)) {
            artifacts["agent"] = LiveStackBootstrap.ArtifactIdentity("agent", path, "00".repeat(32), "aabb", "ev")
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 1, false, false, false)
            }
        }
        val badBuilds = listOf("", "a", "abc", "a".repeat(130), "00zz")
        for (build in badBuilds) {
            artifacts["agent"] = LiveStackBootstrap.ArtifactIdentity("agent", "/opt/agent.so", "00".repeat(32), build, "ev")
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.buildNativeProjectionV1(artifacts, "v1", LiveStackBootstrap.Profile.CLOSED_V1, true, 1, false, false, false)
            }
        }
    }

    @Test
    fun `checkManagedPrefix handles libsimdsort duplicates missing roles and bad paths`() {
        val baseNative = listOf("agent", "java")
        val allRoles = baseNative + ProductionDeploymentVerifier.MANAGED_ROLES
        val baseList = allRoles.map { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/managed/$role.jar", "00".repeat(32), "sha256:" + "00".repeat(32), "ev")
        }
        val classpath = ProductionDeploymentVerifier.MANAGED_ROLES.map { "/managed/$it.jar" }
        val withSimd = baseList + LiveStackBootstrap.ArtifactIdentity("libsimdsort", "/managed/libsimdsort.so", "00".repeat(32), "aabb", "ev")
        ProductionDeploymentVerifier.checkManagedPrefix(
            identityWith(withSimd, classpath),
            withSimd.associateBy { it.role },
            classpath,
            baseNative,
            true,
        )

        val duplicate = baseList + LiveStackBootstrap.ArtifactIdentity("helper", "/managed/helper.jar", "00".repeat(32), "aabb", "ev")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedPrefix(
                identityWith(duplicate, classpath),
                baseList.associateBy { it.role },
                classpath,
                baseNative,
                false,
            )
        }

        val missing = baseList.drop(1)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedPrefix(
                identityWith(missing, classpath),
                missing.associateBy { it.role },
                classpath,
                baseNative,
                false,
            )
        }

        for (bad in listOf("/managed/helper.jar/", "/managed//helper.jar", "/managed/a\u0000b.jar", "/managed/./helper.jar")) {
            val badList = baseList.map { if (it.role == "helper") LiveStackBootstrap.ArtifactIdentity("helper", bad, it.sha256, it.buildId, it.sourceBuildEvidenceId) else it }
            val badCp = ProductionDeploymentVerifier.MANAGED_ROLES.map { if (it == "helper") bad else "/managed/$it.jar" }
            assertFailsWith<UnsupportedOperationException> {
                ProductionDeploymentVerifier.checkManagedPrefix(
                    identityWith(badList, badCp),
                    badList.associateBy { it.role },
                    badCp,
                    baseNative,
                    false,
                )
            }
        }
    }

    @Test
    fun `checkAgentArgument validates uniqueness suffix and canonical path`(
        @TempDir dir: Path,
    ) {
        val agent = Files.writeString(dir.resolve("libagent.so"), "agent").toRealPath()
        val symlink = dir.resolve("agent-link.so")
        Files.createSymbolicLink(symlink, agent)
        val other = Files.writeString(dir.resolve("other.so"), "other").toRealPath()
        val agentArt = LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "00".repeat(32), "aa", "ev")
        val id = identityWith(listOf(agentArt), emptyList())

        ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:$agent=live-stack=only"))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(identityWith(emptyList(), emptyList()), listOf("-agentpath:$agent=live-stack=only"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(identityWith(listOf(agentArt, agentArt), emptyList()), listOf("-agentpath:$agent=live-stack=only"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-Xmx64m"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:$agent=live-stack=only", "-agentpath:$other=live-stack=only"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:$agent=live-stack=shared"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:$symlink=live-stack=only"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:rel/libagent.so=live-stack=only"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkAgentArgument(id, listOf("-agentpath:$other=live-stack=only"))
        }
    }

    @Test
    fun `measureClasspath detects manifest Class-Path duplicate classes and aliases`(
        @TempDir dir: Path,
    ) {
        val jarA = createJar(dir.resolve("a.jar"), entries = mapOf("module-info.class" to byteArrayOf(1), "pkg/A.class" to byteArrayOf(2)))
        val jarB = createJar(dir.resolve("b.jar"), entries = mapOf("module-info.class" to byteArrayOf(3), "pkg/B.class" to byteArrayOf(4)))
        val paths = ArrayList<Path>()
        val hashes = ArrayList<String>()
        ProductionDeploymentVerifier.measureClasspath(listOf(jarA.toString(), jarB.toString()), paths, hashes)
        assertEquals(listOf(jarA, jarB), paths)
        assertEquals(2, hashes.size)

        val jarManifest = createJar(dir.resolve("cp.jar"), classPathAttr = "other.jar")
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jarManifest.toString()), ArrayList(), ArrayList())
        }

        val jarDup = createJar(dir.resolve("dup.jar"), entries = mapOf("pkg/A.class" to byteArrayOf(5)))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jarA.toString(), jarDup.toString()), ArrayList(), ArrayList())
        }

        val alias = dir.resolve("alias.jar")
        Files.createSymbolicLink(alias, jarA)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(alias.toString()), ArrayList(), ArrayList())
        }
        val hardLink = dir.resolve("hard.jar")
        Files.createLink(hardLink, jarA)
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(jarA.toString(), hardLink.toString()), ArrayList(), ArrayList())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf(dir.toString()), ArrayList(), ArrayList())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.measureClasspath(listOf("relative.jar"), ArrayList(), ArrayList())
        }
    }

    @Test
    fun `validateAndCopyProjection and appendObservedHeader enforce bounds and canonical javaHome`(
        @TempDir dir: Path,
    ) {
        val copied = ProductionDeploymentVerifier.validateAndCopyProjection(listOf("alpha", "beta"))
        assertEquals(listOf("alpha", "beta"), copied.toList())
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("bad\u0000field"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(listOf("x".repeat(4097)))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(List(2049) { "a" })
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.validateAndCopyProjection(List(65) { "x".repeat(4096) })
        }

        val home = Files.createDirectory(dir.resolve("jdk")).toRealPath()
        val linkHome = dir.resolve("jdk-link")
        Files.createSymbolicLink(linkHome, home)
        val out = ArrayList<String>()
        ProductionDeploymentVerifier.appendObservedHeader(
            out,
            "mazewall-observed-java/1",
            listOf("25.0.5+8-LTS", "OpenJDK 64-Bit Server VM", "Eclipse Adoptium", "Linux", "amd64"),
            home,
            listOf("-Xshare:off"),
            listOf(dir.resolve("a.jar")),
            listOf("00".repeat(32)),
        )
        assertEquals(listOf("mazewall-observed-java/1", "CLOSED_V1", "ONLY"), out.take(3))
        assertTrue(out.contains(home.toString()))

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.appendObservedHeader(ArrayList(), "v1", emptyList(), linkHome, emptyList(), emptyList(), emptyList())
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.appendObservedHeader(ArrayList(), "v1", emptyList(), Path.of("relative/jdk"), emptyList(), emptyList(), emptyList())
        }
    }

    @Test
    fun `observeChecked validates runtime args routes classpath and witnesses`(
        @TempDir dir: Path,
    ) {
        val home = Files.createDirectory(dir.resolve("jdk")).toRealPath()
        val agent = Files.writeString(dir.resolve("libagent.so"), "a").toRealPath()
        val jars = (0 until 7).map { i -> createJar(dir.resolve("j$i.jar"), entries = mapOf("p/C$i.class" to byteArrayOf(i.toByte()))) }
        val baseArgs = listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "-agentpath:$agent=live-stack=only",
        )
        val agentArt = LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "00".repeat(32), "aa", "ev")
        val id = identityWith(listOf(agentArt), jars.map { it.toString() }, routes = listOf(2, 257))
        val baseEnv = pinnedEnv(home, baseArgs, jars.map { it.toString() }) { String::class.java }

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(id, envWith(baseEnv, runtimeVersion = "21"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(id, envWith(baseEnv, vmArguments = List(129) { "-Xshare:off" }))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(identityWith(listOf(agentArt), jars.map { it.toString() }, routes = listOf(2)), baseEnv)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(id, envWith(baseEnv, classpath = jars.drop(1).map { it.toString() }))
        }
        val loaderFail = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(id, baseEnv)
        }
        assertEquals("live deployment: witness loader/module", loaderFail.message)

        val srcFail = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeChecked(id, envWith(baseEnv) { LiveStackBootstrap::class.java })
        }
        assertEquals("live deployment: witness source", srcFail.message)
    }

    @Test
    fun `observeCheckedV2 validates inputs witness names runtime routes and witnesses`(
        @TempDir dir: Path,
    ) {
        val home = Files.createDirectory(dir.resolve("jdk")).toRealPath()
        val agent = Files.writeString(dir.resolve("libagent.so"), "a").toRealPath()
        val jars = (0 until 2).map { i -> createJar(dir.resolve("v2_$i.jar"), entries = mapOf("p/V$i.class" to byteArrayOf(i.toByte()))) }
        val v2Args = listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "--enable-native-access=ALL-UNNAMED",
            "-agentpath:$agent=live-stack=only",
        )
        val core = arrayOf(
            "io.mazewall.ffi.internal.LiveStackBootstrap",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
        )
        val agentArt = LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "00".repeat(32), "aa", "ev")
        val id = identityWith(listOf(agentArt), jars.map { it.toString() }, routes = listOf(2, 257))
        val env = pinnedEnv(home, v2Args, jars.map { it.toString() }) { String::class.java }

        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(null, core, env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core.take(4).toTypedArray(), env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, Array(65) { "w$it" }, env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core.drop(1).toTypedArray() + " ", env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core.drop(1).toTypedArray() + core[0], env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core.drop(1).toTypedArray() + "other.Witness", env) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core, envWith(env, runtimeVersion = " ")) }
        assertFailsWith<UnsupportedOperationException> { ProductionDeploymentVerifier.observeCheckedV2(id, core, envWith(env, vmArguments = List(129) { "-Xshare:off" })) }
        assertFailsWith<IllegalArgumentException> {
            ProductionDeploymentVerifier.observeCheckedV2(identityWith(listOf(agentArt), jars.map { it.toString() }, routes = listOf(99)), core, env)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, core, envWith(env, classpath = listOf(jars[0].toString())))
        }
        val loaderFail = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, core, env)
        }
        assertEquals("live deployment: witness loader/module", loaderFail.message)
        val srcFail = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.observeCheckedV2(id, core, envWith(env) { LiveStackBootstrap::class.java })
        }
        assertEquals("live deployment: witness source", srcFail.message)
    }

    @Test
    fun `verifyDeploymentInputs rejects runtime args source digest and non-ELF mismatches`(
        @TempDir dir: Path,
    ) {
        val home = Files.createDirectory(dir.resolve("jdk")).toRealPath()
        val helperFile = Files.writeString(dir.resolve("helper.jar"), "helper").toRealPath()
        val helperHash = ProductionDeploymentVerifier.sha256File(helperFile, -1L, "too large")
        val agent = Files.writeString(dir.resolve("libagent.so"), "agent").toRealPath()
        val relFile = Files.writeString(home.resolve("release"), "JAVA_VERSION=25").toRealPath()
        val agentHash = ProductionDeploymentVerifier.sha256File(agent, -1L, "too large")
        val relHash = ProductionDeploymentVerifier.sha256File(relFile, -1L, "too large")
        val sourceId = "sha256:" + "ab".repeat(32)
        val artifacts = listOf(
            LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), agentHash, "aabb", sourceId),
            LiveStackBootstrap.ArtifactIdentity("helper", helperFile.toString(), helperHash, "sha256:$helperHash", sourceId),
            LiveStackBootstrap.ArtifactIdentity("release", relFile.toString(), relHash, "sha256:$relHash", "jdk25u:7ec19fb1eda7e42498b7ee4ebde29f77aa961a1c"),
        )
        val args = listOf(
            "-XX:+DisableAttachMechanism",
            "-XX:-EnableDynamicAgentLoading",
            "-Xshare:off",
            "-XX:-EnableJVMCI",
            "-agentpath:$agent=live-stack=only",
        )
        val id = identityWith(artifacts, listOf(helperFile.toString()), vmArgs = args, sourceId = sourceId)
        val env = pinnedEnv(home, args, listOf(helperFile.toString()), emptyMap()) { String::class.java }

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyDeploymentInputs(id, false, null, true, false, listOf("agent", "helper", "release"), envWith(env, runtimeVersion = "21"))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyDeploymentInputs(id, false, null, true, false, listOf("agent", "helper", "release"), envWith(env, vmArguments = emptyList()))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyDeploymentInputs(id, false, null, true, false, listOf("agent", "helper", "release"), envWith(env, classpath = emptyList()))
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier
                .verifyDeploymentInputs(identityWith(artifacts, listOf(helperFile.toString()), vmArgs = args, sourceId = "bad"), false, null, true, false, listOf("agent", "helper", "release"), env)
        }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.verifyDeploymentInputs(id, false, null, true, false, listOf("agent", "helper"), env)
        }
        val badDigest = listOf(
            LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), "00".repeat(32), "aabb", sourceId),
            artifacts[1],
            artifacts[2],
        )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier
                .verifyDeploymentInputs(identityWith(badDigest, listOf(helperFile.toString()), vmArgs = args, sourceId = sourceId), false, null, true, false, listOf("agent", "helper", "release"), env)
        }
        val badSource = listOf(
            LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), agentHash, "aabb", "wrong"),
            artifacts[1],
            artifacts[2],
        )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier
                .verifyDeploymentInputs(identityWith(badSource, listOf(helperFile.toString()), vmArgs = args, sourceId = sourceId), false, null, true, false, listOf("agent", "helper", "release"), env)
        }
        val badNonElf = listOf(
            artifacts[0],
            artifacts[1],
            LiveStackBootstrap.ArtifactIdentity("release", relFile.toString(), relHash, "sha256:bad", "jdk25u:7ec19fb1eda7e42498b7ee4ebde29f77aa961a1c"),
        )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier
                .verifyDeploymentInputs(identityWith(badNonElf, listOf(helperFile.toString()), vmArgs = args, sourceId = sourceId), false, null, true, false, listOf("agent", "helper", "release"), env)
        }
        assertFailsWith<java.nio.file.NoSuchFileException> {
            ProductionDeploymentVerifier.verifyDeploymentInputs(id, false, null, true, false, listOf("agent", "helper", "release"), env)
        }
    }

    @Test
    fun `checkManagedLayout validates classpath source evidence digest alias and manifest`(
        @TempDir dir: Path,
    ) {
        val baseNative = listOf("agent")
        val sourceId = "sha256:" + "cd".repeat(32)
        val managedJars = ProductionDeploymentVerifier.MANAGED_ROLES.associateWith { role ->
            createJar(dir.resolve("$role.jar"), entries = mapOf("p/$role.class" to byteArrayOf(1)))
        }
        val agent = Files.writeString(dir.resolve("libagent.so"), "agent").toRealPath()
        val agentHash = ProductionDeploymentVerifier.sha256File(agent, -1L, "too large")
        val artifacts = listOf(LiveStackBootstrap.ArtifactIdentity("agent", agent.toString(), agentHash, "aa", sourceId)) +
            ProductionDeploymentVerifier.MANAGED_ROLES.map { role ->
                val p = managedJars.getValue(role)
                val h = ProductionDeploymentVerifier.sha256File(p, -1L, "too large")
                val ev = if (role in listOf("helper", "enforcer", "managed_fixture")) sourceId else "ext:$role"
                LiveStackBootstrap.ArtifactIdentity(role, p.toString(), h, "sha256:$h", ev)
            }
        val map = artifacts.associateBy { it.role }
        val cp = ProductionDeploymentVerifier.MANAGED_ROLES.map { managedJars.getValue(it).toString() }
        val id = identityWith(artifacts, cp, sourceId = sourceId)
        val env = pinnedEnv(dir, emptyList(), cp) { String::class.java }

        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(id, map, cp, baseNative, false, envWith(env, classpath = emptyList()))
        }
        val badSrcMap = map + ("helper" to LiveStackBootstrap.ArtifactIdentity("helper", map.getValue("helper").canonicalPath, map.getValue("helper").sha256, map.getValue("helper").buildId, "other"))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(identityWith(badSrcMap.values.toList(), cp, sourceId = sourceId), badSrcMap, cp, baseNative, false, env)
        }
        val badExtMap =
            map +
                (
                    "kotlin_stdlib" to
                    LiveStackBootstrap.ArtifactIdentity("kotlin_stdlib", map.getValue("kotlin_stdlib").canonicalPath, map.getValue("kotlin_stdlib").sha256, map.getValue("kotlin_stdlib").buildId, "")
                )
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(identityWith(badExtMap.values.toList(), cp, sourceId = sourceId), badExtMap, cp, baseNative, false, env)
        }
        val badDigestMap = map + ("helper" to LiveStackBootstrap.ArtifactIdentity("helper", map.getValue("helper").canonicalPath, "00".repeat(32), "sha256:" + "00".repeat(32), sourceId))
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(identityWith(badDigestMap.values.toList(), cp, sourceId = sourceId), badDigestMap, cp, baseNative, false, env)
        }
        val cpJar = createJar(dir.resolve("manifest-cp.jar"), classPathAttr = "evil.jar")
        val cpJarHash = ProductionDeploymentVerifier.sha256File(cpJar, -1L, "too large")
        val manMap = map + ("helper" to LiveStackBootstrap.ArtifactIdentity("helper", cpJar.toString(), cpJarHash, "sha256:$cpJarHash", sourceId))
        val manCp = ProductionDeploymentVerifier.MANAGED_ROLES.map { manMap.getValue(it).canonicalPath }
        assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(identityWith(manMap.values.toList(), manCp, sourceId = sourceId), manMap, manCp, baseNative, false, envWith(env, classpath = manCp))
        }
        val witnessFail = assertFailsWith<UnsupportedOperationException> {
            ProductionDeploymentVerifier.checkManagedLayout(id, map, cp, baseNative, false, env)
        }
        assertEquals("live deployment: managed witness origin", witnessFail.message)
    }

    private fun projectionArtifacts(): Map<String, LiveStackBootstrap.ArtifactIdentity> =
        listOf(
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
        ).associateWith { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/opt/$role.so", "00".repeat(32), "aabbccdd", "ev")
        }

    private fun identityWith(
        artifacts: List<LiveStackBootstrap.ArtifactIdentity>,
        classpath: List<String>,
        vmArgs: List<String> = listOf("-Xshare:off"),
        routes: List<Int> = listOf(2, 257),
        sourceId: String = "sha256:" + "11".repeat(32),
    ): LiveStackBootstrap.LiveDeploymentIdentity =
        LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            sourceId,
            artifacts,
            vmArgs,
            classpath,
            "helper",
            listOf(LiveStackBootstrap.BindingTarget(1, "libnio", 0x10)),
            listOf(LiveStackBootstrap.DependencyTarget("libnio", 0x20, "libc", 0x30)),
            routes,
            Optional.empty(),
        )

    private fun pinnedEnv(
        javaHome: Path,
        vmArguments: List<String>,
        classpath: List<String>,
        fixedHashes: Map<String, String> = emptyMap(),
        lookup: ProductionDeploymentVerifier.WitnessLookup,
    ): ProductionDeploymentVerifier.ObservationEnv =
        ProductionDeploymentVerifier.ObservationEnv(
            "25.0.5+8-LTS",
            "OpenJDK 64-Bit Server VM",
            "Eclipse Adoptium",
            "Linux",
            "amd64",
            javaHome,
            vmArguments,
            classpath,
            fixedHashes,
            lookup,
        )

    private fun envWith(
        base: ProductionDeploymentVerifier.ObservationEnv,
        runtimeVersion: String = base.runtimeVersion(),
        vmArguments: List<String> = base.vmArguments(),
        classpath: List<String> = base.classpath(),
        lookup: ProductionDeploymentVerifier.WitnessLookup = base.witnessLookup(),
    ): ProductionDeploymentVerifier.ObservationEnv =
        ProductionDeploymentVerifier.ObservationEnv(
            runtimeVersion,
            base.vmName(),
            base.vendor(),
            base.osName(),
            base.osArch(),
            base.javaHome(),
            vmArguments,
            classpath,
            base.fixedHashes(),
            lookup,
        )

    private fun createJar(
        path: Path,
        entries: Map<String, ByteArray> = emptyMap(),
        classPathAttr: String? = null,
    ): Path {
        val manifest = Manifest()
        manifest.mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0"
        if (classPathAttr != null) {
            manifest.mainAttributes[Attributes.Name.CLASS_PATH] = classPathAttr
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
