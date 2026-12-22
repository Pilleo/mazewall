package io.mazewall.ffi.internal

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.Optional

class LiveManagedLayoutTest {
    private val managed = listOf("helper", "enforcer", "kotlin_stdlib", "serialization_core", "serialization_json", "jetbrains_annotations", "managed_fixture")
    private val native = listOf("agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio", "libc", "loader")

    private fun identity(
        roles: List<String> = (native + managed).distinct(),
        paths: List<String> = managed.map { "/nonexistent/$it.jar" },
    ): LiveStackBootstrap.LiveDeploymentIdentity {
        val artifacts = roles.map { role -> LiveStackBootstrap.ArtifactIdentity(role, "/nonexistent/$role.jar", "0".repeat(64), "build", "source") }
        return LiveStackBootstrap.LiveDeploymentIdentity(
            LiveStackBootstrap.Profile.CLOSED_V1,
            LiveStackBootstrap.Variant.ONLY,
            "source",
            artifacts,
            emptyList(),
            paths,
            "helper",
            emptyList(),
            emptyList(),
            listOf(2),
            Optional.empty(),
        )
    }

    private fun prefix(identity: LiveStackBootstrap.LiveDeploymentIdentity) {
        val artifacts = identity.artifacts().associateBy { it.role() }
        LiveStackBootstrap.checkManagedPrefix(identity, artifacts, identity.orderedClasspath())
    }

    class FixtureGood {
        companion object {
            @JvmStatic fun main(args: Array<String>) {
                require(args.isEmpty())
            }
        }
    }

    class FixtureWrong {
        companion object {
            @JvmStatic fun main(args: Array<String>): Int = args.size
        }
    }

    class BridgeGood {
        companion object {
            @JvmStatic fun run(args: Array<String>) {
                require(args.isEmpty())
            }
        }
    }

    class BridgeWrong {
        companion object {
            @JvmStatic fun run(args: Array<String>): Int = args.size
        }
    }

    @Test
    fun `named bootstrap module is rejected as a managed witness`() {
        assertThrows(UnsupportedOperationException::class.java) {
            LiveStackBootstrap.checkManagedWitness(String::class.java, "/not-inspected.jar")
        }
    }

    @Test
    fun `fixture and bridge signature checks reject supplied wrong return types`() {
        for ((check, good, bad) in listOf(
            Triple(LiveStackBootstrap::checkFixtureSignature, FixtureGood::class.java, FixtureWrong::class.java),
            Triple(LiveStackBootstrap::checkBridgeSignature, BridgeGood::class.java, BridgeWrong::class.java),
        )) {
            check(good)
            assertThrows(UnsupportedOperationException::class.java) { check(bad) }
        }
    }

    @Test
    fun `native projection retains ten fixed pairs and route mask independent of managed roles`() {
        val all = (native + managed).distinct().associateWith { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/artifact/$role", "hash", "build:$role", "source")
        }
        val expected = (native.flatMap { listOf("/artifact/$it", "build:$it") } + "3").toTypedArray()

        val withManaged = LiveStackBootstrap.nativeProjection(all, listOf(2, 257))
        val nativeOnly = LiveStackBootstrap.nativeProjection(all.filterKeys { it in native }, listOf(2, 257))
        assertArrayEquals(expected, withManaged)
        assertArrayEquals(expected, nativeOnly)
        assertEquals(21, withManaged.size)
        for ((routes, mask) in listOf(listOf(2) to "1", listOf(257) to "2")) {
            val projection = LiveStackBootstrap.nativeProjection(all, routes)
            assertEquals(mask, projection.last())
            assertArrayEquals(expected.dropLast(1).toTypedArray(), projection.dropLast(1).toTypedArray())
        }
    }

    @Test
    fun `old ten role candidate remains on original deployment checks`() {
        val failure = assertThrows(UnsupportedOperationException::class.java) {
            LiveStackBootstrap.deploymentInputs(identity(roles = native), 0)
        }
        assertNotEquals("live deployment: managed expectations unavailable", failure.message)
    }

    @Test
    fun `finite production candidate refuses missing independent expectations before file inspection`() {
        val failure = assertThrows(UnsupportedOperationException::class.java) {
            LiveStackBootstrap.deploymentInputs(identity(), 0)
        }
        assertEquals("live deployment: managed expectations unavailable", failure.message)
    }

    @Test
    fun `finite candidate accepts exact structural prefix without touching filesystem`() {
        org.junit.jupiter.api.Assertions.assertDoesNotThrow {
            prefix(identity())
        }
    }

    @Test
    fun `missing extra duplicate and jointly reordered paths are rejected`() {
        val valid = identity()
        val invalid = listOf(
            identity(valid.artifacts().map { it.role() } - "enforcer"),
            identity(valid.artifacts().map { it.role() } + "extra"),
            identity(valid.artifacts().map { it.role() } + "helper"),
            identity(paths = valid.orderedClasspath().reversed()),
        )
        invalid.forEach { value ->
            assertThrows(UnsupportedOperationException::class.java) { prefix(value) }
        }
    }

    @Test
    fun `v1 codec preserves explicit native role order`() {
        val expectedRoles = v1CodecExpectedRoleMatrix()
        for (profile in LiveStackBootstrap.Profile.entries) {
            for (branch in 0..3) {
                val selected = expectedRoles[profile.ordinal * 4 + branch]
                for (mask in 1..3) {
                    assertV1ProjectionCase(selected, profile, branch, mask)
                }
            }
        }
    }

    private fun v1CodecExpectedRoleMatrix(): List<List<String>> {
        val base = listOf(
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
        )
        return (0..7).map { index ->
            val optional = buildList {
                if ((index and 1) != 0) add("libzip")
                if ((index and 2) != 0) add("libsimdsort")
                if (index >= 4) add("libinstrument")
            }
            base + optional
        }
    }

    private fun assertV1ProjectionCase(
        selected: List<String>,
        profile: LiveStackBootstrap.Profile,
        branch: Int,
        mask: Int,
    ) {
        val map = selected.associateWith { LiveStackBootstrap.ArtifactIdentity(it, "/native/$it", "hash", "ab", "source") }
        val actual = LiveStackBootstrap.nativeProjectionV1(map, profile, mask, branch and 1 != 0, branch and 2 != 0)
        val head = listOf(
            "mazewall-t4/1",
            if (profile == LiveStackBootstrap.Profile.CLOSED_V1) "closed" else "retransform",
            if (branch and 1 != 0) "zip-present" else "zip-absent",
            if (branch and 2 != 0) "simd-present" else "simd-absent",
            mask.toString(),
        )
        assertEquals(head + selected.flatMap { listOf(it, "/native/$it", "ab") }, actual.toList())
        if (profile == LiveStackBootstrap.Profile.CLOSED_V1 && branch == 0 && mask == 1) {
            for ((candidate, selectedProfile, selectedMask) in listOf(Triple(map - "agent", profile, 1), Triple(map, profile, 0), Triple(map, null, 1))) {
                assertThrows(UnsupportedOperationException::class.java) {
                    LiveStackBootstrap.nativeProjectionV1(candidate, selectedProfile, selectedMask, false, false)
                }
            }
        }
    }

    @Test
    fun `observeV2 fails closed on missing duplicate and blank witnesses and preserves zero helper fields`() {
        val classBytes = checkNotNull(LiveStackBootstrap::class.java.getResourceAsStream("LiveStackBootstrap.class"))
            .use { it.readAllBytes() }
        val classFile = java.lang.classfile.ClassFile
            .of()
            .parse(classBytes)
        assertEquals(0, classFile.fields().size)
        val valid = identity()
        val coreWitnesses = arrayOf(
            "io.mazewall.ffi.internal.LiveStackBootstrap",
            "io.mazewall.ffi.internal.ProductionDeploymentVerifier",
            "io.mazewall.ffi.internal.RealNativeStackContexts",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap",
            "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt",
        )
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(null, coreWitnesses)
        }
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(valid, emptyArray())
        }
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(valid, coreWitnesses.drop(1).toTypedArray())
        }
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(valid, coreWitnesses + coreWitnesses.first())
        }
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(valid, coreWitnesses + "")
        }
        // Valid witnesses still fail closed on unconfigured JVM launch arguments.
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.observeV2(valid, coreWitnesses)
        }
    }

    @Test
    fun `checkNoForbiddenVmArguments rejects -p and forbidden loaders while gating javaagent`() {
        for (arg in listOf("-p", "-p=/tmp/mods", "--module-path=/tmp/mods", "-XX:+EnableDynamicAgentLoading")) {
            assertThrows(UnsupportedOperationException::class.java) {
                ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf(arg), false, "forbidden")
            }
            assertThrows(UnsupportedOperationException::class.java) {
                ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf(arg), true, "forbidden")
            }
        }
        assertThrows(UnsupportedOperationException::class.java) {
            ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf("-javaagent:foo.jar"), false, "forbidden")
        }
        ProductionDeploymentVerifier.checkNoForbiddenVmArguments(listOf("-javaagent:foo.jar"), true, "forbidden")
    }
}
