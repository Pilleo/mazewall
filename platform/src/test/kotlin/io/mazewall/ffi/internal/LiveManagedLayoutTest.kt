package io.mazewall.ffi.internal

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.Optional

class LiveManagedLayoutTest {
    private fun identity(
        roles: List<String> = listOf("agent", "helper", "enforcer"),
        paths: List<String> = listOf("/nonexistent/helper.jar", "/nonexistent/enforcer.jar"),
    ): LiveStackBootstrap.LiveDeploymentIdentity {
        val artifacts = roles.map { role ->
            LiveStackBootstrap.ArtifactIdentity(role, "/nonexistent/$role.jar", "0".repeat(64), "build", "source")
        }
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
    fun `deploymentInputs refuses retired v1 and managed identities`() {
        assertThrows(UnsupportedOperationException::class.java) {
            LiveStackBootstrap.deploymentInputs(identity(), 0)
        }
        assertThrows(UnsupportedOperationException::class.java) {
            LiveStackBootstrap.deploymentInputs(identity(roles = listOf("agent", "helper")), 0)
        }
    }

    @Test
    fun `checkNoForbiddenVmArguments rejects -p and forbidden loaders while gating javaagent`() {
        for (arg in listOf(
            "-p",
            "-p=/tmp/mods",
            "--module-path",
            "--enable-native-access=ALL-UNNAMED",
            "--illegal-native-access=warn",
            "--sun-misc-unsafe-memory-access=allow",
            "-XX:+EnableDynamicAgentLoading",
        )) {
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
