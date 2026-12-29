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
    fun `routeBindingMask decouples kernel syscall routes from JNI binding bits and rejects gated routes`() {
        assertEquals(OPEN0_BINDING, RealNativeStackContexts.routeBindingMask(listOf(OPEN_ROUTE)))
        assertEquals(OPENAT0_BINDING, RealNativeStackContexts.routeBindingMask(listOf(OPENAT_ROUTE)))
        assertEquals(ALL_BINDINGS, RealNativeStackContexts.routeBindingMask(listOf(OPEN_ROUTE, OPENAT_ROUTE)))
        // JNI binding ID (1) and gated aarch64 SYS_openat (56) must not be conflated with x86_64 routes.
        assertThrows(NativeRefusal::class.java) {
            RealNativeStackContexts.routeBindingMask(listOf(OPEN0_BINDING))
        }
        assertThrows(NativeRefusal::class.java) {
            RealNativeStackContexts.routeBindingMask(listOf(56))
        }
        assertThrows(IllegalArgumentException::class.java) {
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "source",
                emptyList(),
                emptyList(),
                emptyList(),
                "helper",
                emptyList(),
                emptyList(),
                listOf(56),
                Optional.empty(),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            LiveStackBootstrap.LiveDeploymentIdentity(
                LiveStackBootstrap.Profile.CLOSED_V1,
                LiveStackBootstrap.Variant.ONLY,
                "source",
                emptyList(),
                emptyList(),
                emptyList(),
                "helper",
                emptyList(),
                emptyList(),
                listOf(OPEN_ROUTE),
                Optional.of(LiveStackBootstrap.RetransformFixture("j", "i", "c", "t")),
            )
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
