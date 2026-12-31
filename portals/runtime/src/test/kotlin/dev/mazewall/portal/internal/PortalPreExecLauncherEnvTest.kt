package dev.mazewall.portal.internal

import dev.mazewall.platform.process.JvmLaunchPreparation
import dev.mazewall.portal.PortalLaunchMarker
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.spi.PortalLaunchPreparationMode
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class PortalPreExecLauncherEnvTest {
    @Test
    fun defaultLaunchProfileIsStrictAndStripsLoaderVars() {
        assertEquals(PortalLaunchPreparationMode.STRICT, PortalLaunchProfile().contract().preparationMode)
        assertEquals(PortalLaunchProfile.strict().contract().identity, PortalLaunchProfile().contract().identity)
        assertEquals(
            PortalLaunchPreparationMode.STRICT,
            PortalLaunchProfile(forbiddenDescriptors = emptySet()).contract().preparationMode,
        )
        val markedStrict = PortalLaunchProfile(markers = mapOf(PortalLaunchMarker.APPROVED to "v1"))
        assertEquals(PortalLaunchPreparationMode.STRICT, markedStrict.contract().preparationMode)
        val markedContext = PortalPreExecLauncher.materializeLaunchContext(listOf("/usr/bin/java"), markedStrict.preparation)
        assertEquals(mapOf(PortalLaunchMarker.APPROVED.environmentName to "v1"), markedContext.environment)
        assertEquals(
            PortalLaunchPreparationMode.INHERITED,
            PortalLaunchProfile.inheritedEnvironment().contract().preparationMode,
        )

        val forbiddenVars =
            listOf(
                "LD_PRELOAD",
                "LD_AUDIT",
                "LD_LIBRARY_PATH",
                "LD_DEBUG",
                "LD_PROFILE",
                "GLIBC_TUNABLES",
                "JAVA_TOOL_OPTIONS",
                "_JAVA_OPTIONS",
                "JDK_JAVA_OPTIONS",
            )

        val defaultContext = PortalPreExecLauncher.materializeLaunchContext(listOf("/usr/bin/java"), null)
        for (name in forbiddenVars) {
            assertFalse(name in defaultContext.environment, "expected $name to be stripped from default launch env")
        }

        val injectedPrep =
            JvmLaunchPreparation { builder ->
                val env = builder.environment()
                env.clear()
                forbiddenVars.forEach { env[it] = "injected" }
                env["SAFE_MARKER"] = "kept"
            }
        val injectedContext = PortalPreExecLauncher.materializeLaunchContext(listOf("/usr/bin/java"), injectedPrep)
        assertEquals(mapOf("SAFE_MARKER" to "kept"), injectedContext.environment)
    }
}
