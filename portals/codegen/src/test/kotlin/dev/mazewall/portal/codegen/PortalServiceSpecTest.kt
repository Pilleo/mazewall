package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import org.gradle.testfixtures.ProjectBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalServiceSpecTest {
    @Test
    fun `registration applies default isolationGroup and workerArtifact`() {
        val spec = createSpec("my-service")
        spec.contractName.set("com.example.Contract")
        spec.implementationName.set("com.example.Impl")
        spec.instanceMode.set(PortalInstanceMode.STATEFUL_SINGLETON)
        spec.policyProfile.set("restricted")

        val reg = spec.registration("default.jar")
        assertEquals("my-service", reg.serviceId)
        assertEquals("my-service", reg.isolationGroup)
        assertEquals("default.jar", reg.workerArtifact)
        assertEquals("com.example.Contract", reg.contractName)
        assertEquals("com.example.Impl", reg.implementationName)
        assertEquals(PortalInstanceMode.STATEFUL_SINGLETON, reg.instanceMode)
        assertEquals("restricted", reg.policyProfile)
    }

    @Test
    fun `registration preserves explicit isolationGroup and workerArtifact overrides`() {
        val spec = createSpec("my-service")
        spec.contractName.set("com.example.Contract")
        spec.implementationName.set("com.example.Impl")
        spec.instanceMode.set(PortalInstanceMode.STATELESS)
        spec.policyProfile.set("sandbox")
        spec.isolationGroup.set("shared-group")
        spec.workerArtifact.set("custom.jar")

        val reg = spec.registration("default.jar")
        assertEquals("shared-group", reg.isolationGroup)
        assertEquals("custom.jar", reg.workerArtifact)
    }

    @ParameterizedTest(name = "registration requires {0}")
    @ValueSource(strings = ["contractName", "implementationName", "instanceMode", "policyProfile"])
    fun `registration rejects missing required field and names field and group`(missingField: String) {
        val spec = createSpec("svc")
        spec.isolationGroup.set("grp")
        if (missingField != "contractName") spec.contractName.set("com.example.Contract")
        if (missingField != "implementationName") spec.implementationName.set("com.example.Impl")
        if (missingField != "instanceMode") spec.instanceMode.set(PortalInstanceMode.STATEFUL_SINGLETON)
        if (missingField != "policyProfile") spec.policyProfile.set("restricted")

        val failure = assertFailsWith<IllegalArgumentException> {
            spec.registration("default.jar")
        }
        assertTrue(failure.message.orEmpty().contains(missingField), failure.message)
        assertTrue(failure.message.orEmpty().contains("grp"), failure.message)
    }

    private fun createSpec(name: String): PortalServiceSpec =
        ProjectBuilder
            .builder()
            .build()
            .objects
            .newInstance(PortalServiceSpec::class.java, name)
}
