package io.mazewall.portal.codegen

import io.mazewall.portal.PortalInstanceMode
import io.mazewall.portal.codegen.testapi.SampleGreeter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import javax.tools.ToolProvider

class PortalManifestGeneratorTest {
    @Test
    fun `generates a manifest from explicit worker registration`() {
        val manifest =
            PortalManifestGenerator.generate(
                SampleGreeter::class.java,
                PortalServiceRegistration(
                    serviceId = "sample-greeter",
                    contractName = SampleGreeter::class.java.name,
                    implementationName = "fixture.SampleGreeterImpl",
                    isolationGroup = "sample",
                    instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
                    policyProfile = "restricted",
                    workerArtifact = "sample.portal-worker.jar",
                ),
            )

        assertEquals(SampleGreeter::class.java.name, manifest.contractName)
        assertEquals("fixture.SampleGreeterImpl", manifest.implementationName)
        assertEquals("sample", manifest.isolationGroup)
        assertNotEquals("sha256:", manifest.schemaId)
    }

    @Test
    fun `schema fingerprint includes parameterized boundary shape with identical binary names`(
        @TempDir directory: Path,
    ) {
        fun contract(element: String): String =
            """
            package fixture;
            public interface Contract {
                java.util.List<$element> values(java.util.List<$element> input);
            }
            """.trimIndent()

        val strings = fingerprint(directory.resolve("strings"), contract("String"))
        assertEquals(strings, fingerprint(directory.resolve("equivalent"), contract("String")))
        assertNotEquals(strings, fingerprint(directory.resolve("integers"), contract("Integer")))
    }

    @Test
    fun `schema fingerprint identifies nested record width and ordering with identical binary names`(
        @TempDir directory: Path,
    ) {
        fun contract(components: String): String =
            """
            package fixture;
            public interface Contract {
                public record Detail($components) {}
                public record Result(java.util.List<Detail> details) {}
                Result echo(Result request);
            }
            """.trimIndent()

        val original = fingerprint(directory.resolve("original"), contract("int value, String label"))
        assertEquals(original, fingerprint(directory.resolve("equivalent"), contract("int value, String label")))
        assertNotEquals(original, fingerprint(directory.resolve("wide"), contract("long value, String label")))
        assertNotEquals(original, fingerprint(directory.resolve("reordered"), contract("String label, int value")))
    }

    private fun fingerprint(
        directory: Path,
        sourceText: String,
    ): String {
        val output = Files.createDirectory(directory)
        val source = Files.writeString(output.resolve("Contract.java"), sourceText)
        val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler())
        assertEquals(0, compiler.run(null, null, null, "-d", output.toString(), source.toString()))
        return URLClassLoader(arrayOf(output.toUri().toURL()), javaClass.classLoader).use { loader ->
            PortalManifestGenerator.schemaFingerprint(loader.loadClass("fixture.Contract"))
        }
    }

    private fun registrationFor(contract: Class<*>): PortalServiceRegistration =
        PortalServiceRegistration(
            serviceId = contract.simpleName,
            contractName = contract.name,
            implementationName = "fixture.${contract.simpleName}Impl",
            isolationGroup = contract.simpleName,
            instanceMode = PortalInstanceMode.STATEFUL_SINGLETON,
            policyProfile = "restricted",
            workerArtifact = "fixture.portal-worker.zip",
        )
}
