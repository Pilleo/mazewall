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
    interface StringListService {
        fun values(input: List<String>): List<String>
    }

    interface IntegerListService {
        fun values(input: List<Int>): List<Int>
    }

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
    fun `schema fingerprint includes parameterized boundary shape`() {
        val stringManifest = PortalManifestGenerator.schemaFingerprint(StringListService::class.java)
        val integerManifest = PortalManifestGenerator.schemaFingerprint(IntegerListService::class.java)

        assertNotEquals(stringManifest, integerManifest)
    }

    @Test
    fun `schema fingerprint identifies nested record layout, even with identical binary names`(
        @TempDir directory: Path,
    ) {
        fun fingerprint(
            name: String,
            componentType: String,
        ): String {
            val output = Files.createDirectory(directory.resolve(name))
            val source = Files.writeString(
                output.resolve("Contract.java"),
                """
                package fixture;
                public interface Contract {
                    public record Detail($componentType value) {}
                    public record Result(java.util.List<Detail> details) {}
                    Result echo(Result request);
                }
                """.trimIndent(),
            )
            val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler())
            assertEquals(0, compiler.run(null, null, null, "-d", output.toString(), source.toString()))
            return URLClassLoader(arrayOf(output.toUri().toURL()), javaClass.classLoader).use { loader ->
                PortalManifestGenerator.schemaFingerprint(loader.loadClass("fixture.Contract"))
            }
        }

        val intLayout = fingerprint("int", "int")
        assertEquals(intLayout, fingerprint("same", "int"))
        assertNotEquals(intLayout, fingerprint("long", "long"))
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
