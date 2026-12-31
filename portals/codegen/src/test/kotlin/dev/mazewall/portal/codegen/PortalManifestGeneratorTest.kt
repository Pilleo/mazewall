package dev.mazewall.portal.codegen

import dev.mazewall.portal.PortalInstanceMode
import dev.mazewall.portal.codegen.testapi.SampleGreeter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.util.Comparator
import java.util.concurrent.ConcurrentHashMap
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
    fun `schema fingerprint includes parameterized boundary shape with identical binary names`() {
        fun contract(element: String): String =
            """
            package fixture;
            public interface Contract {
                java.util.List<$element> values(java.util.List<$element> input);
            }
            """.trimIndent()

        val strings = fingerprint(contract("String"))
        assertEquals(strings, fingerprint(contract("String")))
        assertNotEquals(strings, fingerprint(contract("Integer")))
    }

    @Test
    fun `schema fingerprint identifies nested record width and ordering with identical binary names`() {
        fun contract(components: String): String =
            """
            package fixture;
            public interface Contract {
                public record Detail($components) {}
                public record Result(java.util.List<Detail> details) {}
                Result echo(Result request);
            }
            """.trimIndent()

        val original = fingerprint(contract("int value, String label"))
        assertEquals(original, fingerprint(contract("int value, String label")))
        assertNotEquals(original, fingerprint(contract("long value, String label")))
        assertNotEquals(original, fingerprint(contract("String label, int value")))
    }

    private fun fingerprint(sourceText: String): String {
        val bytecodeByName = compiledFixtures.computeIfAbsent(sourceText, ::compileFixture)
        val loader = ByteArrayClassLoader(bytecodeByName, javaClass.classLoader)
        return PortalManifestGenerator.schemaFingerprint(loader.loadClass("fixture.Contract"))
    }

    private class ByteArrayClassLoader(
        private val bytecodeByName: Map<String, ByteArray>,
        parent: ClassLoader,
    ) : ClassLoader(parent) {
        override fun findClass(name: String): Class<*> {
            val bytes = bytecodeByName[name] ?: throw ClassNotFoundException(name)
            return defineClass(name, bytes, 0, bytes.size)
        }
    }

    private companion object {
        val compiledFixtures = ConcurrentHashMap<String, Map<String, ByteArray>>()

        fun compileFixture(sourceText: String): Map<String, ByteArray> {
            val output = Files.createTempDirectory("portal-manifest-fixture-")
            try {
                val source = Files.writeString(output.resolve("Contract.java"), sourceText)
                val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler())
                assertEquals(0, compiler.run(null, null, null, "-d", output.toString(), source.toString()))
                return Files.walk(output).use { stream ->
                    stream
                        .filter { Files.isRegularFile(it) && it.toString().endsWith(".class") }
                        .toList()
                        .associate { classFile ->
                            val binaryName =
                                output
                                    .relativize(classFile)
                                    .toString()
                                    .removeSuffix(".class")
                                    .replace('/', '.')
                            binaryName to Files.readAllBytes(classFile)
                        }
                }
            } finally {
                Files.walk(output).use { stream ->
                    stream
                        .sorted(Comparator.reverseOrder())
                        .forEach { Files.deleteIfExists(it) }
                }
            }
        }
    }
}
