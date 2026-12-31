package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.FrameworkAdapterRegistry
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

class FrameworkAdapterRegistryTest {
    @Test
    fun `loads adapters via ServiceLoader from adapterJars and orders by descending priority then id`(
        @TempDir tmp: Path,
    ) {
        val adapterJar = buildExternalAdapterJar(tmp)
        val plainJar = SyntheticSpringJarBuilder.buildPlainJar(tmp.resolve("plain.jar"))
        val universe = FatJarUniverse.open(plainJar)

        val low = SyntheticSpringJarBuilder.testAdapter(id = "z-low", priority = 5)
        val highB = SyntheticSpringJarBuilder.testAdapter(id = "b-high", priority = 50)
        val highA = SyntheticSpringJarBuilder.testAdapter(id = "a-high", priority = 50)
        val options =
            GeneratorOptions(
                frameworkAdapters = listOf(low, highB, highA),
                adapterJars = listOf(adapterJar),
                discoverClasspathAdapters = false,
            )

        FrameworkAdapterRegistry.load(options).use { loaded ->
            assertEquals(listOf("ext-adapter", "a-high", "b-high", "z-low"), loaded.adapters.map { it.id })
            val matched = loaded.matchingAdapter(universe, options)
            assertNotNull(matched)
            assertEquals("ext-adapter", matched?.id)
        }
    }

    @Test
    fun `fails closed on non-existent adapter JAR and wraps ServiceConfigurationError`(
        @TempDir tmp: Path,
    ) {
        val missingJar = tmp.resolve("does-not-exist.jar")
        val missingEx =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                FrameworkAdapterRegistry.load(GeneratorOptions(adapterJars = listOf(missingJar), discoverClasspathAdapters = false))
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, missingEx.exitCode)

        val brokenJar = tmp.resolve("broken-adapter.jar")
        JarOutputStream(Files.newOutputStream(brokenJar)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/services/dev.mazewall.sbob.core.SbobFrameworkAdapter"))
            jos.write("com.missing.NoSuchAdapter\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val serviceEx =
            org.junit.jupiter.api.Assertions.assertThrows(dev.mazewall.sbob.schema.SbobFailureException::class.java) {
                FrameworkAdapterRegistry.load(GeneratorOptions(adapterJars = listOf(brokenJar), discoverClasspathAdapters = false))
            }
        assertEquals(dev.mazewall.sbob.schema.ExitCode.ERR_INVALID_CONFIGURATION, serviceEx.exitCode)
    }

    private fun buildExternalAdapterJar(tmp: Path): Path {
        val srcDir = tmp.resolve("adapter-src")
        val classesDir = tmp.resolve("adapter-classes")
        Files.createDirectories(srcDir.resolve("com/acme/adapter"))
        Files.createDirectories(classesDir)

        val javaSrc = srcDir.resolve("com/acme/adapter/ExternalTestAdapter.java")
        Files.writeString(
            javaSrc,
            """
            package com.acme.adapter;

            import dev.mazewall.sbob.core.ClasspathUniverse;
            import dev.mazewall.sbob.core.FrameworkContribution;
            import dev.mazewall.sbob.core.GeneratorOptions;
            import dev.mazewall.sbob.core.SbobFrameworkAdapter;
            import java.util.Collections;

            public final class ExternalTestAdapter implements SbobFrameworkAdapter {
                @Override public String getId() { return "ext-adapter"; }
                @Override public int getPriority() { return 100; }
                @Override public boolean matches(ClasspathUniverse universe, GeneratorOptions options) { return true; }
                @Override public FrameworkContribution extract(ClasspathUniverse universe, GeneratorOptions options) {
                    return new FrameworkContribution(
                        "com/acme/PlainApp",
                        null,
                        null,
                        Collections.emptyMap(),
                        Collections.emptyMap(),
                        Collections.emptyList(),
                        Collections.emptyList(),
                        Collections.emptySet(),
                        Collections.emptySet(),
                        null,
                        Collections.emptyList(),
                        Collections.emptySet(),
                        Collections.emptyList(),
                        Collections.emptySet(),
                        Collections.emptyList(),
                        Collections.emptySet(),
                        Collections.emptySet(),
                        Collections.emptySet(),
                        Collections.emptyList(),
                        Collections.emptySet()
                    );
                }
            }
            """.trimIndent(),
            StandardCharsets.UTF_8,
        )

        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        val cp = System.getProperty("java.class.path")
        compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("-classpath", cp, "-d", classesDir.toString()),
                        null,
                        fm.getJavaFileObjectsFromPaths(listOf(javaSrc)),
                    ).call()
            check(ok) { "Failed to compile ExternalTestAdapter" }
        }

        val jarPath = tmp.resolve("ext-adapter.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            jos.putNextEntry(JarEntry("com/acme/adapter/ExternalTestAdapter.class"))
            jos.write(Files.readAllBytes(classesDir.resolve("com/acme/adapter/ExternalTestAdapter.class")))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/services/dev.mazewall.sbob.core.SbobFrameworkAdapter"))
            jos.write("com.acme.adapter.ExternalTestAdapter\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        return jarPath
    }
}
