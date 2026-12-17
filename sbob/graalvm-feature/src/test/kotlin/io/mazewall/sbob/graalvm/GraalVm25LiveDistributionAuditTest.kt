package io.mazewall.sbob.graalvm

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.net.URI
import java.net.URLClassLoader
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

class GraalVm25LiveDistributionAuditTest {
    @Test
    fun `every hosted SPI stub and SvmCFunctionSinkCatalog method exists verbatim in live GraalVM 25 distribution`() {
        val graalHome = locateGraalHome()
        val builderDir = graalHome?.resolve("lib/svm/builder")
        assumeTrue(builderDir != null && Files.isDirectory(builderDir), "GraalVM 25 builder JARs not present on host")
        val resolvedHome = checkNotNull(graalHome)
        val resolvedBuilderDir = checkNotNull(builderDir)

        val cf = ClassFile.of()
        val parsed = HashMap<String, ClassModel>()
        loadBuilderJars(resolvedBuilderDir, cf, parsed)
        loadNativeImageModule(resolvedHome, cf, parsed)

        val requiredSpiClasses =
            listOf(
                "org/graalvm/nativeimage/hosted/Feature",
                "org/graalvm/nativeimage/hosted/Feature\$DuringSetupAccess",
                "org/graalvm/nativeimage/hosted/Feature\$AfterAnalysisAccess",
                "org/graalvm/nativeimage/hosted/RuntimeForeignAccess",
                "com/oracle/svm/hosted/FeatureImpl\$AfterAnalysisAccessImpl",
                "com/oracle/graal/pointsto/meta/AnalysisUniverse",
                "com/oracle/graal/pointsto/meta/AnalysisType",
                "com/oracle/graal/pointsto/meta/AnalysisMethod",
                "com/oracle/graal/pointsto/infrastructure/ResolvedSignature",
            )
        for (spi in requiredSpiClasses) {
            assertTrue(spi in parsed, "Missing GraalVM 25 SPI class: $spi")
        }

        for (key in SvmCFunctionSinkCatalog.allModeledEntries().keys) {
            val owner = key.substringBefore('#')
            val methodName = key.substringAfter('#')
            val model = parsed[owner]
            assertTrue(model != null, "Missing SubstrateVM POSIX class in svm.jar: $owner")
            val hasMethod = checkNotNull(model).methods().any { it.methodName().equalsString(methodName) }
            assertTrue(hasMethod, "Missing method $methodName on $owner in GraalVM 25 svm.jar")
        }
    }

    private fun loadBuilderJars(
        builderDir: Path,
        cf: ClassFile,
        parsed: MutableMap<String, ClassModel>,
    ) {
        val jars =
            listOf("svm.jar", "pointsto.jar", "svm-foreign.jar").mapNotNull { name ->
                builderDir.resolve(name).takeIf { Files.isRegularFile(it) }
            }
        assertTrue(jars.size == EXPECTED_BUILDER_JARS)
        for (jarPath in jars) {
            ZipFile(jarPath.toFile()).use { zf ->
                val entries = zf.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (!entry.isDirectory && entry.name.endsWith(".class")) {
                        val internalName = entry.name.removeSuffix(".class")
                        zf.getInputStream(entry).use { input ->
                            parsed[internalName] = cf.parse(input.readAllBytes())
                        }
                    }
                }
            }
        }
    }

    private fun loadNativeImageModule(
        graalHome: Path,
        cf: ClassFile,
        parsed: MutableMap<String, ClassModel>,
    ) {
        val jrtJar = graalHome.resolve("lib/jrt-fs.jar")
        assertTrue(Files.isRegularFile(jrtJar), "Missing lib/jrt-fs.jar in GraalVM home: $graalHome")
        URLClassLoader(arrayOf(jrtJar.toUri().toURL()), null).use { loader ->
            FileSystems
                .newFileSystem(
                URI.create("jrt:/"),
                mapOf("java.home" to graalHome.toString()),
                loader,
            ).use { fs ->
                val moduleRoot = fs.getPath("/modules/org.graalvm.nativeimage")
                assertTrue(Files.isDirectory(moduleRoot), "Missing jrt module: $moduleRoot")
                Files.walk(moduleRoot).use { stream ->
                    stream
                        .filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".class") }
                        .filter { it.fileName.toString() != "module-info.class" }
                        .forEach { classFile ->
                            val rel = moduleRoot.relativize(classFile).toString().replace('\\', '/')
                            val internalName = rel.removeSuffix(".class")
                            parsed[internalName] = cf.parse(Files.readAllBytes(classFile))
                        }
                }
            }
        }
    }

    private fun locateGraalHome(): Path? {
        val candidates =
            listOfNotNull(
                System.getenv("GRAALVM_HOME"),
                "/home/antigravity/.local/jdks/graalvm-community-25.6.5.1+2.1",
            )
        return candidates
            .map { Path.of(it) }
            .firstOrNull { Files.isDirectory(it.resolve("lib/svm/builder")) }
    }

    private companion object {
        const val EXPECTED_BUILDER_JARS = 3
    }
}
