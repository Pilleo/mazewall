package dev.mazewall.portal

import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import test.bootfat.BootFatJarService
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.module.FindException
import java.lang.module.ModuleFinder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.Locale
import java.util.jar.Attributes
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.jar.Manifest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider

@Execution(ExecutionMode.SAME_THREAD)
internal class SpringBootFatJarPortalIntegrationTest {
    @Test
    fun `isolates real Spring Boot fat JAR with BOOT-INF classes and prefix-allowlisted BOOT-INF lib end to end`(
        @TempDir tempDir: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))

        val helperJarBytes =
            compileJarBytes(
                tempDir = tempDir,
                tag = "helper",
                sources =
                    mapOf(
                        "test.bootfat.lib.BootHelper" to
                            """
                            package test.bootfat.lib;
                            public final class BootHelper {
                                private BootHelper() {}
                                public static String format(String value) {
                                    return "helper:" + value.toUpperCase(java.util.Locale.ROOT);
                                }
                            }
                            """.trimIndent(),
                    ),
                classpath = "",
            )
        val helperJarFile = Files.write(tempDir.resolve("boot-helper-2.4.1.jar"), helperJarBytes)

        val secretJarBytes =
            compileJarBytes(
                tempDir = tempDir,
                tag = "secret",
                sources =
                    mapOf(
                        "test.bootfat.secret.HostOnlySecret" to
                            """
                            package test.bootfat.secret;
                            public final class HostOnlySecret {
                                public static String leak() { return "TOP_SECRET"; }
                            }
                            """.trimIndent(),
                    ),
                classpath = "",
            )

        val bootClasses =
            compileClassBytes(
                tempDir = tempDir,
                tag = "boot-classes",
                sources =
                    mapOf(
                        "test.bootfat.BootFatJarServiceImpl" to
                            """
                            package test.bootfat;
                            import test.bootfat.lib.BootHelper;
                            public final class BootFatJarServiceImpl implements BootFatJarService {
                                public BootFatJarServiceImpl() {}
                                @Override public String describe(String input) {
                                    boolean secretBlocked;
                                    try {
                                        Class.forName("test.bootfat.secret.HostOnlySecret", false, getClass().getClassLoader());
                                        secretBlocked = false;
                                    } catch (ClassNotFoundException expected) {
                                        secretBlocked = true;
                                    }
                                    return BootHelper.format(input) + "|secretBlocked=" + secretBlocked;
                                }
                            }
                            """.trimIndent(),
                    ),
                classpath = listOf(System.getProperty("java.class.path"), helperJarFile.toString()).joinToString(File.pathSeparator),
            )

        val fatJar = tempDir.resolve("spring-boot-app.jar")
        val runtimeJars = workerRuntimeClasspath()
        assertEquals(5, runtimeJars.size, "expected 5 trusted Mazewall runtime module JARs")
        ZipOutputStream(Files.newOutputStream(fatJar)).use { out ->
            out.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
            out.write("Manifest-Version: 1.0\r\n\r\n".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/classes/META-INF/mazewall/worker-deps.txt"))
            out.write("boot-helper-\n".toByteArray(Charsets.UTF_8))
            out.closeEntry()
            for ((rel, bytes) in bootClasses) {
                out.putNextEntry(ZipEntry("BOOT-INF/classes/$rel"))
                out.write(bytes)
                out.closeEntry()
            }
            for (runtimeJar in runtimeJars) {
                out.putNextEntry(ZipEntry("BOOT-INF/lib/${runtimeJar.fileName}"))
                out.write(Files.readAllBytes(runtimeJar))
                out.closeEntry()
            }
            out.putNextEntry(ZipEntry("BOOT-INF/lib/boot-helper-2.4.1.jar"))
            out.write(helperJarBytes)
            out.closeEntry()
            out.putNextEntry(ZipEntry("BOOT-INF/lib/forbidden-host-secret-9.9.jar"))
            out.write(secretJarBytes)
            out.closeEntry()
        }
        Files.setPosixFilePermissions(fatJar, PosixFilePermissions.fromString("rw-r--r--"))

        // Implementation class MUST never exist on the host classpath.
        assertThrows(ClassNotFoundException::class.java) {
            Class.forName("test.bootfat.BootFatJarServiceImpl", false, SpringBootFatJarPortalIntegrationTest::class.java.classLoader)
        }

        val cacheDir = tempDir.resolve("boot-cache")
        val workerPid: Long
        Portals
            .isolate(
                contract = BootFatJarService::class.java,
                implementationClassName = "test.bootfat.BootFatJarServiceImpl",
                config =
                    PortalIsolateConfig
                        .builder()
                        .workerClasspath(listOf(fatJar))
                        .cacheDirectory(cacheDir)
                        .limits(PortalRuntimeLimits(workers = 1))
                        .build(),
            ).use { portal ->
                val warm = portal.warmUp()
                workerPid = warm.workerPids.single()
                assertEquals("helper:MAZEWALL|secretBlocked=true", portal.service.describe("mazewall"))
            }

        assertFalse(ProcessHandle.of(workerPid).map(ProcessHandle::isAlive).orElse(false))

        // Verify cache layout: 5 runtime modules + 1 prefix-matched guest JAR in boot-inf, 1 BOOT-INF/classes snapshot in boot-inf-classes, all 0400.
        val extractedLibs = Files.list(cacheDir.resolve("boot-inf")).use { it.toList() }
        assertEquals(6, extractedLibs.size)
        val extractedClasses = Files.list(cacheDir.resolve("boot-inf-classes")).use { it.toList() }
        assertEquals(1, extractedClasses.size)
        for (jar in extractedLibs + extractedClasses) {
            assertEquals(0x100, PosixPathTrust.unixMode(jar) and PosixPathTrust.FULL_MODE_MASK, "expected 0400 mode for $jar")
        }
    }

    private fun compileClassBytes(
        tempDir: Path,
        tag: String,
        sources: Map<String, String>,
        classpath: String,
    ): Map<String, ByteArray> {
        val work = Files.createTempDirectory(tempDir, "bootfat-$tag-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val srcFiles =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac is required" }
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val options =
                buildList {
                    add("-d")
                    add(outDir.toString())
                    add("-parameters")
                    if (classpath.isNotEmpty()) {
                        add("-classpath")
                        add(classpath)
                    }
                }
            val ok = compiler.getTask(null, fm, null, options, null, fm.getJavaFileObjectsFromPaths(srcFiles)).call()
            assertTrue(ok, "javac failed for $tag")
        }
        val result = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                result[outDir.relativize(file).toString().replace(File.separatorChar, '/')] = Files.readAllBytes(file)
            }
        }
        return result
    }

    private fun compileJarBytes(
        tempDir: Path,
        tag: String,
        sources: Map<String, String>,
        classpath: String,
    ): ByteArray {
        val classes = compileClassBytes(tempDir, tag, sources, classpath)
        val out = ByteArrayOutputStream()
        JarOutputStream(out).use { jar ->
            val manifest = Manifest().apply { mainAttributes[Attributes.Name.MANIFEST_VERSION] = "1.0" }
            jar.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            manifest.write(jar)
            jar.closeEntry()
            for ((name, bytes) in classes) {
                jar.putNextEntry(JarEntry(name))
                jar.write(bytes)
                jar.closeEntry()
            }
        }
        return out.toByteArray()
    }

    private fun workerRuntimeClasspath(): List<Path> =
        System
            .getProperty("dev.mazewall.portal.worker.classpath")
            .split(File.pathSeparatorChar)
            .filter { it.isNotBlank() }
            .map(Path::of)
            .filter { path ->
                val descriptor =
                    try {
                        ModuleFinder
                            .of(path)
                            .findAll()
                            .singleOrNull()
                            ?.descriptor()
                    } catch (_: FindException) {
                        null
                    }
                descriptor != null &&
                    !descriptor.isAutomatic &&
                    descriptor.name() in
                    setOf(
                        "dev.mazewall.platform",
                        "dev.mazewall.enforcer",
                        "dev.mazewall.portal.runtime",
                        "dev.mazewall.portal.worker",
                        "kotlin.stdlib",
                    )
            }
}
