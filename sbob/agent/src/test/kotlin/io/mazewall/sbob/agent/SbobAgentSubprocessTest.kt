package io.mazewall.sbob.agent

import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

class SbobAgentSubprocessTest {
    @Test
    fun `executes sealed Fat JAR under live javaagent and enforces poison class and premain fail-closed exit codes`(
        @TempDir tmp: Path,
    ) {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar property" })
        assertTrue(Files.isRegularFile(agentJar), "Missing built agent JAR: $agentJar")

        val sealedJar = buildAndSealFixtureJar(tmp)
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()

        val okRun = runChildAgent(javaBin, agentJar, emptyList(), sealedJar, listOf("hello"))
        assertEquals(0, okRun.exitCode, "Expected normal launch exit 0, stderr=${okRun.stderr}")
        assertTrue(okRun.stdout.contains("APP_OK"), "Missing APP_OK in stdout=${okRun.stdout}")

        val poisonRun =
            runChildAgent(
                javaBin,
                agentJar,
                emptyList(),
                sealedJar,
                listOf("--load-dead-gadget", "com.acme.orders.DeadGadget"),
            )
        assertEquals(0, poisonRun.exitCode, "Poison exception should be caught by test driver, stderr=${poisonRun.stderr}")
        assertTrue(poisonRun.stdout.contains("POISON_BLOCKED"), "Expected POISON_BLOCKED, stdout=${poisonRun.stdout}")
        assertTrue(poisonRun.stderr.contains("POISON_CLASS"), "Expected POISON_CLASS diagnostic, stderr=${poisonRun.stderr}")

        val aotDisabled = runChildAgent(javaBin, agentJar, listOf("-Dspring.aot.enabled=false"), sealedJar)
        assertEquals(ExitCode.ERR_MISSING_SPRING_AOT.code, aotDisabled.exitCode)
        assertTrue(aotDisabled.stderr.contains("ERR_MISSING_SPRING_AOT"))

        val fileWriter = runChildAgent(javaBin, agentJar, listOf("-Xlog:gc*:file=${tmp.resolve("gc.log")}"), sealedJar)
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG.code, fileWriter.exitCode)
        assertTrue(fileWriter.stderr.contains("ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG"))

        val aotCache = runChildAgent(javaBin, agentJar, listOf("-XX:AOTCache=${tmp.resolve("app.aot")}"), sealedJar)
        assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG.code, aotCache.exitCode)
        assertTrue(aotCache.stderr.contains("ERR_FORBIDDEN_JVM_CACHE_FLAG"))

        val sharedArchive = runChildAgent(javaBin, agentJar, listOf("-XX:SharedArchiveFile=${tmp.resolve("app.jsa")}"), sealedJar)
        assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG.code, sharedArchive.exitCode)
        assertTrue(sharedArchive.stderr.contains("ERR_FORBIDDEN_JVM_CACHE_FLAG"))

        val tamperedJar = tamperClassesAllow(sealedJar, tmp.resolve("app-tampered.jar"))
        val tamperRun = runChildAgent(javaBin, agentJar, emptyList(), tamperedJar)
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, tamperRun.exitCode)
        assertTrue(tamperRun.stderr.contains("ERR_SBOB_INTEGRITY_VERIFICATION_FAILED"))
    }

    private data class ProcessOutcome(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    )

    private fun runChildAgent(
        javaBin: String,
        agentJar: Path,
        jvmFlags: List<String>,
        appJar: Path,
        appArgs: List<String> = emptyList(),
    ): ProcessOutcome {
        val cmd =
            buildList {
                add(javaBin)
                add("-javaagent:$agentJar=kernelMode=dry-run")
                addAll(jvmFlags)
                add("-jar")
                add(appJar.toString())
                addAll(appArgs)
            }
        val proc = ProcessBuilder(cmd).start()
        val stdout = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        val stderr = proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "Child JVM timed out: $cmd")
        return ProcessOutcome(proc.exitValue(), stdout, stderr)
    }

    private fun buildAndSealFixtureJar(tmp: Path): Path {
        val srcDir = tmp.resolve("fixture-src")
        val outDir = tmp.resolve("fixture-classes")
        Files.createDirectories(srcDir)
        Files.createDirectories(outDir)

        val sources =
            listOf(
                writeJavaSource(srcDir, "org/springframework/boot/loader/launch/JarLauncher.java", jarLauncherJava()),
                writeJavaSource(srcDir, "com/acme/orders/OrderApplication.java", orderAppJava()),
                writeJavaSource(
                    srcDir,
                    "com/acme/orders/OrderApplication__ApplicationContextInitializer.java",
                    aotInitJava(),
                ),
                writeJavaSource(srcDir, "com/acme/orders/DeadGadget.java", deadGadgetJava()),
            )
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("-d", outDir.toString()),
                        null,
                        fm.getJavaFileObjectsFromPaths(sources),
                    ).call()
            assertTrue(ok, "Fixture javac failed")
        }

        val rawJar = tmp.resolve("fixture-raw.jar")
        writeRawFixtureJar(rawJar, outDir)
        val sealedJar = tmp.resolve("fixture-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        return sealedJar
    }

    private fun writeRawFixtureJar(
        rawJar: Path,
        outDir: Path,
    ) {
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        val compiledFiles = Files.walk(outDir).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
        JarOutputStream(Files.newOutputStream(rawJar)).use { jos ->
            putZipBytes(jos, "META-INF/MANIFEST.MF", manifest)
            for (path in compiledFiles) {
                val rel = outDir.relativize(path).invariantSeparatorsPathString
                val target =
                    if (rel.startsWith("org/springframework/boot/loader/")) rel else "BOOT-INF/classes/$rel"
                putZipBytes(jos, target, Files.readAllBytes(path))
            }
        }
    }

    private fun writeJavaSource(
        root: Path,
        relPath: String,
        content: String,
    ): Path {
        val target = root.resolve(relPath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content, StandardCharsets.UTF_8)
        return target
    }

    private fun putZipBytes(
        jos: JarOutputStream,
        entryName: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(entryName))
        jos.write(bytes)
        jos.closeEntry()
    }

    private fun tamperClassesAllow(
        sealedJar: Path,
        tamperedJar: Path,
    ): Path {
        val entries = readZipEntries(sealedJar)
        entries[SbobSealManifest.PATH_CLASSES_ALLOW] = "com/evil/Backdoor\n".toByteArray(StandardCharsets.UTF_8)
        ZipOutputStream(Files.newOutputStream(tamperedJar)).use { zos ->
            for ((name, bytes) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return tamperedJar
    }

    private fun readZipEntries(jarPath: Path): LinkedHashMap<String, ByteArray> {
        val map = LinkedHashMap<String, ByteArray>()
        ZipFile(jarPath.toFile()).use { zf ->
            val enum = zf.entries()
            while (enum.hasMoreElements()) {
                val entry = enum.nextElement()
                if (!entry.isDirectory) {
                    map[entry.name] = zf.getInputStream(entry).use { it.readAllBytes() }
                }
            }
        }
        return map
    }

    private fun jarLauncherJava(): String =
        """
        package org.springframework.boot.loader.launch;

        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Path;
        import java.util.jar.JarEntry;
        import java.util.jar.JarFile;

        public final class JarLauncher {
            public static void main(String[] args) throws Throwable {
                Path jarPath = Path.of(JarLauncher.class.getProtectionDomain().getCodeSource().getLocation().toURI());
                ClassLoader launched = new ClassLoader(ClassLoader.getPlatformClassLoader()) {
                    @Override
                    protected Class<?> findClass(String name) throws ClassNotFoundException {
                        String entryName = "BOOT-INF/classes/" + name.replace('.', '/') + ".class";
                        try (JarFile jf = new JarFile(jarPath.toFile())) {
                            JarEntry entry = jf.getJarEntry(entryName);
                            if (entry == null) {
                                throw new ClassNotFoundException(name);
                            }
                            byte[] bytes = jf.getInputStream(entry).readAllBytes();
                            return defineClass(name, bytes, 0, bytes.length);
                        } catch (Exception ex) {
                            throw new ClassNotFoundException(name, ex);
                        }
                    }
                };
                Class<?> appClass = Class.forName("com.acme.orders.OrderApplication", true, launched);
                MethodHandles.publicLookup()
                    .findStatic(appClass, "main", MethodType.methodType(void.class, String[].class))
                    .invokeExact(args);
            }
        }
        """.trimIndent()

    private fun orderAppJava(): String =
        """
        package com.acme.orders;

        import java.lang.invoke.MethodHandles;

        public final class OrderApplication {
            public static void main(String[] args) throws Throwable {
                if (args.length == 2 && "--load-dead-gadget".equals(args[0])) {
                    try {
                        Class<?> cls = OrderApplication.class.getClassLoader().loadClass(args[1]);
                        MethodHandles.lookup().ensureInitialized(cls);
                        System.out.println("UNEXPECTED_GADGET_LOADED");
                    } catch (ExceptionInInitializerError err) {
                        if (err.getCause() instanceof SecurityException) {
                            System.out.println("POISON_BLOCKED");
                            return;
                        }
                        throw err;
                    }
                    return;
                }
                System.out.println("APP_OK");
            }
        }
        """.trimIndent()

    private fun aotInitJava(): String =
        """
        package com.acme.orders;

        public final class OrderApplication__ApplicationContextInitializer {
        }
        """.trimIndent()

    private fun deadGadgetJava(): String =
        """
        package com.acme.orders;

        public final class DeadGadget {
            public static void exec() throws Exception {
                new ProcessBuilder("true").start();
            }
        }
        """.trimIndent()
}
