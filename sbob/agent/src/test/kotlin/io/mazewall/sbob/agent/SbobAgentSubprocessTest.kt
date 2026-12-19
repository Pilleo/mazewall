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

        val observeReport = tmp.resolve("observe/report.json")
        val observeRun =
            runChildAgent(
                javaBin = javaBin,
                agentJar = agentJar,
                jvmFlags = emptyList(),
                appJar = sealedJar,
                appArgs = listOf("--load-dead-gadget", "com.acme.orders.DeadGadget"),
                agentArgs = "kernelMode=observe,observeReport=$observeReport",
            )
        assertEquals(0, observeRun.exitCode, "Observe mode must not poison dead gadget, stderr=${observeRun.stderr}")
        assertTrue(observeRun.stdout.contains("UNEXPECTED_GADGET_LOADED"), "Expected gadget load to proceed in observe mode, stdout=${observeRun.stdout}")
        assertTrue(observeRun.stderr.contains("[SBOB-AGENT OBSERVE]"), "Expected prominent observe-mode warning, stderr=${observeRun.stderr}")
        assertTrue(Files.isRegularFile(observeReport), "Expected observeReport written on shutdown: $observeReport")
        val reportJson = Files.readString(observeReport, StandardCharsets.UTF_8)
        assertTrue(reportJson.contains("com/acme/orders/DeadGadget"), "Expected missing class in observe report: $reportJson")
        assertTrue(reportJson.contains("\"type\": \"com.acme.orders.DeadGadget\""), "Expected reflection hint in observe report: $reportJson")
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
        agentArgs: String = "kernelMode=dry-run",
    ): ProcessOutcome {
        val cmd =
            buildList {
                add(javaBin)
                add("-javaagent:$agentJar=$agentArgs")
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

    @Test
    fun `executes sealed Fat JAR with bundled native driver under live javaagent and enforces staging tampering and K1 cutoff`(
        @TempDir tmp: Path,
    ) {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar property" })
        assertTrue(Files.isRegularFile(agentJar))

        val nativeBytes = "SBOB-AUTHORIZED-DUMMY-SO-V1-0123456789ABCDEF".toByteArray(StandardCharsets.UTF_8)
        val expectedSha =
            io.mazewall.sbob.schema.Sha256
                .hex(nativeBytes)
        val sealedJar = buildAndSealNativeDriverJar(tmp, agentJar, nativeBytes)
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()

        val authorized = runChildAgent(javaBin, agentJar, emptyList(), sealedJar, listOf("--load-authorized"))
        assertEquals(0, authorized.exitCode, "Authorized driver load stderr=${authorized.stderr}")
        assertTrue(
            authorized.stdout.contains("STAGED_DLOPEN_REACHED:") &&
                authorized.stdout.contains("lib-$expectedSha/"),
            "Expected System.load to hit TOCTOU-staged lib-$expectedSha/, stdout=${authorized.stdout}",
        )

        val tampered = runChildAgent(javaBin, agentJar, emptyList(), sealedJar, listOf("--load-tampered"))
        assertEquals(0, tampered.exitCode, "Tampered driver load stderr=${tampered.stderr}")
        assertTrue(
            tampered.stdout.contains("GUARD_SECURITY_BLOCKED:"),
            "Expected tampered driver to be blocked by SecurityException, stdout=${tampered.stdout}",
        )

        val afterK1 = runChildAgent(javaBin, agentJar, emptyList(), sealedJar, listOf("--load-after-k1"))
        assertEquals(0, afterK1.exitCode, "Post-K1 driver load stderr=${afterK1.stderr}")
        assertTrue(
            afterK1.stdout.contains("POST_K1_SECURITY_BLOCKED:"),
            "Expected post-K1 authorized driver load to be blocked by SecurityException, stdout=${afterK1.stdout}",
        )
    }

    private fun buildAndSealNativeDriverJar(
        tmp: Path,
        agentJar: Path,
        nativeBytes: ByteArray,
    ): Path {
        val srcDir = tmp.resolve("native-src")
        val outDir = tmp.resolve("native-classes")
        Files.createDirectories(outDir)

        val sources =
            listOf(
                writeFixtureJava(srcDir, "org/springframework/boot/loader/launch/JarLauncher.java", jarLauncherJava()),
                writeFixtureJava(srcDir, "com/acme/orders/OrderApplication.java", nativeOrderAppJava()),
                writeFixtureJava(srcDir, "com/acme/orders/DriverLoader.java", driverLoaderJava()),
                writeFixtureJava(srcDir, "com/acme/orders/OrderApplication__ApplicationContextInitializer.java", aotInitJava()),
            )
        val compiler = requireNotNull(javax.tools.ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8).use { fm ->
            val units = fm.getJavaFileObjectsFromPaths(sources)
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("--release", "25", "-cp", agentJar.toString(), "-d", outDir.toString()),
                        null,
                        units,
                    ).call()
            assertTrue(ok, "Failed to compile native driver subprocess fixture classes")
        }

        val rawJar = tmp.resolve("native-raw.jar")
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(rawJar)).use { jos ->
            writeZipEntry(jos, "META-INF/MANIFEST.MF", manifest)
            writeZipEntry(jos, "META-INF/native/libdriver.so", nativeBytes)
            val compiled = Files.walk(outDir).use { s -> s.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (path in compiled) {
                val rel = outDir.relativize(path).toString().replace('\\', '/')
                val target =
                    if (rel.startsWith("org/springframework/boot/loader/")) {
                        rel
                    } else {
                        "BOOT-INF/classes/$rel"
                    }
                writeZipEntry(jos, target, Files.readAllBytes(path))
            }
        }

        val sealedJar = tmp.resolve("native-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        return sealedJar
    }

    private fun writeFixtureJava(
        root: Path,
        relPath: String,
        content: String,
    ): Path {
        val target = root.resolve(relPath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content, StandardCharsets.UTF_8)
        return target
    }

    private fun writeZipEntry(
        jos: JarOutputStream,
        name: String,
        bytes: ByteArray,
    ) {
        jos.putNextEntry(JarEntry(name))
        jos.write(bytes)
        jos.closeEntry()
    }

    private fun nativeOrderAppJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.runtime.NativeLibraryLoadGuard;
        import java.io.InputStream;
        import java.nio.charset.StandardCharsets;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.jar.JarEntry;
        import java.util.jar.JarFile;

        public final class OrderApplication {
            public static void main(String[] args) throws Exception {
                String mode = args.length > 0 ? args[0] : "";
                byte[] driverBytes;
                try (JarFile jf = new JarFile(System.getProperty("java.class.path"))) {
                    JarEntry entry = jf.getJarEntry("META-INF/native/libdriver.so");
                    if (entry == null) {
                        throw new IllegalStateException("Missing META-INF/native/libdriver.so");
                    }
                    try (InputStream in = jf.getInputStream(entry)) {
                        driverBytes = in.readAllBytes();
                    }
                }
                Path dir = Files.createTempDirectory("driver-extract-");
                Path soPath = dir.resolve("untrusted-driver.so");
                if ("--load-tampered".equals(mode)) {
                    Files.write(soPath, "TAMPERED-BYTES".getBytes(StandardCharsets.UTF_8));
                    try {
                        DriverLoader.load(soPath.toString());
                        System.out.println("UNEXPECTED_TAMPERED_SUCCESS");
                    } catch (SecurityException ex) {
                        System.out.println("GUARD_SECURITY_BLOCKED:" + ex.getMessage());
                    }
                    return;
                }
                Files.write(soPath, driverBytes);
                if ("--load-after-k1".equals(mode)) {
                    NativeLibraryLoadGuard.markSteadyState();
                    try {
                        DriverLoader.load(soPath.toString());
                        System.out.println("UNEXPECTED_AFTER_K1_SUCCESS");
                    } catch (SecurityException ex) {
                        System.out.println("POST_K1_SECURITY_BLOCKED:" + ex.getMessage());
                    }
                    return;
                }
                try {
                    DriverLoader.load(soPath.toString());
                    System.out.println("UNEXPECTED_LOADED");
                } catch (UnsatisfiedLinkError err) {
                    System.out.println("STAGED_DLOPEN_REACHED:" + err.getMessage());
                }
            }
        }
        """.trimIndent()

    private fun driverLoaderJava(): String =
        """
        package com.acme.orders;

        public final class DriverLoader {
            private DriverLoader() {}

            public static void load(String path) {
                System.load(path);
            }
        }
        """.trimIndent()
}
