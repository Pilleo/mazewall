package io.mazewall.sbob.agent

import io.mazewall.sbob.core.JarSealer
import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.runtime.SbobKernelLockdown
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.DiagnosticCollector
import javax.tools.JavaFileObject
import javax.tools.ToolProvider
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobLiveKernelEnforcementIntegrationTest {
    @Test
    fun `compiles seals and enforces live Seccomp Stage K0, Stage K1, native staging, and ScopedEntrypoint isolation`(
        @TempDir tmp: Path,
    ) {
        verifyLiveEnforcement(tmp = tmp, requireLandlock = false)
    }

    @Test
    fun `enforces Stage K0 Landlock and Seccomp, native staging, Stage K1 ratchet, and ScopedEntrypoint isolation under live Linux kernel`(
        @TempDir tmp: Path,
    ) {
        verifyLiveEnforcement(tmp = tmp, requireLandlock = true)
    }

    private fun verifyLiveEnforcement(
        tmp: Path,
        requireLandlock: Boolean,
    ) {
        val agentJar = Path.of(requireNotNull(System.getProperty("sbob.agent.bundleJar")) { "Missing sbob.agent.bundleJar" })
        assertTrue(Files.isRegularFile(agentJar), "Missing built agent JAR: $agentJar")

        val nativeBytes = "SBOB-LIVE-KERNEL-DRIVER-V1".toByteArray(StandardCharsets.UTF_8)
        val expectedSha = Sha256.hex(nativeBytes)
        val sealedJar = buildAndSealLiveFixtureJar(tmp, agentJar, nativeBytes)
        verifySealedContract(sealedJar, expectedSha)

        val caps = SbobKernelLockdown.defaultBackend().probeCapabilities()
        val kernelReady =
            if (requireLandlock) {
                caps.isLinux && caps.seccompSupported && caps.seccompTsyncSupported && caps.landlockSupported
            } else {
                caps.isLinux && caps.seccompSupported && caps.seccompTsyncSupported
            }
        Assumptions.assumeTrue(
            kernelReady,
            "Requires Linux kernel capabilities (requireLandlock=$requireLandlock, isLinux=${caps.isLinux}, " +
                "seccompTsync=${caps.seccompTsyncSupported}, landlock=${caps.landlockSupported})",
        )

        val allowedDir = Files.createDirectories(tmp.resolve("allowed-io"))
        val deniedDir = Files.createDirectories(tmp.resolve("denied-io"))
        val readableFile = tmp.resolve("readable.txt")
        Files.writeString(readableFile, "LIVE_KERNEL_READ_OK", StandardCharsets.UTF_8)
        val authorizedSo = tmp.resolve("authorized.so")
        Files.write(authorizedSo, nativeBytes)
        val tamperedSo = tmp.resolve("tampered.so")
        Files.writeString(tamperedSo, "TAMPERED_SO", StandardCharsets.UTF_8)

        val outcome =
            runEnforcedChildJvm(
                agentJar = agentJar,
                sealedJar = sealedJar,
                allowedDir = allowedDir,
                appArgs =
                    listOf(
                        allowedDir.toString(),
                        deniedDir.toString(),
                        readableFile.toString(),
                        authorizedSo.toString(),
                        tamperedSo.toString(),
                        expectedSha,
                        requireLandlock.toString(),
                    ),
            )
        assertEquals(0, outcome.exitCode, "Enforced child JVM failed: stdout=${outcome.stdout}\nstderr=${outcome.stderr}")
        assertExpectedMarkers(outcome, checkLandlock = requireLandlock)
    }

    private fun verifySealedContract(
        sealedJar: Path,
        expectedSha: String,
    ) {
        val verified = SealVerifier.loadVerifiedFatJar(sealedJar)
        val profile = verified.jvmProfile
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in profile.processEffects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in profile.processEffects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in profile.processEffects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in profile.processEffects.required)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ !in profile.processEffects.steadyStatePostStartupDrop)
        val enclave = profile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertTrue(enclave != null && JvmEffect.JVM_EFFECT_FS_READ in enclave.deniedEffects)
        assertTrue(profile.nativeLibraries.bundledLoadAllowed.any { it.sha256 == expectedSha })
    }

    private fun assertExpectedMarkers(
        outcome: ChildOutcome,
        checkLandlock: Boolean,
    ) {
        val expectedMarkers =
            buildList {
                add("K0_EXEC_BLOCKED")
                add("K0_ALLOWED_WRITE_OK")
                if (checkLandlock) {
                    add("K0_DENIED_WRITE_BLOCKED")
                }
                add("K0_READ_OK")
                add("K0_NATIVE_STAGED_OK")
                add("K0_NATIVE_TAMPER_BLOCKED")
                add("K0_BIND_OK")
                add("K1_RATCHET_OK")
                add("K1_NATIVE_LOAD_BLOCKED")
                add("K1_BIND_BLOCKED")
                add("K1_ENCLAVE_READ_BLOCKED")
                add("K1_CALLER_READ_STILL_OK")
            }
        for (marker in expectedMarkers) {
            assertTrue(
                marker in outcome.stdout,
                "Missing expected live kernel enforcement marker '$marker'\nstdout=${outcome.stdout}\nstderr=${outcome.stderr}",
            )
        }
    }

    private data class ChildOutcome(
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    )

    private fun runEnforcedChildJvm(
        agentJar: Path,
        sealedJar: Path,
        allowedDir: Path,
        appArgs: List<String>,
    ): ChildOutcome {
        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val cmd =
            buildList {
                add(javaBin)
                add("--enable-native-access=ALL-UNNAMED")
                add("-Djava.io.tmpdir=$allowedDir")
                add("-javaagent:$agentJar=kernelMode=enforce,haltOnFailure=true,writablePaths=$allowedDir")
                add("-jar")
                add(sealedJar.toString())
                addAll(appArgs)
            }
        val proc = ProcessBuilder(cmd).start()
        val stdout = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        val stderr = proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertTrue(proc.waitFor(30, TimeUnit.SECONDS), "Timed out waiting for live enforced child JVM: $cmd")
        return ChildOutcome(proc.exitValue(), stdout, stderr)
    }

    private fun buildAndSealLiveFixtureJar(
        tmp: Path,
        agentJar: Path,
        nativeBytes: ByteArray,
    ): Path {
        val srcDir = tmp.resolve("live-src")
        val outDir = tmp.resolve("live-classes")
        Files.createDirectories(outDir)

        val sources =
            listOf(
                writeJavaSource(srcDir, "org/springframework/boot/loader/launch/JarLauncher.java", jarLauncherJava()),
                writeJavaSource(srcDir, "org/springframework/web/bind/annotation/RestController.java", restControllerStubJava()),
                writeJavaSource(srcDir, "org/springframework/web/bind/annotation/GetMapping.java", getMappingStubJava()),
                writeJavaSource(srcDir, "com/acme/orders/OrderController.java", orderControllerJava()),
                writeJavaSource(srcDir, "com/acme/orders/DriverLoader.java", driverLoaderJava()),
                writeJavaSource(srcDir, "com/acme/orders/EnclaveWorker.java", enclaveWorkerJava()),
                writeJavaSource(srcDir, "com/acme/orders/OrderApplication.java", orderApplicationJava()),
                writeJavaSource(
                    srcDir,
                    "com/acme/orders/OrderApplication__ApplicationContextInitializer.java",
                    aotInitializerJava(),
                ),
            )
        compileJavaSources(sources, agentJar, outDir)

        val rawJar = tmp.resolve("live-raw.jar")
        packageFatJar(rawJar, outDir, nativeBytes)
        val sealedJar = tmp.resolve("live-sealed.jar")
        JarSealer.sealFatJar(rawJar, sealedJar)
        return sealedJar
    }

    private fun compileJavaSources(
        sources: List<Path>,
        agentJar: Path,
        outDir: Path,
    ) {
        val diagnostics = DiagnosticCollector<JavaFileObject>()
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler()) { "JDK javac required" }
        compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        diagnostics,
                        listOf("--release", "25", "-cp", agentJar.toString(), "-d", outDir.toString()),
                        null,
                        fm.getJavaFileObjectsFromPaths(sources),
                    ).call()
            val renderedDiagnostics =
                diagnostics.diagnostics.joinToString("\n") { diag ->
                    "${diag.kind}: ${diag.source?.name}:${diag.lineNumber}: ${diag.getMessage(null)}"
                }
            assertTrue(ok, "Failed to compile live kernel fixture sources:\n$renderedDiagnostics")
        }
    }

    private fun packageFatJar(
        rawJar: Path,
        outDir: Path,
        nativeBytes: ByteArray,
    ) {
        val manifest =
            listOf(
                "Manifest-Version: 1.0",
                "Main-Class: org.springframework.boot.loader.launch.JarLauncher",
                "Spring-Boot-Version: 4.2.0",
                "Start-Class: com.acme.orders.OrderApplication",
            ).joinToString("\r\n", postfix = "\r\n\r\n").toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(rawJar)).use { jos ->
            putZipBytes(jos, "META-INF/MANIFEST.MF", manifest)
            putZipBytes(jos, "META-INF/native/libdriver.so", nativeBytes)
            val compiled = Files.walk(outDir).use { stream -> stream.filter { Files.isRegularFile(it) }.sorted().toList() }
            for (path in compiled) {
                val rel = outDir.relativize(path).invariantSeparatorsPathString
                val entryName = if (rel.startsWith("org/springframework/boot/loader/")) rel else "BOOT-INF/classes/$rel"
                putZipBytes(jos, entryName, Files.readAllBytes(path))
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

    private fun jarLauncherJava(): String =
        """
        package org.springframework.boot.loader.launch;

        import java.io.IOException;
        import java.lang.invoke.MethodHandles;
        import java.lang.invoke.MethodType;
        import java.nio.file.Path;
        import java.util.jar.JarEntry;
        import java.util.jar.JarFile;

        public final class JarLauncher {
            public static void main(String[] args) throws Throwable {
                try {
                    new ProcessBuilder("/bin/true").start();
                    throw new AssertionError("ProcessBuilder unexpectedly succeeded under Stage K0");
                } catch (IOException expected) {
                    System.out.println("K0_EXEC_BLOCKED:" + expected.getClass().getSimpleName());
                }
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

    private fun restControllerStubJava(): String =
        """
        package org.springframework.web.bind.annotation;
        import java.lang.annotation.Retention;
        import java.lang.annotation.RetentionPolicy;
        @Retention(RetentionPolicy.RUNTIME)
        public @interface RestController {}
        """.trimIndent()

    private fun getMappingStubJava(): String =
        """
        package org.springframework.web.bind.annotation;
        import java.lang.annotation.Retention;
        import java.lang.annotation.RetentionPolicy;
        @Retention(RetentionPolicy.RUNTIME)
        public @interface GetMapping { String[] value() default {}; }
        """.trimIndent()

    private fun orderControllerJava(): String =
        """
        package com.acme.orders;

        import java.io.IOException;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import org.springframework.web.bind.annotation.GetMapping;
        import org.springframework.web.bind.annotation.RestController;

        @RestController
        public final class OrderController {
            @GetMapping("/orders")
            public String readOrder(String filePath) throws IOException {
                return Files.readString(Path.of(filePath));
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

    private fun enclaveWorkerJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.annotations.SbobScope;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.concurrent.Callable;

        public final class EnclaveWorker {
            @SbobScope(id = "pure-compute-enclave")
            public String compute(String input) {
                return "PURE:" + input;
            }

            public static final class ReadProbeCallable implements Callable<String> {
                private final Path readableFile;

                public ReadProbeCallable(Path readableFile) {
                    this.readableFile = readableFile;
                }

                @Override
                public String call() throws Exception {
                    return Files.readString(readableFile);
                }
            }
        }
        """.trimIndent()

    private fun aotInitializerJava(): String =
        """
        package com.acme.orders;

        public final class OrderApplication__ApplicationContextInitializer {}
        """.trimIndent()

    private fun orderApplicationJava(): String =
        """
        package com.acme.orders;

        import io.mazewall.sbob.agent.AgentRuntimeState;
        import io.mazewall.sbob.agent.SbobAgent;
        import io.mazewall.sbob.runtime.SbobEnclaveRunner;
        import io.mazewall.sbob.runtime.SbobKernelLockdown;
        import io.mazewall.sbob.runtime.StageK1Request;
        import io.mazewall.sbob.schema.SbobJvmProfile;
        import java.io.IOException;
        import java.net.ServerSocket;
        import java.nio.file.AccessDeniedException;
        import java.nio.file.Files;
        import java.nio.file.Path;
        import java.util.List;
        import java.util.Map;
        import java.util.Set;
        import kotlin.Unit;

        public final class OrderApplication {
            public static void main(String[] args) throws Exception {
                Path allowedDir = Path.of(args[0]);
                Path deniedDir = Path.of(args[1]);
                Path readableFile = Path.of(args[2]);
                Path authorizedSo = Path.of(args[3]);
                Path tamperedSo = Path.of(args[4]);
                String expectedSha = args[5];
                boolean checkLandlock = args.length > 6 && "true".equals(args[6]);

                // Ensure EnclaveWorker and OrderController are loaded under C_AOT.
                new EnclaveWorker().compute("warmup");
                new OrderController().readOrder(readableFile.toString());

                // 1. Stage K0 Landlock write-allowlist enforcement.
                Files.writeString(allowedDir.resolve("allowed.txt"), "ok");
                System.out.println("K0_ALLOWED_WRITE_OK");

                if (checkLandlock) {
                    try {
                        Files.writeString(deniedDir.resolve("denied.txt"), "bad");
                        throw new AssertionError("Denied write unexpectedly succeeded");
                    } catch (AccessDeniedException expected) {
                        System.out.println("K0_DENIED_WRITE_BLOCKED");
                    }
                }

                String content = Files.readString(readableFile);
                if (!"LIVE_KERNEL_READ_OK".equals(content)) {
                    throw new AssertionError("Unexpected file content: " + content);
                }
                System.out.println("K0_READ_OK");

                // 2. Stage K0 NativeLibraryLoadGuard TOCTOU staging & tamper rejection.
                try {
                    DriverLoader.load(authorizedSo.toString());
                    throw new AssertionError("Expected UnsatisfiedLinkError on non-ELF dummy .so");
                } catch (UnsatisfiedLinkError expected) {
                    String msg = expected.getMessage() == null ? "" : expected.getMessage();
                    if (!msg.contains("lib-" + expectedSha + ".so")) {
                        throw new AssertionError("Expected staged lib-" + expectedSha + ".so in error: " + msg);
                    }
                    System.out.println("K0_NATIVE_STAGED_OK");
                }

                try {
                    DriverLoader.load(tamperedSo.toString());
                    throw new AssertionError("Expected SecurityException for tampered .so");
                } catch (SecurityException expected) {
                    System.out.println("K0_NATIVE_TAMPER_BLOCKED");
                }

                try (ServerSocket preK1 = new ServerSocket(0)) {
                    if (preK1.getLocalPort() <= 0) {
                        throw new AssertionError("Expected bound ephemeral port under Stage K0");
                    }
                    System.out.println("K0_BIND_OK");
                }

                // 3. Stage K1 live ratchet.
                AgentRuntimeState state = SbobAgent.INSTANCE.activeState();
                if (state == null) {
                    throw new AssertionError("Expected active SbobAgent state");
                }
                SbobJvmProfile profile = state.getBundle().getJvmProfile();
                SbobKernelLockdown.INSTANCE.engageStageK1(
                    new StageK1Request(
                        profile,
                        List.of("prod"),
                        Map.of(),
                        Map.of(),
                        Set.of(),
                        null,
                        clsName -> Unit.INSTANCE
                    ),
                    SbobKernelLockdown.INSTANCE.defaultBackend(Path.of("/proc/self/fdinfo"))
                );
                System.out.println("K1_RATCHET_OK");

                // 4. Post-K1 enforcement: native lib drop, bind drop, and thread-local enclave FS_READ isolation.
                try {
                    DriverLoader.load(authorizedSo.toString());
                    throw new AssertionError("Post-K1 native load unexpectedly succeeded");
                } catch (SecurityException expected) {
                    System.out.println("K1_NATIVE_LOAD_BLOCKED");
                }

                try (ServerSocket ss = new ServerSocket(0)) {
                    throw new AssertionError("Post-K1 ServerSocket bind unexpectedly succeeded on port " + ss.getLocalPort());
                } catch (IOException expected) {
                    System.out.println("K1_BIND_BLOCKED");
                }

                SbobEnclaveRunner runner = new SbobEnclaveRunner(profile);
                try {
                    runner.execute("pure-compute-enclave", new EnclaveWorker.ReadProbeCallable(readableFile));
                    throw new AssertionError("Enclave FS read unexpectedly succeeded");
                } catch (Exception expected) {
                    if (!(expected instanceof IOException)) {
                        throw new AssertionError("Expected IOException from enclave FS read, got: " + expected, expected);
                    }
                    System.out.println("K1_ENCLAVE_READ_BLOCKED");
                }

                String stillReadable = Files.readString(readableFile);
                if (!"LIVE_KERNEL_READ_OK".equals(stillReadable)) {
                    throw new AssertionError("Caller read broken after enclave execution");
                }
                System.out.println("K1_CALLER_READ_STILL_OK");
            }
        }
        """.trimIndent()
}
