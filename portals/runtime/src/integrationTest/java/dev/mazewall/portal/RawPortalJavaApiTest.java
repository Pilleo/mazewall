package dev.mazewall.portal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

@Execution(ExecutionMode.SAME_THREAD)
class RawPortalJavaApiTest {
    @Test
    void javaCallerCanBuildGrantReadFdAndInvokeRawPortal(@TempDir Path tempDir) throws Exception {
        assumeTrue(System.getProperty("os.name").toLowerCase().contains("linux"));
        Path grantDir = Files.createDirectory(tempDir.resolve("data"));
        Files.writeString(grantDir.resolve("hello.txt"), "hello-from-java-api");
        Path handlerJar = buildJavaHandlerJar(tempDir);
        List<Path> runtimeCp =
                Arrays.stream(System.getProperty("dev.mazewall.portal.worker.classpath").split(File.pathSeparator))
                        .filter(s -> !s.isBlank())
                        .map(Path::of)
                        .toList();

        PortalGrantRootId rootId = new PortalGrantRootId("data");
        PortalGrantRoots roots = PortalGrantRoots.of(new PortalGrantRoot(rootId, grantDir));
        try (RawPortal portal =
                RawPortal.builder("test.java.JavaRawHandler", runtimeCp, List.of(handlerJar))
                        .limits(new PortalRuntimeLimits())
                        .grantRoots(roots)
                        .open()) {
            try (Capability.ReadFd grant = portal.openReadOnly(rootId, "hello.txt")) {
                byte[] reply = portal.invoke("read", new byte[0], grant);
                assertEquals("hello-from-java-api", new String(reply, StandardCharsets.UTF_8));
            }
        }
    }

    private static Path buildJavaHandlerJar(Path tempDir) throws Exception {
        Path work = Files.createTempDirectory(tempDir, "java-handler-");
        Path srcDir = Files.createDirectory(work.resolve("src"));
        Path outDir = Files.createDirectory(work.resolve("out"));
        Path srcFile = srcDir.resolve("test/java/JavaRawHandler.java");
        Files.createDirectories(srcFile.getParent());
        Files.writeString(
                srcFile,
                """
                package test.java;
                import dev.mazewall.portal.Capability;
                import dev.mazewall.portal.RawPortalHandler;
                import java.io.ByteArrayOutputStream;
                import java.util.List;
                public class JavaRawHandler implements RawPortalHandler {
                    @Override
                    public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                        Capability.ReadFd fd = capabilities.get(0);
                        ByteArrayOutputStream out = new ByteArrayOutputStream();
                        byte[] buf = new byte[128];
                        int n;
                        while ((n = fd.read(buf)) > 0) {
                            out.write(buf, 0, n);
                        }
                        return out.toByteArray();
                    }
                }
                """);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK javac is required");
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(null, null, null)) {
            var units = fm.getJavaFileObjectsFromPaths(List.of(srcFile));
            List<String> options = List.of("-d", outDir.toString(), "-classpath", System.getProperty("java.class.path"));
            assertTrue(compiler.getTask(null, fm, null, options, null, units).call());
        }
        Path jar = tempDir.resolve("java-raw-handler.jar");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar));
                var stream = Files.walk(outDir)) {
            for (Path p : stream.filter(Files::isRegularFile).toList()) {
                String rel = outDir.relativize(p).toString().replace(File.separatorChar, '/');
                out.putNextEntry(new JarEntry(rel));
                out.write(Files.readAllBytes(p));
                out.closeEntry();
            }
        }
        Files.setPosixFilePermissions(jar, PosixFilePermissions.fromString("rw-r--r--"));
        return jar;
    }
}
