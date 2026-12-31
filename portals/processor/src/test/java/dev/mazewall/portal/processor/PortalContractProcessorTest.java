package dev.mazewall.portal.processor;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class PortalContractProcessorTest {
    @Test
    void acceptsValidPortalContractWithRichTypesAndSealedHierarchy(@TempDir Path tempDir)
            throws IOException {
        CompilationResult result =
                compile(
                        tempDir,
                        source(
                                "sample/ValidContract.java",
                                """
                                package sample;

                                import dev.mazewall.portal.Capability;
                                import dev.mazewall.portal.PortalInputSnapshotAdapter;
                                import dev.mazewall.portal.processor.PortalContract;
                                import java.io.InputStream;
                                import java.math.BigInteger;
                                import java.time.LocalDate;
                                import java.util.List;
                                import java.util.Map;
                                import java.util.Optional;
                                import java.util.Set;
                                import java.util.UUID;

                                @PortalContract
                                public interface ValidContract {
                                    enum Mode { FAST, SAFE }
                                    record Payload(String name, LocalDate date, BigInteger amount) {}
                                    sealed interface Outcome permits Ok, Err {}
                                    record Ok(int[] scores, UUID id) implements Outcome {}
                                    record Err(String message) implements Outcome {}

                                    Outcome run(
                                            Payload payload,
                                            Mode mode,
                                            List<String> tags,
                                            Set<Integer> codes,
                                            Optional<String> note,
                                            Map<String, byte[]> blobs,
                                            Capability.ReadFd input,
                                            @PortalInputSnapshotAdapter(maximumBytes = 1024) InputStream stream);

                                    void ping();
                                }
                                """));
        assertTrue(result.succeeded(), () -> "Expected valid contract to compile: " + result.errors());
    }

    @Test
    void rejectsNonInterfaceContract(@TempDir Path tempDir) throws IOException {
        CompilationResult result =
                compile(
                        tempDir,
                        source(
                                "sample/BadClass.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public final class BadClass {}
                                """));
        assertFalse(result.succeeded());
        assertTrue(result.errors().contains("public interface"), result.errors());
    }

    @Test
    void rejectsForbiddenJdkTypesAndReturnReadFd(@TempDir Path tempDir) throws IOException {
        CompilationResult fileResult =
                compile(
                        tempDir.resolve("file"),
                        source(
                                "sample/FileContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                import java.io.File;
                                @PortalContract
                                public interface FileContract {
                                    File open(String path);
                                }
                                """));
        assertFalse(fileResult.succeeded());

        CompilationResult returnFdResult =
                compile(
                        tempDir.resolve("fd"),
                        source(
                                "sample/FdReturnContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.Capability;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public interface FdReturnContract {
                                    Capability.ReadFd leak();
                                }
                                """));
        assertFalse(returnFdResult.succeeded());
        assertTrue(returnFdResult.errors().contains("ReadFd"), returnFdResult.errors());

        CompilationResult rawStreamResult =
                compile(
                        tempDir.resolve("stream"),
                        source(
                                "sample/RawStreamContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                import java.io.InputStream;
                                @PortalContract
                                public interface RawStreamContract {
                                    void ingest(InputStream stream);
                                }
                                """));
        assertFalse(rawStreamResult.succeeded());
    }

    @Test
    void rejectsBadMapKeyObjectArrayNonSealedSubtypeAndGenericMethod(@TempDir Path tempDir)
            throws IOException {
        CompilationResult badMapKey =
                compile(
                        tempDir.resolve("map"),
                        source(
                                "sample/BadMapContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                import java.util.Map;
                                @PortalContract
                                public interface BadMapContract {
                                    void put(Map<byte[], String> values);
                                }
                                """));
        assertFalse(badMapKey.succeeded());
        assertTrue(badMapKey.errors().contains("map key"), badMapKey.errors());

        CompilationResult objectArray =
                compile(
                        tempDir.resolve("arr"),
                        source(
                                "sample/BadArrayContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public interface BadArrayContract {
                                    void accept(String[] items);
                                }
                                """));
        assertFalse(objectArray.succeeded());
        assertTrue(objectArray.errors().contains("array"), objectArray.errors());

        CompilationResult nonSealed =
                compile(
                        tempDir.resolve("sealed"),
                        source(
                                "sample/NonSealedContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public interface NonSealedContract {
                                    sealed interface Event permits OpenEvent {}
                                    non-sealed class OpenEvent implements Event {}
                                    Event next();
                                }
                                """));
        assertFalse(nonSealed.succeeded());
        assertTrue(nonSealed.errors().contains("final, enum, or sealed"), nonSealed.errors());

        CompilationResult genericMethod =
                compile(
                        tempDir.resolve("generic"),
                        source(
                                "sample/GenericContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public interface GenericContract {
                                    <T> T echo(T value);
                                }
                                """));
        assertFalse(genericMethod.succeeded());
        assertTrue(genericMethod.errors().contains("generic"), genericMethod.errors());

        CompilationResult recursive =
                compile(
                        tempDir.resolve("recursive"),
                        source(
                                "sample/RecursiveContract.java",
                                """
                                package sample;
                                import dev.mazewall.portal.processor.PortalContract;
                                @PortalContract
                                public interface RecursiveContract {
                                    record Node(Node next) {}
                                    Node root();
                                }
                                """));
        assertFalse(recursive.succeeded());
        assertTrue(recursive.errors().contains("recursive"), recursive.errors());
    }

    private static CompilationResult compile(Path outDir, JavaFileObject... sources)
            throws IOException {
        java.nio.file.Files.createDirectories(outDir);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(outDir));
            List<String> options =
                    List.of(
                            "--release",
                            "25",
                            "-classpath",
                            System.getProperty("java.class.path"));
            JavaCompiler.CompilationTask task =
                    compiler.getTask(null, files, diagnostics, options, null, List.of(sources));
            task.setProcessors(List.of(new PortalContractProcessor()));
            boolean ok = Boolean.TRUE.equals(task.call());
            StringBuilder errors = new StringBuilder();
            for (Diagnostic<? extends JavaFileObject> diagnostic : diagnostics.getDiagnostics()) {
                if (diagnostic.getKind() == Diagnostic.Kind.ERROR) {
                    errors.append(diagnostic.getMessage(null)).append('\n');
                }
            }
            return new CompilationResult(ok, errors.toString());
        }
    }

    private static JavaFileObject source(String path, String content) {
        return new SimpleJavaFileObject(
                URI.create("string:///" + path), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return content;
            }
        };
    }

    private record CompilationResult(boolean succeeded, String errors) {}
}
