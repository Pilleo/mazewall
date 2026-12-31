package dev.mazewall.portal.processor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.portal.processor.internal.JavaModelBoundaryClassifier;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer.AnalyzedContract;
import dev.mazewall.portal.processor.internal.JavaModelContractAnalyzer.ContractExtensions;
import dev.mazewall.portal.spi.schema.PortalWireHandleDescriptor;
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer;
import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import javax.annotation.processing.AbstractProcessor;
import javax.annotation.processing.Processor;
import javax.annotation.processing.RoundEnvironment;
import javax.annotation.processing.SupportedAnnotationTypes;
import javax.annotation.processing.SupportedSourceVersion;
import javax.lang.model.SourceVersion;
import javax.lang.model.element.Element;
import javax.lang.model.element.TypeElement;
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

final class PortalHandlesAndCallbacksProcessorTest {
    @Test
    void acceptsValidHandlesAndCallbacksContractWithRuntimeFingerprintParity(@TempDir Path tempDir)
            throws Exception {
        String sourceText =
                """
                package sample;

                import dev.mazewall.portal.Capability;
                import dev.mazewall.portal.PortalBlob;
                import dev.mazewall.portal.PortalCallback;
                import dev.mazewall.portal.PortalGrantFrom;
                import dev.mazewall.portal.PortalHandle;
                import dev.mazewall.portal.processor.PortalContract;
                import java.io.IOException;
                import org.jetbrains.annotations.Nullable;

                @PortalContract
                public interface ValidHandlesAndCallbacks {
                    record Entry(String key, int count) {}

                    @PortalHandle
                    interface Session extends AutoCloseable {
                        Entry append(Entry entry);
                        String summary();
                        void reset();
                        String readDoc(@PortalGrantFrom(root = "docs") Capability.ReadFd fd);
                        PortalBlob exportBlob(String prefix);
                    }

                    @PortalCallback
                    interface Progress {
                        Entry onStep(int step, Entry entry) throws IOException, IllegalStateException;
                        void onNote(@Nullable String message);
                    }

                    @PortalCallback
                    @FunctionalInterface
                    interface Filter {
                        boolean accept(String tag);
                    }

                    String ping(String name);
                    Session openSession(String name);
                    Entry runWithCallbacks(String label, Progress progress, Filter filter);
                    PortalBlob streamWithCallback(String seed, Filter filter);
                }
                """;
        CompilationResult result =
                compileWithProcessors(
                        tempDir.resolve("normal"),
                        List.of(new PortalContractProcessor()),
                        source("sample/ValidHandlesAndCallbacks.java", sourceText));
        assertTrue(result.succeeded(), () -> "Expected valid contract to compile: " + result.errors());

        // Verify byte-for-byte SCHEMA_FINGERPRINT parity between javac JSR-269 analyzer and RuntimeSchemaCompiler.
        AtomicReference<String> processorFingerprint = new AtomicReference<>();
        Path outDir = tempDir.resolve("parity");
        CompilationResult parityResult =
                compileWithProcessors(
                        outDir,
                        List.of(new FingerprintCaptureProcessor(processorFingerprint)),
                        source("sample/ValidHandlesAndCallbacks.java", sourceText));
        assertTrue(parityResult.succeeded(), () -> "Parity compile failed: " + parityResult.errors());
        String captured = processorFingerprint.get();
        assertNotNull(captured, "expected fingerprint from JSR-269 analyzer");

        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {outDir.toUri().toURL()}, getClass().getClassLoader())) {
            Class<?> compiledContract = loader.loadClass("sample.ValidHandlesAndCallbacks");
            var synthesized =
                    RuntimePortalSynthesizer.INSTANCE.synthesizeDispatcher(compiledContract, captured);
            assertEquals(9, synthesized.getMethodIds().length);
            assertEquals(2, synthesized.getCallbackMethodIds().length);
        }
    }

    @Test
    void defaultOverriddenParentMethodInCallbackMatchesRuntimeFingerprintAndRejectsZeroAbstract(@TempDir Path tempDir)
            throws Exception {
        // 1. Sub-interface provides a default override for a parent abstract method (even with non-boundary File return):
        //    the defaulted method must be eliminated before callback validation and match RuntimePortalSynthesizer byte-for-byte.
        String defaultOverrideSource =
                """
                package sample;

                import dev.mazewall.portal.PortalCallback;
                import dev.mazewall.portal.processor.PortalContract;
                import java.io.File;

                @PortalContract
                public interface DefaultOverrideCallbackContract {
                    interface ParentCb {
                        File legacyNonBoundary();
                        String onEvent(String value);
                    }

                    @PortalCallback
                    interface ChildCb extends ParentCb {
                        @Override
                        default File legacyNonBoundary() {
                            return null;
                        }
                    }

                    String run(ChildCb cb);
                }
                """;
        CompilationResult okResult =
                compileWithProcessors(
                        tempDir.resolve("default-override-ok"),
                        List.of(new PortalContractProcessor()),
                        source("sample/DefaultOverrideCallbackContract.java", defaultOverrideSource));
        assertTrue(okResult.succeeded(), () -> "Expected default-overridden callback to compile: " + okResult.errors());

        AtomicReference<String> processorFingerprint = new AtomicReference<>();
        Path parityDir = tempDir.resolve("default-override-parity");
        CompilationResult parityResult =
                compileWithProcessors(
                        parityDir,
                        List.of(new FingerprintCaptureProcessor(processorFingerprint)),
                        source("sample/DefaultOverrideCallbackContract.java", defaultOverrideSource));
        assertTrue(parityResult.succeeded(), () -> "Parity compile failed: " + parityResult.errors());
        String captured = processorFingerprint.get();
        assertNotNull(captured, "expected fingerprint for default-overridden callback contract");

        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {parityDir.toUri().toURL()}, getClass().getClassLoader())) {
            Class<?> compiledContract = loader.loadClass("sample.DefaultOverrideCallbackContract");
            var synthesized =
                    RuntimePortalSynthesizer.INSTANCE.synthesizeDispatcher(compiledContract, captured);
            assertEquals(1, synthesized.getMethodIds().length);
            assertEquals(1, synthesized.getCallbackMethodIds().length);
        }

        // 2. Sub-interface defaults its parent's ONLY abstract method -> 0 abstract methods remain -> fail closed!
        assertRejected(
                tempDir.resolve("default-override-zero"),
                "1..64 abstract methods",
                source(
                        "sample/ZeroAbstractCallbackContract.java",
                        """
                        package sample;

                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface ZeroAbstractCallbackContract {
                            interface ParentCb {
                                String onlyMethod(String x);
                            }

                            @PortalCallback
                            interface AllDefaultCb extends ParentCb {
                                @Override
                                default String onlyMethod(String x) {
                                    return x;
                                }
                            }

                            String run(AllDefaultCb cb);
                        }
                        """));
    }

    @Test
    void rejectsRow1HandleInsideCallbackParamsAndReturns(@TempDir Path tempDir) throws IOException {
        assertRejected(
                tempDir.resolve("cb-handle-param"),
                "@PortalHandle",
                source(
                        "sample/CbHandleParam.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbHandleParam {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            @PortalCallback interface Cb { void take(H handle); }
                            String run(Cb cb);
                        }
                        """));

        assertRejected(
                tempDir.resolve("cb-handle-return"),
                "@PortalHandle",
                source(
                        "sample/CbHandleReturn.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbHandleReturn {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            @PortalCallback interface Cb { H create(); }
                            String run(Cb cb);
                        }
                        """));
    }

    @Test
    void rejectsRow2CallbackOnHandleMethodsAndHandleOpenMethods(@TempDir Path tempDir) throws IOException {
        assertRejected(
                tempDir.resolve("open-with-cb"),
                "deferred to v5.1",
                source(
                        "sample/OpenWithCb.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface OpenWithCb {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            @PortalCallback interface Cb { boolean ok(String tag); }
                            H open(Cb cb);
                        }
                        """));

        assertRejected(
                tempDir.resolve("handle-method-with-cb"),
                "deferred to v5.1",
                source(
                        "sample/HandleMethodWithCb.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HandleMethodWithCb {
                            @PortalCallback interface Cb { boolean ok(String tag); }
                            @PortalHandle interface H extends AutoCloseable { String run(Cb cb); }
                            H open();
                        }
                        """));
    }

    @Test
    void rejectsRow3HandlesAndCallbacksOnNativeEntrypoint(@TempDir Path tempDir) throws IOException {
        CompilationResult nativeHandle =
                compileWithProcessors(
                        tempDir.resolve("native-handle"),
                        List.of(new PortalNativeEntrypointProcessor()),
                        source(
                                "sample/NativeHandleWorker.java",
                                """
                                package sample;
                                import dev.mazewall.portal.PortalHandle;
                                import dev.mazewall.portal.processor.PortalNativeEntrypoint;

                                public final class NativeHandleWorker {
                                    @PortalHandle public interface H extends AutoCloseable { String ping(); }
                                    public interface Svc { H open(); }
                                    @PortalNativeEntrypoint(contract = Svc.class)
                                    public static final class Impl implements Svc {
                                        public Impl() {}
                                        @Override public H open() { return null; }
                                    }
                                }
                                """));
        assertFalse(nativeHandle.succeeded());
        assertTrue(nativeHandle.errors().contains("@PortalHandle"), nativeHandle.errors());

        CompilationResult nativeCallback =
                compileWithProcessors(
                        tempDir.resolve("native-callback"),
                        List.of(new PortalNativeEntrypointProcessor()),
                        source(
                                "sample/NativeCallbackWorker.java",
                                """
                                package sample;
                                import dev.mazewall.portal.PortalCallback;
                                import dev.mazewall.portal.processor.PortalNativeEntrypoint;

                                public final class NativeCallbackWorker {
                                    @PortalCallback public interface Cb { boolean ok(String s); }
                                    public interface Svc { String run(Cb cb); }
                                    @PortalNativeEntrypoint(contract = Svc.class)
                                    public static final class Impl implements Svc {
                                        public Impl() {}
                                        @Override public String run(Cb cb) { return ""; }
                                    }
                                }
                                """));
        assertFalse(nativeCallback.succeeded());
        assertTrue(nativeCallback.errors().contains("@PortalCallback"), nativeCallback.errors());

        CompilationResult nativeNestedCallback =
                compileWithProcessors(
                        tempDir.resolve("native-list-callback"),
                        List.of(new PortalNativeEntrypointProcessor()),
                        source(
                                "sample/NativeListCallbackWorker.java",
                                """
                                package sample;
                                import dev.mazewall.portal.PortalCallback;
                                import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                import java.util.List;

                                public final class NativeListCallbackWorker {
                                    @PortalCallback public interface Cb { boolean ok(String s); }
                                    public interface Svc { String run(List<Cb> cbs); }
                                    @PortalNativeEntrypoint(contract = Svc.class)
                                    public static final class Impl implements Svc {
                                        public Impl() {}
                                        @Override public String run(List<Cb> cbs) { return ""; }
                                    }
                                }
                                """));
        assertFalse(nativeNestedCallback.succeeded());
        assertTrue(nativeNestedCallback.errors().contains("@PortalCallback"), nativeNestedCallback.errors());
    }

    @Test
    void rejectsRow4InvalidHandleShapes(@TempDir Path tempDir) throws IOException {
        // Not AutoCloseable
        assertRejected(
                tempDir.resolve("h-not-closeable"),
                "AutoCloseable",
                source(
                        "sample/HNotCloseable.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HNotCloseable {
                            @PortalHandle interface H { String ping(); }
                            H open();
                        }
                        """));

        // 0 business methods (only close())
        assertRejected(
                tempDir.resolve("h-empty"),
                "at least 1 business method",
                source(
                        "sample/HEmpty.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HEmpty {
                            @PortalHandle interface H extends AutoCloseable {}
                            H open();
                        }
                        """));

        // > 64 business methods
        StringBuilder tooManyMethods = new StringBuilder();
        for (int i = 0; i < 65; i++) {
            tooManyMethods.append("        int m").append(i).append("();\n");
        }
        assertRejected(
                tempDir.resolve("h-too-many"),
                "exceeding limit 64",
                source(
                        "sample/HTooMany.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HTooMany {
                            @PortalHandle interface H extends AutoCloseable {
                        """ + tooManyMethods + """
                            }
                            H open();
                        }
                        """));

        // Handle as parameter
        assertRejected(
                tempDir.resolve("h-param"),
                "@PortalHandle",
                source(
                        "sample/HParam.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HParam {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            String take(H handle);
                        }
                        """));

        // Handle in DTO
        assertRejected(
                tempDir.resolve("h-dto"),
                "@PortalHandle",
                source(
                        "sample/HDto.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HDto {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            record Wrap(H handle) {}
                            String take(Wrap w);
                        }
                        """));

        // Nullable handle return
        assertRejected(
                tempDir.resolve("h-nullable"),
                "non-null",
                source(
                        "sample/HNullable.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;
                        import org.jetbrains.annotations.Nullable;

                        @PortalContract
                        public interface HNullable {
                            @PortalHandle interface H extends AutoCloseable { String ping(); }
                            @Nullable H open();
                        }
                        """));

        // Sub-handle returned from handle method
        assertRejected(
                tempDir.resolve("h-sub"),
                "sub-handles",
                source(
                        "sample/HSub.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface HSub {
                            @PortalHandle interface Child extends AutoCloseable { String ping(); }
                            @PortalHandle interface Parent extends AutoCloseable { Child child(); }
                            Parent open();
                        }
                        """));

        // Root @PortalContract annotated with @PortalHandle
        assertRejected(
                tempDir.resolve("h-root"),
                "@PortalHandle",
                source(
                        "sample/HRoot.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        @PortalHandle
                        public interface HRoot extends AutoCloseable {
                            String ping();
                        }
                        """));
    }

    @Test
    void rejectsRow5InvalidCallbackShapes(@TempDir Path tempDir) throws IOException {
        // Callback in return
        assertRejected(
                tempDir.resolve("cb-return"),
                "@PortalCallback",
                source(
                        "sample/CbReturn.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbReturn {
                            @PortalCallback interface Cb { void ping(); }
                            Cb fetch();
                        }
                        """));

        // Callback in DTO, List, Optional, Sealed
        assertRejected(
                tempDir.resolve("cb-dto"),
                "@PortalCallback",
                source(
                        "sample/CbDto.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbDto {
                            @PortalCallback interface Cb { void ping(); }
                            record Wrap(Cb cb) {}
                            void take(Wrap w);
                        }
                        """));
        assertRejected(
                tempDir.resolve("cb-list"),
                "@PortalCallback",
                source(
                        "sample/CbList.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;
                        import java.util.List;

                        @PortalContract
                        public interface CbList {
                            @PortalCallback interface Cb { void ping(); }
                            void take(List<Cb> cbs);
                        }
                        """));
        assertRejected(
                tempDir.resolve("cb-opt"),
                "@PortalCallback",
                source(
                        "sample/CbOpt.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;
                        import java.util.Optional;

                        @PortalContract
                        public interface CbOpt {
                            @PortalCallback interface Cb { void ping(); }
                            void take(Optional<Cb> cb);
                        }
                        """));
        assertRejected(
                tempDir.resolve("cb-sealed"),
                "@PortalCallback",
                source(
                        "sample/CbSealed.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbSealed {
                            @PortalCallback interface Cb { void ping(); }
                            sealed interface S permits Wrap {}
                            record Wrap(Cb cb) implements S {}
                            void take(S s);
                        }
                        """));

        // Nullable callback parameter
        assertRejected(
                tempDir.resolve("cb-nullable"),
                "non-null",
                source(
                        "sample/CbNullable.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;
                        import org.jetbrains.annotations.Nullable;

                        @PortalContract
                        public interface CbNullable {
                            @PortalCallback interface Cb { void ping(); }
                            void run(@Nullable Cb cb);
                        }
                        """));

        // Nested callback
        assertRejected(
                tempDir.resolve("cb-nested"),
                "nested @PortalCallback",
                source(
                        "sample/CbNested.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbNested {
                            @PortalCallback interface Inner { void ping(); }
                            @PortalCallback interface Outer { void reg(Inner inner); }
                            void run(Outer cb);
                        }
                        """));

        // AutoCloseable callback
        assertRejected(
                tempDir.resolve("cb-closeable"),
                "AutoCloseable",
                source(
                        "sample/CbCloseable.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbCloseable {
                            @PortalCallback interface Cb extends AutoCloseable { void ping(); }
                            void run(Cb cb);
                        }
                        """));

        // ReadFd and PortalBlob inside callback
        assertRejected(
                tempDir.resolve("cb-readfd"),
                "ReadFd",
                source(
                        "sample/CbReadFd.java",
                        """
                        package sample;
                        import dev.mazewall.portal.Capability;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbReadFd {
                            @PortalCallback interface Cb { void inspect(Capability.ReadFd fd); }
                            void run(Cb cb);
                        }
                        """));
        assertRejected(
                tempDir.resolve("cb-blob"),
                "PortalBlob",
                source(
                        "sample/CbBlob.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalBlob;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbBlob {
                            @PortalCallback interface Cb { void inspect(PortalBlob blob); }
                            void run(Cb cb);
                        }
                        """));

        // Suspend callback method (Kotlin Continuation trailing param)
        assertRejected(
                tempDir.resolve("cb-suspend"),
                "suspend",
                source(
                        "sample/CbSuspend.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;
                        import kotlin.coroutines.Continuation;

                        @PortalContract
                        public interface CbSuspend {
                            @PortalCallback interface Cb { Object onAsync(String value, Continuation<? super String> cont); }
                            void run(Cb cb);
                        }
                        """));

        // > 8 callback slots on a single method
        assertRejected(
                tempDir.resolve("cb-slots"),
                "exceeding limit 8",
                source(
                        "sample/CbSlots.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;
                        import dev.mazewall.portal.processor.PortalContract;

                        @PortalContract
                        public interface CbSlots {
                            @PortalCallback interface Cb { void ping(); }
                            void run(Cb c1, Cb c2, Cb c3, Cb c4, Cb c5, Cb c6, Cb c7, Cb c8, Cb c9);
                        }
                        """));

        // Standalone invalid @PortalHandle and @PortalCallback caught without @PortalContract
        assertRejected(
                tempDir.resolve("standalone-bad-handle"),
                "AutoCloseable",
                source(
                        "sample/StandaloneBadHandle.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalHandle;

                        @PortalHandle
                        public interface StandaloneBadHandle {
                            String ping();
                        }
                        """));
        assertRejected(
                tempDir.resolve("standalone-bad-cb"),
                "1..64 abstract methods",
                source(
                        "sample/StandaloneBadCb.java",
                        """
                        package sample;
                        import dev.mazewall.portal.PortalCallback;

                        @PortalCallback
                        public interface StandaloneBadCb {}
                        """));
    }

    private void assertRejected(Path tempDir, String expectedFragment, JavaFileObject... sources)
            throws IOException {
        CompilationResult result =
                compileWithProcessors(tempDir, List.of(new PortalContractProcessor()), sources);
        assertFalse(result.succeeded(), () -> "Expected compilation failure containing '" + expectedFragment + "'");
        assertTrue(
                result.errors().toLowerCase(java.util.Locale.ROOT)
                        .contains(expectedFragment.toLowerCase(java.util.Locale.ROOT)),
                () -> "Expected error containing '" + expectedFragment + "', got:\n" + result.errors());
    }

    private static CompilationResult compileWithProcessors(
            Path tempDir, List<Processor> processors, JavaFileObject... sources) throws IOException {
        Files.createDirectories(tempDir);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, null, null)) {
            fileManager.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(tempDir));
            JavaCompiler.CompilationTask task =
                    compiler.getTask(
                            null,
                            fileManager,
                            diagnostics,
                            List.of("-parameters", "-classpath", System.getProperty("java.class.path")),
                            null,
                            List.of(sources));
            task.setProcessors(processors);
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
        return new SimpleJavaFileObject(URI.create("string:///" + path), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return content;
            }
        };
    }

    private record CompilationResult(boolean succeeded, String errors) {}

    @SupportedAnnotationTypes("dev.mazewall.portal.processor.PortalContract")
    @SupportedSourceVersion(SourceVersion.RELEASE_25)
    private static final class FingerprintCaptureProcessor extends AbstractProcessor {
        private final AtomicReference<String> target;

        FingerprintCaptureProcessor(AtomicReference<String> target) {
            this.target = target;
        }

        @Override
        public boolean process(Set<? extends TypeElement> annotations, RoundEnvironment roundEnv) {
            if (annotations.isEmpty()) {
                return false;
            }
            var elements = processingEnv.getElementUtils();
            var types = processingEnv.getTypeUtils();
            var cbValidator = new PortalCallbackValidator(elements, types, new HashSet<>());
            var handleValidator = new PortalHandleContractValidator(elements, types, new HashSet<>());
            var analyzer = new JavaModelContractAnalyzer(elements, types);
            ContractExtensions ext =
                    new ContractExtensions() {
                        @Override
                        public JavaModelBoundaryClassifier.CallbackClassifier callbackClassifier() {
                            return cbValidator;
                        }

                        @Override
                        public JavaModelBoundaryClassifier.HandleClassifier handleClassifier() {
                            return handleValidator;
                        }

                        @Override
                        public List<PortalWireHandleDescriptor> compileHandles(
                                TypeElement rootService,
                                String rootServiceBinaryName,
                                List<TypeElement> returnedHandles,
                                Map<Integer, String> seenIds,
                                JavaModelContractAnalyzer contractAnalyzer,
                                JavaModelBoundaryClassifier classifier,
                                JavaModelBoundaryClassifier.ErrorSink errorSink) {
                            return handleValidator.compileHandles(
                                    rootServiceBinaryName,
                                    returnedHandles,
                                    seenIds,
                                    contractAnalyzer,
                                    classifier,
                                    errorSink);
                        }
                    };
            for (Element element : roundEnv.getElementsAnnotatedWith(PortalContract.class)) {
                if (element instanceof TypeElement te) {
                    AnalyzedContract analyzed =
                            analyzer.analyze(
                                    te,
                                    false,
                                    ext,
                                    (anchor, msg) ->
                                            processingEnv
                                                    .getMessager()
                                                    .printMessage(Diagnostic.Kind.ERROR, msg, anchor));
                    if (analyzed != null) {
                        target.set(analyzed.schemaFingerprint());
                    }
                }
            }
            return false;
        }
    }
}
