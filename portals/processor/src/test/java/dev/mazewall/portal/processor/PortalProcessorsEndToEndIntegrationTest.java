package dev.mazewall.portal.processor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.portal.Capability;
import dev.mazewall.portal.PortalBlob;
import dev.mazewall.portal.PortalRemoteCallException;
import dev.mazewall.portal.spi.schema.PortalWireSchema;
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer;
import dev.mazewall.portal.wire.PortalAuxiliaryCodec;
import dev.mazewall.portal.wire.PortalCodec;
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper;
import dev.mazewall.portal.wire.PortalMethod;
import dev.mazewall.portal.wire.PortalRequestWriter;
import dev.mazewall.portal.wire.PortalWireBroker;
import dev.mazewall.portal.wire.ReplyBudgetProfile;
import dev.mazewall.portal.worker.PortalNativeDispatcher;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;
import kotlin.Unit;
import kotlin.jvm.functions.Function0;
import kotlin.jvm.functions.Function1;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// @ref: docs/architecture/portals.md
final class PortalProcessorsEndToEndIntegrationTest {
    @Test
    void compilesAndExecutesGeneratedCodecsAndDispatchersForPrimitivesRecordsBlobsReadFdHandlesAndCallbacks(
            @TempDir Path tempDir) throws Exception {
        Path sourceOut = Files.createDirectories(tempDir.resolve("gen-src"));
        Path classOut = Files.createDirectories(tempDir.resolve("classes"));
        List<JavaFileObject> sources =
                List.of(
                        source(
                                "e2e/DataContract.java",
                                """
                                package e2e;

                                import dev.mazewall.portal.Capability;
                                import dev.mazewall.portal.PortalBlob;
                                import dev.mazewall.portal.PortalGrantFrom;
                                import dev.mazewall.portal.processor.PortalContract;

                                @PortalContract
                                public interface DataContract {
                                    record Item(String name, int count, boolean active) {}

                                    String echoPrimitives(boolean z, byte b, short s, int i, long l, float f, double d, char c);
                                    Item roundTripItem(Item item);
                                    PortalBlob echoBlob(PortalBlob input);
                                    String consumeReadFd(@PortalGrantFrom(root = "docs") Capability.ReadFd fd, PortalBlob input);
                                }
                                """),
                        source(
                                "e2e/DataContractImpl.java",
                                """
                                package e2e;

                                import dev.mazewall.portal.Capability;
                                import dev.mazewall.portal.PortalBlob;
                                import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                import java.io.IOException;
                                import java.nio.charset.StandardCharsets;

                                @PortalNativeEntrypoint(contract = DataContract.class)
                                public final class DataContractImpl implements DataContract {
                                    public DataContractImpl() {}

                                    @Override
                                    public String echoPrimitives(boolean z, byte b, short s, int i, long l, float f, double d, char c) {
                                        return z + ":" + b + ":" + s + ":" + i + ":" + l + ":" + f + ":" + d + ":" + c;
                                    }

                                    @Override
                                    public Item roundTripItem(Item item) {
                                        return new Item(item.name().toUpperCase(java.util.Locale.ROOT), item.count() + 1, !item.active());
                                    }

                                    @Override
                                    public PortalBlob echoBlob(PortalBlob input) {
                                        try {
                                            byte[] raw = input.asInputStream().readAllBytes();
                                            return PortalBlob.fromBytes(("echo:" + new String(raw, StandardCharsets.UTF_8))
                                                    .getBytes(StandardCharsets.UTF_8));
                                        } catch (IOException ex) {
                                            throw new RuntimeException(ex);
                                        }
                                    }

                                    @Override
                                    public String consumeReadFd(Capability.ReadFd fd, PortalBlob input) {
                                        try {
                                            String payload = new String(input.asInputStream().readAllBytes(), StandardCharsets.UTF_8);
                                            return "fdPresent=" + (fd != null) + "|blob=" + payload;
                                        } catch (IOException ex) {
                                            throw new RuntimeException(ex);
                                        }
                                    }
                                }
                                """),
                        source(
                                "e2e/InteractiveContract.java",
                                """
                                package e2e;

                                import dev.mazewall.portal.PortalCallback;
                                import dev.mazewall.portal.PortalHandle;
                                import dev.mazewall.portal.processor.PortalContract;

                                @PortalContract
                                public interface InteractiveContract {
                                    @PortalHandle
                                    interface Session extends AutoCloseable {
                                        String append(String value);
                                        String summary();
                                    }

                                    @PortalCallback
                                    @FunctionalInterface
                                    interface Progress {
                                        String onStep(int step, String label);
                                    }

                                    Session openSession(String seed);
                                    String runWithProgress(int steps, Progress progress);
                                }
                                """));

        CompilationResult result = compileWithBothProcessors(sourceOut, classOut, sources);
        assertTrue(result.succeeded(), () -> "Expected javac with both processors to succeed:\n" + result.errors());
        assertTrue(Files.isRegularFile(sourceOut.resolve("e2e/DataContractNativeWorkerMain.java")));

        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {classOut.toUri().toURL()}, getClass().getClassLoader())) {
            // Part A: Execute generated codecs/dispatchers from javac + PortalNativeEntrypointProcessor.
            Class<?> dataContract = loader.loadClass("e2e.DataContract");
            Class<?> dataImpl = loader.loadClass("e2e.DataContractImpl");
            Class<?> workerMain = loader.loadClass("e2e.DataContractNativeWorkerMain");
            Class<?> itemClass = loader.loadClass("e2e.DataContract$Item");

            RuntimePortalSynthesizer.SynthesizedLoopback<?> dataLoopback =
                    RuntimePortalSynthesizer.INSTANCE.synthesizeLoopback(dataContract);
            assertEquals(dataLoopback.getFingerprint(), workerMain.getField("SCHEMA_FINGERPRINT").get(null));

            PortalNativeDispatcher dispatcher =
                    (PortalNativeDispatcher)
                            workerMain.getConstructor(dataContract)
                                    .newInstance(dataImpl.getConstructor().newInstance());
            Object dataStub = dataLoopback.instantiateStub(new DirectInProcessBroker(dispatcher));

            Method echoPrimitives =
                    dataContract.getMethod(
                            "echoPrimitives",
                            boolean.class,
                            byte.class,
                            short.class,
                            int.class,
                            long.class,
                            float.class,
                            double.class,
                            char.class);
            assertEquals(
                    "true:7:12:42:999:1.5:2.25:Z",
                    echoPrimitives.invoke(dataStub, true, (byte) 7, (short) 12, 42, 999L, 1.5f, 2.25d, 'Z'));

            Object itemInput =
                    itemClass.getConstructor(String.class, int.class, boolean.class).newInstance("widget", 4, false);
            Object itemOutput = dataContract.getMethod("roundTripItem", itemClass).invoke(dataStub, itemInput);
            assertEquals("WIDGET", itemClass.getMethod("name").invoke(itemOutput));
            assertEquals(5, itemClass.getMethod("count").invoke(itemOutput));
            assertEquals(true, itemClass.getMethod("active").invoke(itemOutput));

            try (PortalBlob inbound = PortalBlob.fromBytes("hello-blob".getBytes(StandardCharsets.UTF_8));
                    PortalBlob outbound =
                            (PortalBlob) dataContract.getMethod("echoBlob", PortalBlob.class).invoke(dataStub, inbound)) {
                assertEquals(
                        "echo:hello-blob",
                        new String(outbound.asInputStream().readAllBytes(), StandardCharsets.UTF_8));
            }

            Method consumeReadFd =
                    dataContract.getMethod("consumeReadFd", Capability.ReadFd.class, PortalBlob.class);
            int consumeId = workerMain.getField("CONSUME_READ_FD_METHOD_ID").getInt(null);
            assertEquals(PortalWireSchema.INSTANCE.methodId(dataContract, consumeReadFd), consumeId);
            PortalRequestWriter auxWriter = new PortalRequestWriter();
            try (PortalBlob auxBlob = PortalBlob.fromBytes("fd-blob".getBytes(StandardCharsets.UTF_8))) {
                PortalAuxiliaryCodec.blob(auxWriter, auxBlob);
                byte[] reply = dispatcher.dispatch(consumeId, auxWriter.toByteArray(), Collections.singletonList(null));
                PortalCodec.Reader reader = new PortalCodec.Reader(reply);
                assertEquals("fdPresent=false|blob=fd-blob", reader.string());
                reader.requireExhausted();
            }

            // Part B: Verify @PortalContract processor output for handles & callbacks compiles cleanly with runtime synthesizer.
            Class<?> interactiveContract = loader.loadClass("e2e.InteractiveContract");
            RuntimePortalSynthesizer.SynthesizedLoopback<?> interactiveLoopback =
                    RuntimePortalSynthesizer.INSTANCE.synthesizeLoopback(interactiveContract);
            assertFalse(interactiveLoopback.getFingerprint().isEmpty());
            assertTrue(interactiveLoopback.getDispatcher().getMethodIds().length >= 4);
            assertEquals(1, interactiveLoopback.getDispatcher().getCallbackMethodIds().length);
        }
    }

    private static CompilationResult compileWithBothProcessors(
            Path sourceOut, Path classOut, List<JavaFileObject> sources) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, null, null)) {
            fileManager.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(sourceOut));
            fileManager.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classOut));
            JavaCompiler.CompilationTask task =
                    compiler.getTask(
                            null,
                            fileManager,
                            diagnostics,
                            List.of("-parameters", "-classpath", System.getProperty("java.class.path")),
                            null,
                            sources);
            task.setProcessors(List.of(new PortalContractProcessor(), new PortalNativeEntrypointProcessor()));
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

    private static final class DirectInProcessBroker implements PortalWireBroker {
        private final PortalNativeDispatcher dispatcher;

        DirectInProcessBroker(PortalNativeDispatcher dispatcher) {
            this.dispatcher = dispatcher;
        }

        private byte[] dispatchOrTranslate(PortalMethod method, byte[] payload, List<Capability.ReadFd> caps) {
            int wireId = ((PortalMethod.Generated) method).getWire();
            try {
                return dispatcher.dispatch(wireId, payload, caps);
            } catch (PortalRemoteCallException ex) {
                throw ex;
            } catch (RuntimeException ex) {
                throw new PortalRemoteCallException(
                        ex.getClass().getName(),
                        ex.getMessage() != null ? ex.getMessage() : "",
                        List.of(),
                        PortalDeclaredExceptionMapper.UNDECLARED_INDEX);
            }
        }

        @Override
        public <T> T invokeValidated(
                PortalMethod method,
                byte[] payload,
                Capability.ReadFd[] granted,
                Function1<? super byte[], ? extends T> decodeReply) {
            return invokeValidated(method, payload, granted, ReplyBudgetProfile.STRUCTURED, decodeReply);
        }

        @Override
        public <T> T invokeValidated(
                PortalMethod method,
                byte[] payload,
                Capability.ReadFd[] granted,
                ReplyBudgetProfile replyProfile,
                Function1<? super byte[], ? extends T> decodeReply) {
            return decodeReply.invoke(dispatchOrTranslate(method, payload, List.of(granted)));
        }

        @Override
        public <T> T invokeEncoded(
                PortalMethod method,
                Capability.ReadFd[] granted,
                Function1<? super PortalRequestWriter, Unit> encode,
                Function1<? super byte[], ? extends T> decodeReply) {
            return invokeEncoded(method, granted, ReplyBudgetProfile.STRUCTURED, encode, decodeReply);
        }

        @Override
        public <T> T invokeEncoded(
                PortalMethod method,
                Capability.ReadFd[] granted,
                ReplyBudgetProfile replyProfile,
                Function1<? super PortalRequestWriter, Unit> encode,
                Function1<? super byte[], ? extends T> decodeReply) {
            PortalRequestWriter writer = new PortalRequestWriter();
            encode.invoke(writer);
            return decodeReply.invoke(dispatchOrTranslate(method, writer.toByteArray(), List.of(granted)));
        }

        @Override
        public <T> T invokeReconstructed(
                PortalMethod method,
                Capability.ReadFd[] granted,
                Function1<? super PortalRequestWriter, Unit> encode,
                Function1<? super byte[], ? extends Function0<? extends T>> decodeReply) {
            byte[] payload = new byte[0];
            if (encode != null) {
                PortalRequestWriter writer = new PortalRequestWriter();
                encode.invoke(writer);
                payload = writer.toByteArray();
            }
            return decodeReply.invoke(dispatchOrTranslate(method, payload, List.of(granted))).invoke();
        }

        @Override
        public PortalBlob invokeOutboundBlob(
                PortalMethod method,
                Capability.ReadFd[] granted,
                Function1<? super PortalRequestWriter, Unit> encode,
                long maxBulkOutputBytes) {
            byte[] payload = new byte[0];
            if (encode != null) {
                PortalRequestWriter writer = new PortalRequestWriter();
                encode.invoke(writer);
                payload = writer.toByteArray();
            }
            try (var memfd = RuntimePortalSynthesizer.INSTANCE.openOutboundMemfdForLoopback();
                    Capability.ReadFd workerSlot = memfd.duplicateWorkerSlot()) {
                List<Capability.ReadFd> allCaps = new ArrayList<>(granted.length + 1);
                allCaps.addAll(List.of(granted));
                allCaps.add(workerSlot);
                byte[] reply = dispatchOrTranslate(method, payload, allCaps);
                return memfd.seal(reply, maxBulkOutputBytes);
            }
        }
    }
}
