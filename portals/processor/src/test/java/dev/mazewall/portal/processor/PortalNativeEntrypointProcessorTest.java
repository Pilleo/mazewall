package dev.mazewall.portal.processor;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.mazewall.portal.Capability;
import dev.mazewall.portal.PortalBlob;
import dev.mazewall.portal.PortalMalformedPayloadException;
import dev.mazewall.portal.PortalRemoteCallException;
import dev.mazewall.portal.spi.schema.PortalWireSchema;
import dev.mazewall.portal.spi.schema.RuntimePortalSynthesizer;
import dev.mazewall.portal.spi.schema.RuntimeSchemaCompiler;
import dev.mazewall.portal.spi.schema.RuntimeServiceSchema;
import dev.mazewall.portal.wire.PortalAuxiliaryCodec;
import dev.mazewall.portal.wire.PortalCodec;
import dev.mazewall.portal.wire.PortalDeclaredExceptionMapper;
import dev.mazewall.portal.wire.PortalMethod;
import dev.mazewall.portal.wire.PortalRequestWriter;
import dev.mazewall.portal.wire.PortalWireBroker;
import dev.mazewall.portal.wire.ReplyBudgetProfile;
import dev.mazewall.portal.worker.PortalNativeDispatcher;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.Period;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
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

final class PortalNativeEntrypointProcessorTest {
    private static final List<String> FORBIDDEN_REFLECTION_TOKENS =
            List.of(
                    "Class.forName",
                    "getMethod",
                    "enumConstants",
                    "enumValue(",
                    "MethodHandles",
                    "java.lang.reflect");

    @Test
    void generatesZeroReflectionDispatcherWithExactSchemaParityAndLiveRoundTrip(@TempDir Path tempDir)
            throws Exception {
        CompilationResult res =
                compileWithEntrypointProcessor(
                        tempDir,
                        true,
                        nullableAnnotationStubs(),
                        List.of(
                                source(
                                        "sample/BaseGeneric.java",
                                        """
                                        package sample;
                                        public interface BaseGeneric<T> {
                                            T echoGeneric(T value);
                                        }
                                        """),
                                source(
                                        "sample/FullContract.java",
                                        """
                                        package sample;

                                        import dev.mazewall.portal.Capability;
                                        import dev.mazewall.portal.PortalBlob;
                                        import dev.mazewall.portal.PortalGrantFrom;
                                        import dev.mazewall.portal.PortalInputSnapshotAdapter;
                                        import java.io.InputStream;
                                        import java.math.BigDecimal;
                                        import java.math.BigInteger;
                                        import java.net.URI;
                                        import java.time.Duration;
                                        import java.time.Instant;
                                        import java.time.LocalDate;
                                        import java.time.LocalDateTime;
                                        import java.time.LocalTime;
                                        import java.time.OffsetDateTime;
                                        import java.time.Period;
                                        import java.time.ZonedDateTime;
                                        import java.util.List;
                                        import java.util.Map;
                                        import java.util.Optional;
                                        import java.util.Set;
                                        import java.util.UUID;
                                        import org.jspecify.annotations.Nullable;

                                        public interface FullContract extends BaseGeneric<String> {
                                            enum UnsortedMode implements Choice { ZETA, ALPHA, MID }

                                            final class EmptyMarker implements Choice {
                                                public static final EmptyMarker INSTANCE = new EmptyMarker();
                                                private EmptyMarker() {}
                                            }

                                            sealed interface Choice permits LeafRecord, EmptyMarker, UnsortedMode {}

                                            record LeafRecord(
                                                    String label,
                                                    @Nullable String optionalNote,
                                                    @org.springframework.lang.Nullable Integer optionalCount)
                                                    implements Choice {}

                                            final class CustomPojo {
                                                private final String code;
                                                private final boolean active;
                                                private final @javax.annotation.CheckForNull String tag;

                                                public CustomPojo(
                                                        String code,
                                                        boolean active,
                                                        @javax.annotation.CheckForNull String tag) {
                                                    this.code = code;
                                                    this.active = active;
                                                    this.tag = tag;
                                                }

                                                public String getCode() { return code; }
                                                public boolean isActive() { return active; }
                                                public @javax.annotation.CheckForNull String getTag() { return tag; }

                                                @Override
                                                public boolean equals(Object other) {
                                                    if (!(other instanceof CustomPojo p)) return false;
                                                    return active == p.active
                                                            && java.util.Objects.equals(code, p.code)
                                                            && java.util.Objects.equals(tag, p.tag);
                                                }

                                                @Override
                                                public int hashCode() {
                                                    return java.util.Objects.hash(code, active, tag);
                                                }
                                            }

                                            record KitchenSink(
                                                    boolean z,
                                                    byte b,
                                                    short s,
                                                    int i,
                                                    long l,
                                                    float f,
                                                    double d,
                                                    char c,
                                                    String text,
                                                    byte[] bytes,
                                                    int[] ints,
                                                    long[] longs,
                                                    float[] floats,
                                                    double[] doubles,
                                                    UUID uuid,
                                                    Instant instant,
                                                    LocalDate localDate,
                                                    LocalTime localTime,
                                                    LocalDateTime localDateTime,
                                                    OffsetDateTime offsetDateTime,
                                                    ZonedDateTime zonedDateTime,
                                                    Duration duration,
                                                    Period period,
                                                    URI uri,
                                                    BigDecimal decimal,
                                                    BigInteger bigInt,
                                                    UnsortedMode mode,
                                                    EmptyMarker emptyMarker,
                                                    CustomPojo pojo,
                                                    Choice choice,
                                                    List<LeafRecord> leaves,
                                                    Set<LeafRecord> uniqueLeaves,
                                                    Optional<LeafRecord> maybeLeaf,
                                                    Map<UnsortedMode, List<LeafRecord>> grouped) {}

                                            class BaseFailure extends Exception {
                                                public BaseFailure(String message) { super(message); }
                                            }

                                            class SubFailure extends BaseFailure {
                                                public SubFailure(String message) { super(message); }
                                            }

                                            KitchenSink roundTrip(KitchenSink input);

                                            @edu.umd.cs.findbugs.annotations.CheckForNull String nullableEcho(
                                                    @edu.umd.cs.findbugs.annotations.Nullable String input);

                                            String consumeAllAux(
                                                    @PortalGrantFrom(root = "docs") Capability.ReadFd fd,
                                                    PortalBlob blob,
                                                    @PortalInputSnapshotAdapter(maximumBytes = 4096) InputStream stream);

                                            PortalBlob produceBlob(String content);

                                            String mayFail(int kind) throws BaseFailure, SubFailure;

                                            void notifyOnly(int code);

                                            default String defaultGreet(String name) {
                                                return "default:" + name;
                                            }
                                        }
                                        """),
                                source(
                                        "sample/FullContractImpl.java",
                                        """
                                        package sample;

                                        import dev.mazewall.portal.Capability;
                                        import dev.mazewall.portal.PortalBlob;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        import java.io.IOException;
                                        import java.io.InputStream;
                                        import java.nio.charset.StandardCharsets;

                                        @PortalNativeEntrypoint(contract = FullContract.class)
                                        class FullContractImpl implements FullContract {
                                            FullContractImpl() {}

                                            @Override
                                            public String echoGeneric(String value) {
                                                return "gen:" + value;
                                            }

                                            @Override
                                            public KitchenSink roundTrip(KitchenSink input) {
                                                return input;
                                            }

                                            @Override
                                            public String nullableEcho(String input) {
                                                return input == null ? null : "nn:" + input;
                                            }

                                            @Override
                                            public String consumeAllAux(
                                                    Capability.ReadFd fd, PortalBlob blob, InputStream stream) {
                                                try {
                                                    String b = new String(blob.asInputStream().readAllBytes(), StandardCharsets.UTF_8);
                                                    String s = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                                                    return "blob=" + b + "|snap=" + s;
                                                } catch (IOException ioe) {
                                                    throw new RuntimeException(ioe);
                                                }
                                            }

                                            @Override
                                            public PortalBlob produceBlob(String content) {
                                                return PortalBlob.fromBytes(content.getBytes(StandardCharsets.UTF_8));
                                            }

                                            @Override
                                            public String mayFail(int kind) throws BaseFailure, SubFailure {
                                                if (kind == 1) throw new SubFailure("sub-boom");
                                                if (kind == 2) throw new BaseFailure("base-boom");
                                                if (kind == 3) throw new IllegalStateException("undeclared-boom");
                                                return "ok";
                                            }

                                            @Override
                                            public void notifyOnly(int code) {}
                                        }
                                        """)));
        assertTrue(res.succeeded(), () -> "Expected compilation to succeed:\n" + res.errors());

        Path generatedSource = res.sourceOutDir().resolve("sample/FullContractNativeWorkerMain.java");
        assertTrue(Files.isRegularFile(generatedSource), "Expected generated source file: " + generatedSource);
        String sourceText = Files.readString(generatedSource);
        for (String forbidden : FORBIDDEN_REFLECTION_TOKENS) {
            assertFalse(
                    sourceText.contains(forbidden),
                    () -> "Generated Path A source must not contain reflection token '" + forbidden + "'");
        }
        assertTrue(sourceText.contains("PortalNativeWorker.run("), sourceText);
        assertTrue(sourceText.contains("SCHEMA_FINGERPRINT"), sourceText);
        assertTrue(sourceText.contains("PortalAuxiliaryCodec.encodeOutboundBlob("), sourceText);
        assertTrue(sourceText.contains("PortalAuxiliaryCodec.closeAuxiliaryBlobs("), sourceText);
        assertTrue(sourceText.contains("PortalDeclaredExceptionMapper.wrapDeclared("), sourceText);

        try (URLClassLoader loader =
                new URLClassLoader(
                        new URL[] {res.classOutDir().toUri().toURL()},
                        PortalNativeEntrypointProcessorTest.class.getClassLoader())) {
            Class<?> contractClass = Class.forName("sample.FullContract", true, loader);
            Class<?> implClass = Class.forName("sample.FullContractImpl", true, loader);
            Class<?> genClass = Class.forName("sample.FullContractNativeWorkerMain", true, loader);

            // 1. Exact SCHEMA_FINGERPRINT & METHOD_ID parity with RuntimeSchemaCompiler.
            RuntimePortalSynthesizer.SynthesizedLoopback<?> loopback =
                    RuntimePortalSynthesizer.INSTANCE.synthesizeLoopback(contractClass);
            String generatedFp = (String) genClass.getField("SCHEMA_FINGERPRINT").get(null);
            assertEquals(loopback.getFingerprint(), generatedFp, "SCHEMA_FINGERPRINT must match RuntimeSchemaCompiler");

            int[] generatedIds = (int[]) genClass.getField("METHOD_IDS").get(null);
            assertArrayEquals(loopback.getDispatcher().getMethodIds(), generatedIds);

            Method echoGenericMethod = contractClass.getMethod("echoGeneric", Object.class);
            assertEquals(
                    PortalWireSchema.INSTANCE.methodId(contractClass, echoGenericMethod),
                    genClass.getField("ECHO_GENERIC_METHOD_ID").getInt(null));
            Method defaultGreetMethod = contractClass.getMethod("defaultGreet", String.class);
            assertEquals(
                    PortalWireSchema.INSTANCE.methodId(contractClass, defaultGreetMethod),
                    genClass.getField("DEFAULT_GREET_METHOD_ID").getInt(null));

            // 2. Live in-process wire round-trip connecting RuntimeCodecClassGenerator stub -> generated dispatcher.
            var implCtor = implClass.getDeclaredConstructor();
            implCtor.setAccessible(true);
            Object implInstance = implCtor.newInstance();
            PortalNativeDispatcher dispatcher =
                    (PortalNativeDispatcher) genClass.getConstructor(contractClass).newInstance(implInstance);
            Object stub = loopback.instantiateStub(new DirectInProcessBroker(dispatcher));

            // Inherited generic & default method round-trip.
            assertEquals("gen:hello", echoGenericMethod.invoke(stub, "hello"));
            assertEquals("default:world", defaultGreetMethod.invoke(stub, "world"));

            // Nullable echo (null & non-null).
            Method nullableEcho = contractClass.getMethod("nullableEcho", String.class);
            assertNull(nullableEcho.invoke(stub, new Object[] {null}));
            assertEquals("nn:hi", nullableEcho.invoke(stub, "hi"));

            // Void return.
            contractClass.getMethod("notifyOnly", int.class).invoke(stub, 7);

            // Outbound PortalBlob (inline via in-process broker).
            try (PortalBlob produced =
                    (PortalBlob) contractClass.getMethod("produceBlob", String.class).invoke(stub, "blob-out-payload")) {
                assertEquals("blob-out-payload", new String(produced.asInputStream().readAllBytes(), StandardCharsets.UTF_8));
            }

            // Full KitchenSink DTO round-trip covering every BoundaryTypes.Kind.
            Object sinkInput = buildKitchenSink(loader);
            Object sinkOutput =
                    contractClass.getMethod("roundTrip", sinkInput.getClass()).invoke(stub, sinkInput);
            assertKitchenSinkEqual(sinkInput, sinkOutput);

            // Declared checked exception hierarchy: SubFailure vs BaseFailure vs undeclared.
            Method mayFail = contractClass.getMethod("mayFail", int.class);
            assertEquals("ok", mayFail.invoke(stub, 0));
            Class<?> subFailureClass = Class.forName("sample.FullContract$SubFailure", true, loader);
            Class<?> baseFailureClass = Class.forName("sample.FullContract$BaseFailure", true, loader);

            var subThrown = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> mayFail.invoke(stub, 1));
            assertEquals(subFailureClass, subThrown.getCause().getClass());
            assertEquals("sub-boom", subThrown.getCause().getMessage());

            var baseThrown = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> mayFail.invoke(stub, 2));
            assertEquals(baseFailureClass, baseThrown.getCause().getClass());
            assertEquals("base-boom", baseThrown.getCause().getMessage());

            var undeclaredThrown = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> mayFail.invoke(stub, 3));
            assertInstanceOf(PortalRemoteCallException.class, undeclaredThrown.getCause());

            // Malformed enum ordinal & sealed tag rejection directly against generated dispatcher.
            int roundTripId = genClass.getField("ROUND_TRIP_METHOD_ID").getInt(null);
            assertThrows(
                    PortalMalformedPayloadException.class,
                    () -> dispatcher.dispatch(roundTripId, new byte[] {0x01}, List.of()));
            assertThrows(
                    PortalMalformedPayloadException.class,
                    () -> dispatcher.dispatch(999_999, new byte[0], List.of()));

            // Inbound PortalBlob (inline) + InputSnapshot (inline) + ReadFd wire round-trip.
            Method consumeAllAux =
                    contractClass.getMethod(
                            "consumeAllAux",
                            Capability.ReadFd.class,
                            PortalBlob.class,
                            java.io.InputStream.class);
            int consumeId = genClass.getField("CONSUME_ALL_AUX_METHOD_ID").getInt(null);
            assertEquals(PortalWireSchema.INSTANCE.methodId(contractClass, consumeAllAux), consumeId);
            PortalRequestWriter auxWriter = new PortalRequestWriter();
            try (PortalBlob inlineBlob = PortalBlob.fromBytes("in-blob".getBytes(StandardCharsets.UTF_8))) {
                PortalAuxiliaryCodec.blob(auxWriter, inlineBlob);
                auxWriter.inputSnapshot(new ByteArrayInputStream("in-snap".getBytes(StandardCharsets.UTF_8)), 4096);
                // Pass a dummy single-element null-safe list? ReadFd slot is read via capabilities.get(0) and ignored by impl.
                byte[] auxReply = dispatcher.dispatch(consumeId, auxWriter.toByteArray(), java.util.Collections.singletonList(null));
                var auxReader = new dev.mazewall.portal.wire.PortalCodec.Reader(auxReply);
                assertEquals("blob=in-blob|snap=in-snap", auxReader.string());
                auxReader.requireExhausted();
            }
        }
    }

    private static void assertKitchenSinkEqual(Object expected, Object actual) throws Exception {
        Class<?> c = expected.getClass();
        assertArrayEquals((byte[]) c.getMethod("bytes").invoke(expected), (byte[]) c.getMethod("bytes").invoke(actual));
        assertArrayEquals((int[]) c.getMethod("ints").invoke(expected), (int[]) c.getMethod("ints").invoke(actual));
        assertArrayEquals((long[]) c.getMethod("longs").invoke(expected), (long[]) c.getMethod("longs").invoke(actual));
        assertArrayEquals((float[]) c.getMethod("floats").invoke(expected), (float[]) c.getMethod("floats").invoke(actual));
        assertArrayEquals((double[]) c.getMethod("doubles").invoke(expected), (double[]) c.getMethod("doubles").invoke(actual));
        for (String field : List.of(
                "z", "b", "s", "i", "l", "f", "d", "c", "text", "uuid", "instant",
                "localDate", "localTime", "localDateTime", "offsetDateTime", "zonedDateTime",
                "duration", "period", "uri", "decimal", "bigInt", "mode", "emptyMarker",
                "pojo", "choice", "leaves", "uniqueLeaves", "maybeLeaf", "grouped")) {
            assertEquals(
                    c.getMethod(field).invoke(expected),
                    c.getMethod(field).invoke(actual),
                    () -> "Mismatch on KitchenSink." + field);
        }
    }

    @Test
    void defersDtoConstructionStrictlyAfterRequireExhaustedAcrossAllContainers(@TempDir Path tempDir)
            throws Exception {
        CompilationResult res =
                compileWithEntrypointProcessor(
                        tempDir,
                        true,
                        List.of(),
                        List.of(
                                source(
                                        "deferred/DeferredContract.java",
                                        """
                                        package deferred;

                                        import java.util.List;
                                        import java.util.Map;
                                        import java.util.Optional;
                                        import java.util.Set;
                                        import java.util.concurrent.atomic.AtomicInteger;

                                        public interface DeferredContract {
                                            AtomicInteger CONSTRUCTED = new AtomicInteger();

                                            record Tracked(String name) {
                                                public Tracked {
                                                    CONSTRUCTED.incrementAndGet();
                                                }
                                            }

                                            sealed interface Envelope permits Wrapped, Empty {}
                                            record Wrapped(Tracked inner) implements Envelope {}
                                            final class Empty implements Envelope {
                                                public static final Empty INSTANCE = new Empty();
                                                private Empty() {}
                                            }

                                            String acceptDirect(Tracked item);
                                            int acceptList(List<Tracked> items);
                                            int acceptSet(Set<Tracked> items);
                                            int acceptOptional(Optional<Tracked> item);
                                            int acceptMap(Map<String, Tracked> items);
                                            int acceptSealed(Envelope env);
                                        }
                                        """),
                                source(
                                        "deferred/DeferredBinding.java",
                                        """
                                        package deferred;

                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;

                                        @PortalNativeEntrypoint(
                                                contract = DeferredContract.class,
                                                implementation = DeferredImpl.class,
                                                className = "CustomDeferredMain")
                                        public final class DeferredBinding {}
                                        """),
                                source(
                                        "deferred/DeferredImpl.java",
                                        """
                                        package deferred;

                                        import java.util.List;
                                        import java.util.Map;
                                        import java.util.Optional;
                                        import java.util.Set;

                                        final class DeferredImpl implements DeferredContract {
                                            @Override public String acceptDirect(Tracked item) { return item.name(); }
                                            @Override public int acceptList(List<Tracked> items) { return items.size(); }
                                            @Override public int acceptSet(Set<Tracked> items) { return items.size(); }
                                            @Override public int acceptOptional(Optional<Tracked> item) { return item.isPresent() ? 1 : 0; }
                                            @Override public int acceptMap(Map<String, Tracked> items) { return items.size(); }
                                            @Override public int acceptSealed(Envelope env) { return env instanceof Wrapped ? 1 : 0; }
                                        }
                                        """)));
        assertTrue(res.succeeded(), () -> "Expected compilation to succeed:\n" + res.errors());

        try (URLClassLoader loader =
                new URLClassLoader(
                        new URL[] {res.classOutDir().toUri().toURL()},
                        PortalNativeEntrypointProcessorTest.class.getClassLoader())) {
            Class<?> contractClass = Class.forName("deferred.DeferredContract", true, loader);
            Class<?> implClass = Class.forName("deferred.DeferredImpl", true, loader);
            Class<?> genClass = Class.forName("deferred.CustomDeferredMain", true, loader);
            AtomicInteger constructed = (AtomicInteger) contractClass.getField("CONSTRUCTED").get(null);

            var implCtor = implClass.getDeclaredConstructor();
            implCtor.setAccessible(true);
            PortalNativeDispatcher dispatcher =
                    (PortalNativeDispatcher) genClass.getConstructor(contractClass).newInstance(implCtor.newInstance());

            // Encode valid payloads + 1 trailing garbage byte -> requireExhausted MUST throw BEFORE any Tracked ctor runs!
            int directId = genClass.getField("ACCEPT_DIRECT_METHOD_ID").getInt(null);
            int listId = genClass.getField("ACCEPT_LIST_METHOD_ID").getInt(null);
            int setId = genClass.getField("ACCEPT_SET_METHOD_ID").getInt(null);
            int optId = genClass.getField("ACCEPT_OPTIONAL_METHOD_ID").getInt(null);
            int mapId = genClass.getField("ACCEPT_MAP_METHOD_ID").getInt(null);
            int sealedId = genClass.getField("ACCEPT_SEALED_METHOD_ID").getInt(null);

            byte[] directTrailing = encodeWithTrailingByte(w -> w.string("a"));
            byte[] listTrailing = encodeWithTrailingByte(w -> { w.writeInt(1); w.string("a"); });
            byte[] setTrailing = encodeWithTrailingByte(w -> { w.writeInt(1); w.string("a"); });
            byte[] optTrailing = encodeWithTrailingByte(w -> { w.writeBoolean(true); w.string("a"); });
            byte[] mapTrailing = encodeWithTrailingByte(w -> { w.writeInt(1); w.string("k"); w.string("a"); });
            // Sealed tag sorted by binary name: Empty (0) < Wrapped (1)
            byte[] sealedTrailing = encodeWithTrailingByte(w -> { w.varint(1); w.string("a"); });

            constructed.set(0);
            for (int[] pair : new int[][] {
                {directId, 0}, {listId, 1}, {setId, 2}, {optId, 3}, {mapId, 4}, {sealedId, 5}
            }) {
                byte[] badPayload =
                        switch (pair[1]) {
                            case 0 -> directTrailing;
                            case 1 -> listTrailing;
                            case 2 -> setTrailing;
                            case 3 -> optTrailing;
                            case 4 -> mapTrailing;
                            default -> sealedTrailing;
                        };
                assertThrows(
                        PortalMalformedPayloadException.class,
                        () -> dispatcher.dispatch(pair[0], badPayload, List.of()));
            }
            assertEquals(0, constructed.get(), "DTO constructors must NEVER execute when trailing payload bytes exist");

            // Duplicate set elements fail with PortalMalformedPayloadException after requireExhausted.
            PortalRequestWriter dupSetWriter = new PortalRequestWriter();
            dupSetWriter.writeInt(2);
            dupSetWriter.string("same");
            dupSetWriter.string("same");
            byte[] dupSetPayload = dupSetWriter.toByteArray();
            assertThrows(
                    PortalMalformedPayloadException.class,
                    () -> dispatcher.dispatch(setId, dupSetPayload, List.of()));

            // Out-of-range sealed subtype tag fails with PortalMalformedPayloadException.
            PortalRequestWriter badSealedTag = new PortalRequestWriter();
            badSealedTag.varint(99);
            byte[] badSealedPayload = badSealedTag.toByteArray();
            assertThrows(
                    PortalMalformedPayloadException.class,
                    () -> dispatcher.dispatch(sealedId, badSealedPayload, List.of()));
        }
    }

    @Test
    void rejectsInvalidEntrypointsHandlesCallbacksCheckedDtoThrowsAndSchemaViolations(@TempDir Path tempDir)
            throws IOException {
        // 1. DTO constructor declaring checked throws clause (P-2).
        CompilationResult checkedDto =
                compileWithEntrypointProcessor(
                        tempDir.resolve("checked-dto"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/CheckedDtoContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        import java.io.IOException;
                                        public interface CheckedDtoContract {
                                            final class BadDto {
                                                public final String s;
                                                public BadDto(String s) throws IOException { this.s = s; }
                                                public String getS() { return s; }
                                            }
                                            BadDto echo(BadDto in);
                                        }
                                        @PortalNativeEntrypoint(contract = CheckedDtoContract.class)
                                        final class CheckedDtoImpl implements CheckedDtoContract {
                                            public BadDto echo(BadDto in) { return in; }
                                        }
                                        """)));
        assertFalse(checkedDto.succeeded());
        assertTrue(checkedDto.errors().contains("must not declare checked exception"), checkedDto.errors());

        // 2. @PortalHandle contract / return rejected for Path A.
        CompilationResult handleContract =
                compileWithEntrypointProcessor(
                        tempDir.resolve("handle"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/HandleContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.PortalHandle;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface HandleContract {
                                            @PortalHandle interface Session extends AutoCloseable { String ping(); }
                                            Session open();
                                        }
                                        @PortalNativeEntrypoint(contract = HandleContract.class)
                                        final class HandleImpl implements HandleContract {
                                            public Session open() { return null; }
                                        }
                                        """)));
        assertFalse(handleContract.succeeded());
        assertTrue(handleContract.errors().contains("@PortalHandle"), handleContract.errors());

        // 3. @PortalCallback contract rejected for Path A (ready for PR-2).
        CompilationResult callbackContract =
                compileWithEntrypointProcessor(
                        tempDir.resolve("callback"),
                        false,
                        List.of(
                                source(
                                        "dev/mazewall/portal/PortalCallback.java",
                                        """
                                        package dev.mazewall.portal;
                                        import java.lang.annotation.Retention;
                                        import java.lang.annotation.RetentionPolicy;
                                        @Retention(RetentionPolicy.RUNTIME)
                                        public @interface PortalCallback {}
                                        """)),
                        List.of(
                                source(
                                        "bad/CallbackContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.PortalCallback;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface CallbackContract {
                                            @PortalCallback interface Resolver { String lookup(String k); }
                                            String run(Resolver r);
                                        }
                                        @PortalNativeEntrypoint(contract = CallbackContract.class)
                                        final class CallbackImpl implements CallbackContract {
                                            public String run(Resolver r) { return ""; }
                                        }
                                        """)));
        assertFalse(callbackContract.succeeded());
        assertTrue(callbackContract.errors().contains("@PortalCallback"), callbackContract.errors());

        // 4. > 8 FD slots rejected.
        CompilationResult tooManyFds =
                compileWithEntrypointProcessor(
                        tempDir.resolve("too-many-fds"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/TooManyFdsContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.Capability;
                                        import dev.mazewall.portal.PortalBlob;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface TooManyFdsContract {
                                            PortalBlob run(
                                                    Capability.ReadFd f1, Capability.ReadFd f2, Capability.ReadFd f3,
                                                    Capability.ReadFd f4, Capability.ReadFd f5, Capability.ReadFd f6,
                                                    Capability.ReadFd f7, PortalBlob b1);
                                        }
                                        @PortalNativeEntrypoint(contract = TooManyFdsContract.class)
                                        final class TooManyFdsImpl implements TooManyFdsContract {
                                            public PortalBlob run(
                                                    Capability.ReadFd f1, Capability.ReadFd f2, Capability.ReadFd f3,
                                                    Capability.ReadFd f4, Capability.ReadFd f5, Capability.ReadFd f6,
                                                    Capability.ReadFd f7, PortalBlob b1) { return b1; }
                                        }
                                        """)));
        assertFalse(tooManyFds.succeeded());
        assertTrue(tooManyFds.errors().contains("exceeding limit 8"), tooManyFds.errors());

        // 5. Missing no-arg ctor, nullable ReadFd/PortalBlob, nullable type arg, invalid className.
        CompilationResult missingNoArg =
                compileWithEntrypointProcessor(
                        tempDir.resolve("no-arg"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/NoArgContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface NoArgContract { String ping(); }
                                        @PortalNativeEntrypoint(contract = NoArgContract.class)
                                        final class NoArgImpl implements NoArgContract {
                                            NoArgImpl(int x) {}
                                            public String ping() { return "ok"; }
                                        }
                                        """)));
        assertFalse(missingNoArg.succeeded());
        assertTrue(missingNoArg.errors().contains("no-arg constructor"), missingNoArg.errors());

        CompilationResult nullableBlob =
                compileWithEntrypointProcessor(
                        tempDir.resolve("nullable-blob"),
                        false,
                        nullableAnnotationStubs(),
                        List.of(
                                source(
                                        "bad/NullableBlobContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.PortalBlob;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        import org.jspecify.annotations.Nullable;
                                        public interface NullableBlobContract {
                                            @Nullable PortalBlob produce(@Nullable PortalBlob in);
                                        }
                                        @PortalNativeEntrypoint(contract = NullableBlobContract.class)
                                        final class NullableBlobImpl implements NullableBlobContract {
                                            public PortalBlob produce(PortalBlob in) { return in; }
                                        }
                                        """)));
        assertFalse(nullableBlob.succeeded());
        assertTrue(nullableBlob.errors().contains("PortalBlob"), nullableBlob.errors());

        CompilationResult badClassName =
                compileWithEntrypointProcessor(
                        tempDir.resolve("bad-name"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/BadNameContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface BadNameContract { String ping(); }
                                        @PortalNativeEntrypoint(contract = BadNameContract.class, className = "class")
                                        final class BadNameImpl implements BadNameContract {
                                            public String ping() { return "ok"; }
                                        }
                                        """)));
        assertFalse(badClassName.succeeded());
        assertTrue(badClassName.errors().contains("valid simple Java identifier"), badClassName.errors());

        // 6. Drift bug fix check: @PortalContract validates default methods and all 8 nullable annotations!
        CompilationResult defaultMethodBadReturn =
                compileWithContractProcessor(
                        tempDir.resolve("default-method"),
                        List.of(
                                source(
                                        "bad/DefaultBadContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalContract;
                                        import java.io.File;
                                        @PortalContract
                                        public interface DefaultBadContract {
                                            String ok();
                                            default File leak() { return new File("."); }
                                        }
                                        """)));
        assertFalse(defaultMethodBadReturn.succeeded());
        assertTrue(defaultMethodBadReturn.errors().contains("Capability.ReadFd"), defaultMethodBadReturn.errors());

        CompilationResult springNullableTypeArg =
                compileWithContractProcessor(
                        tempDir.resolve("spring-nullable"),
                        combine(
                                nullableAnnotationStubs(),
                                List.of(
                                        source(
                                                "bad/SpringNullableTypeArg.java",
                                                """
                                                package bad;
                                                import dev.mazewall.portal.processor.PortalContract;
                                                import java.util.List;
                                                import org.springframework.lang.Nullable;
                                                @PortalContract
                                                public interface SpringNullableTypeArg {
                                                    List<@Nullable String> bad();
                                                }
                                                """))));
        assertFalse(springNullableTypeArg.succeeded());
        assertTrue(springNullableTypeArg.errors().contains("nullable generic type arguments"), springNullableTypeArg.errors());

        // 7. Non-Exception checked Throwable (throws Throwable and direct subclass) rejected fail-closed.
        CompilationResult throwsThrowable =
                compileWithEntrypointProcessor(
                        tempDir.resolve("throws-throwable"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/ThrowsThrowableContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface ThrowsThrowableContract {
                                            String boom() throws Throwable;
                                        }
                                        @PortalNativeEntrypoint(contract = ThrowsThrowableContract.class)
                                        final class ThrowsThrowableImpl implements ThrowsThrowableContract {
                                            public String boom() throws Throwable { return "x"; }
                                        }
                                        """)));
        assertFalse(throwsThrowable.succeeded());
        assertTrue(throwsThrowable.errors().contains("non-Exception checked Throwable"), throwsThrowable.errors());

        CompilationResult throwsCustomThrowable =
                compileWithEntrypointProcessor(
                        tempDir.resolve("throws-custom-throwable"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/ThrowsCustomThrowableContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface ThrowsCustomThrowableContract {
                                            final class DirectThrowable extends Throwable {}
                                            String boom() throws DirectThrowable;
                                        }
                                        @PortalNativeEntrypoint(contract = ThrowsCustomThrowableContract.class)
                                        final class ThrowsCustomThrowableImpl implements ThrowsCustomThrowableContract {
                                            public String boom() throws DirectThrowable { return "x"; }
                                        }
                                        """)));
        assertFalse(throwsCustomThrowable.succeeded());
        assertTrue(throwsCustomThrowable.errors().contains("non-Exception checked Throwable"), throwsCustomThrowable.errors());

        // 8. Primitive implementation = int.class must fail closed (not fall back to annotated type).
        CompilationResult primitiveImpl =
                compileWithEntrypointProcessor(
                        tempDir.resolve("primitive-impl"),
                        false,
                        List.of(),
                        List.of(
                                source(
                                        "bad/PrimitiveImplContract.java",
                                        """
                                        package bad;
                                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                                        public interface PrimitiveImplContract { String ping(); }
                                        @PortalNativeEntrypoint(contract = PrimitiveImplContract.class, implementation = int.class)
                                        final class PrimitiveImpl implements PrimitiveImplContract {
                                            public String ping() { return "ok"; }
                                        }
                                        """)));
        assertFalse(primitiveImpl.succeeded());
        assertTrue(primitiveImpl.errors().contains("implementation() must reference a concrete class"), primitiveImpl.errors());
    }

    @Test
    void handlesGenericThrowsDuplicateThrowsAndSuspendCheckedThrowsWithSchemaParity(@TempDir Path tempDir)
            throws Exception {
        JavaFileObject baseSrc =
                source(
                        "exparity/GenericThrowsBase.java",
                        """
                        package exparity;
                        public interface GenericThrowsBase<E extends Exception> {
                            String runGeneric(String input) throws E;
                        }
                        """);
        JavaFileObject contractSrc =
                source(
                        "exparity/ThrowsParityContract.java",
                        """
                        package exparity;
                        import java.io.IOException;
                        import kotlin.coroutines.Continuation;
                        public interface ThrowsParityContract extends GenericThrowsBase<ThrowsParityContract.CustomChecked> {
                            class CustomChecked extends Exception {
                                public CustomChecked(String msg) { super(msg); }
                            }
                            final class SubChecked extends CustomChecked {
                                public SubChecked(String msg) { super(msg); }
                            }
                            String dupThrows(boolean fail) throws IOException, IOException;
                            Object suspendThrows(int mode, Continuation<? super String> cont)
                                    throws CustomChecked, SubChecked;
                        }
                        """);
        JavaFileObject implSrc =
                source(
                        "exparity/ThrowsParityImpl.java",
                        """
                        package exparity;
                        import dev.mazewall.portal.processor.PortalNativeEntrypoint;
                        import java.io.IOException;
                        import kotlin.Result;
                        import kotlin.coroutines.Continuation;
                        import kotlin.coroutines.intrinsics.IntrinsicsKt;
                        @PortalNativeEntrypoint(contract = ThrowsParityContract.class)
                        public final class ThrowsParityImpl implements ThrowsParityContract {
                            public ThrowsParityImpl() {}
                            @Override
                            public String runGeneric(String input) throws CustomChecked {
                                if ("fail".equals(input)) {
                                    throw new CustomChecked("generic-boom");
                                }
                                return "ok:" + input;
                            }
                            @Override
                            public String dupThrows(boolean fail) throws IOException, IOException {
                                if (fail) {
                                    throw new IOException("dup-io");
                                }
                                return "dup-ok";
                            }
                            @Override
                            public Object suspendThrows(int mode, Continuation<? super String> cont)
                                    throws CustomChecked, SubChecked {
                                if (mode == 0) {
                                    return "sync-ok";
                                }
                                if (mode == 1) {
                                    throw new SubChecked("sync-sub");
                                }
                                if (mode == 2) {
                                    Thread.ofVirtual().start(() ->
                                            cont.resumeWith(new Result.Failure(new SubChecked("async-sub"))));
                                    return IntrinsicsKt.getCOROUTINE_SUSPENDED();
                                }
                                if (mode == 3) {
                                    Thread.ofVirtual().start(() ->
                                            cont.resumeWith(new Result.Failure(new CustomChecked("async-base"))));
                                    return IntrinsicsKt.getCOROUTINE_SUSPENDED();
                                }
                                if (mode == 4) {
                                    throw new IllegalStateException("undeclared-rt");
                                }
                                Thread.ofVirtual().start(() -> cont.resumeWith("async-ok"));
                                return IntrinsicsKt.getCOROUTINE_SUSPENDED();
                            }
                        }
                        """);

        CompilationResult result =
                compileWithEntrypointProcessor(
                        tempDir,
                        true,
                        List.of(),
                        List.of(baseSrc, contractSrc, implSrc));
        assertTrue(result.succeeded(), "Compilation failed:\n" + result.errors());

        Path genJava = result.sourceOutDir().resolve("exparity/ThrowsParityContractNativeWorkerMain.java");
        String genSource = Files.readString(genJava);
        for (String forbidden : FORBIDDEN_REFLECTION_TOKENS) {
            assertFalse(genSource.contains(forbidden), "Forbidden reflection token " + forbidden);
        }

        try (URLClassLoader loader =
                new URLClassLoader(new URL[] {result.classOutDir().toUri().toURL()}, getClass().getClassLoader())) {
            Class<?> contractClass = Class.forName("exparity.ThrowsParityContract", true, loader);
            Class<?> implClass = Class.forName("exparity.ThrowsParityImpl", true, loader);
            Class<?> genClass = Class.forName("exparity.ThrowsParityContractNativeWorkerMain", true, loader);

            RuntimeServiceSchema runtimeSchema = RuntimeSchemaCompiler.INSTANCE.compile(contractClass, List.of());
            assertEquals(runtimeSchema.getFingerprint(), genClass.getField("SCHEMA_FINGERPRINT").get(null));

            PortalNativeDispatcher dispatcher =
                    (PortalNativeDispatcher) genClass.getConstructor(contractClass)
                            .newInstance(implClass.getConstructor().newInstance());

            int runGenericId = PortalWireSchema.INSTANCE.methodId(contractClass, contractClass.getMethod("runGeneric", String.class));
            int dupThrowsId = PortalWireSchema.INSTANCE.methodId(contractClass, contractClass.getMethod("dupThrows", boolean.class));
            int suspendThrowsId =
                    PortalWireSchema.INSTANCE.methodId(
                            contractClass,
                            contractClass.getMethod("suspendThrows", int.class, kotlin.coroutines.Continuation.class));

            // 1. Generic throws E -> erased java.lang.Exception at index 0.
            var genericFail =
                    assertThrows(
                            PortalDeclaredExceptionMapper.DeclaredFailure.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.string("fail");
                                dispatcher.dispatch(runGenericId, w.toByteArray(), List.of());
                            });
            assertEquals(0, genericFail.getDeclaredIndex());
            assertEquals("generic-boom", genericFail.getCause().getMessage());

            // 2. Duplicate throws IOException, IOException -> single catch, index 0.
            var dupFail =
                    assertThrows(
                            PortalDeclaredExceptionMapper.DeclaredFailure.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.writeBoolean(true);
                                dispatcher.dispatch(dupThrowsId, w.toByteArray(), List.of());
                            });
            assertEquals(0, dupFail.getDeclaredIndex());
            assertEquals("dup-io", dupFail.getCause().getMessage());

            // 3. Suspend method: sync SubChecked (index 1), async SubChecked (index 1), async CustomChecked (index 0),
            //    undeclared RuntimeException passthrough, and async success.
            var syncSub =
                    assertThrows(
                            PortalDeclaredExceptionMapper.DeclaredFailure.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.writeInt(1);
                                dispatcher.dispatch(suspendThrowsId, w.toByteArray(), List.of());
                            });
            assertEquals(1, syncSub.getDeclaredIndex());
            assertEquals("sync-sub", syncSub.getCause().getMessage());

            var asyncSub =
                    assertThrows(
                            PortalDeclaredExceptionMapper.DeclaredFailure.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.writeInt(2);
                                dispatcher.dispatch(suspendThrowsId, w.toByteArray(), List.of());
                            });
            assertEquals(1, asyncSub.getDeclaredIndex());
            assertEquals("async-sub", asyncSub.getCause().getMessage());

            var asyncBase =
                    assertThrows(
                            PortalDeclaredExceptionMapper.DeclaredFailure.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.writeInt(3);
                                dispatcher.dispatch(suspendThrowsId, w.toByteArray(), List.of());
                            });
            assertEquals(0, asyncBase.getDeclaredIndex());
            assertEquals("async-base", asyncBase.getCause().getMessage());

            var undeclaredRt =
                    assertThrows(
                            IllegalStateException.class,
                            () -> {
                                PortalRequestWriter w = new PortalRequestWriter();
                                w.writeInt(4);
                                dispatcher.dispatch(suspendThrowsId, w.toByteArray(), List.of());
                            });
            assertEquals("undeclared-rt", undeclaredRt.getMessage());

            PortalRequestWriter okW = new PortalRequestWriter();
            okW.writeInt(5);
            byte[] asyncReply = dispatcher.dispatch(suspendThrowsId, okW.toByteArray(), List.of());
            assertEquals("async-ok", new PortalCodec.Reader(asyncReply, "test").string());
        }
    }

    private static Object buildKitchenSink(URLClassLoader loader) throws Exception {
        Class<?> modeClass = Class.forName("sample.FullContract$UnsortedMode", true, loader);
        Object modeZeta = modeClass.getField("ZETA").get(null);
        Object modeAlpha = modeClass.getField("ALPHA").get(null);
        Object emptyMarker = Class.forName("sample.FullContract$EmptyMarker", true, loader).getField("INSTANCE").get(null);
        Class<?> leafClass = Class.forName("sample.FullContract$LeafRecord", true, loader);
        Object leaf1 = leafClass.getConstructor(String.class, String.class, Integer.class).newInstance("l1", null, 7);
        Object leaf2 = leafClass.getConstructor(String.class, String.class, Integer.class).newInstance("l2", "note", null);
        Class<?> pojoClass = Class.forName("sample.FullContract$CustomPojo", true, loader);
        Object pojo = pojoClass.getConstructor(String.class, boolean.class, String.class).newInstance("C1", true, "t1");
        Class<?> sinkClass = Class.forName("sample.FullContract$KitchenSink", true, loader);
        var ctor = sinkClass.getDeclaredConstructors()[0];
        return ctor.newInstance(
                true,
                (byte) -12,
                (short) 1234,
                -987654,
                1234567890123L,
                3.25f,
                -6.75d,
                'Z',
                "hello-world",
                new byte[] {1, 2, 3},
                new int[] {4, 5},
                new long[] {6L, 7L},
                new float[] {1.5f},
                new double[] {2.5d},
                UUID.fromString("123e4567-e89b-12d3-a456-426614174000"),
                Instant.ofEpochSecond(1_700_000_000L, 123_456_789),
                LocalDate.of(2026, 12, 30),
                LocalTime.of(14, 30, 15),
                LocalDateTime.of(2026, 12, 30, 14, 30, 15),
                OffsetDateTime.of(2026, 12, 30, 14, 30, 15, 0, ZoneOffset.ofHours(2)),
                ZonedDateTime.of(2026, 12, 30, 14, 30, 15, 0, ZoneId.of("UTC")),
                Duration.ofSeconds(95),
                Period.of(1, 2, 3),
                URI.create("https://example.invalid/portal"),
                new BigDecimal("12345.6789"),
                new BigInteger("987654321098765432109876543210"),
                modeZeta,
                emptyMarker,
                pojo,
                leaf1,
                List.of(leaf1, leaf2),
                Set.of(leaf1, leaf2),
                Optional.of(leaf2),
                Map.of(modeAlpha, List.of(leaf1)));
    }

    private static byte[] encodeWithTrailingByte(java.util.function.Consumer<PortalRequestWriter> encoder) {
        PortalRequestWriter writer = new PortalRequestWriter();
        encoder.accept(writer);
        byte[] valid = writer.toByteArray();
        byte[] out = new byte[valid.length + 1];
        System.arraycopy(valid, 0, out, 0, valid.length);
        out[valid.length] = 0x7F;
        return out;
    }

    private static List<JavaFileObject> nullableAnnotationStubs() {
        return List.of(
                nullableStub("org.jspecify.annotations", "Nullable"),
                nullableStub("org.springframework.lang", "Nullable"),
                nullableStub("javax.annotation", "Nullable"),
                nullableStub("javax.annotation", "CheckForNull"),
                nullableStub("jakarta.annotation", "Nullable"),
                nullableStub("edu.umd.cs.findbugs.annotations", "Nullable"),
                nullableStub("edu.umd.cs.findbugs.annotations", "CheckForNull"));
    }

    private static JavaFileObject nullableStub(String pkg, String name) {
        String path = pkg.replace('.', '/') + "/" + name + ".java";
        return source(
                path,
                "package " + pkg + ";\n"
                        + "import java.lang.annotation.*;\n"
                        + "@Retention(RetentionPolicy.RUNTIME)\n"
                        + "@Target({ElementType.TYPE_USE, ElementType.PARAMETER, ElementType.METHOD, ElementType.FIELD, ElementType.RECORD_COMPONENT})\n"
                        + "public @interface " + name + " {}\n");
    }

    private static List<JavaFileObject> combine(List<JavaFileObject> a, List<JavaFileObject> b) {
        List<JavaFileObject> out = new ArrayList<>(a.size() + b.size());
        out.addAll(a);
        out.addAll(b);
        return out;
    }

    private static CompilationResult compileWithEntrypointProcessor(
            Path baseDir,
            boolean strictLint,
            List<JavaFileObject> supportSources,
            List<JavaFileObject> sources)
            throws IOException {
        return compile(
                baseDir,
                strictLint,
                List.of(new PortalNativeEntrypointProcessor()),
                combine(supportSources, sources));
    }

    private static CompilationResult compileWithContractProcessor(
            Path baseDir, List<JavaFileObject> sources) throws IOException {
        return compile(baseDir, false, List.of(new PortalContractProcessor()), sources);
    }

    private static CompilationResult compile(
            Path baseDir,
            boolean strictLint,
            List<? extends javax.annotation.processing.Processor> processors,
            List<JavaFileObject> sources)
            throws IOException {
        Path classOut = baseDir.resolve("classes");
        Path sourceOut = baseDir.resolve("generated-src");
        Files.createDirectories(classOut);
        Files.createDirectories(sourceOut);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK javac required");
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager files = compiler.getStandardFileManager(diagnostics, null, null)) {
            files.setLocationFromPaths(StandardLocation.CLASS_OUTPUT, List.of(classOut));
            files.setLocationFromPaths(StandardLocation.SOURCE_OUTPUT, List.of(sourceOut));
            List<String> options = new ArrayList<>();
            options.add("--release");
            options.add("25");
            options.add("-parameters");
            options.add("-classpath");
            options.add(System.getProperty("java.class.path"));
            if (strictLint) {
                options.add("-Xlint:all,-processing,-serial,-path");
                options.add("-Werror");
            }
            JavaCompiler.CompilationTask task =
                    compiler.getTask(null, files, diagnostics, options, null, sources);
            task.setProcessors(processors);
            boolean ok = Boolean.TRUE.equals(task.call());
            StringBuilder errors = new StringBuilder();
            for (Diagnostic<? extends JavaFileObject> diagnostic : diagnostics.getDiagnostics()) {
                if (diagnostic.getKind() == Diagnostic.Kind.ERROR
                        || (strictLint && diagnostic.getKind() == Diagnostic.Kind.WARNING)) {
                    errors.append(diagnostic.getKind()).append(": ").append(diagnostic.getMessage(null)).append('\n');
                }
            }
            return new CompilationResult(ok, errors.toString(), classOut, sourceOut);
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

    private record CompilationResult(
            boolean succeeded, String errors, Path classOutDir, Path sourceOutDir) {}

    /** Minimal in-process PortalWireBroker connecting RuntimeCodecClassGenerator stubs to PortalNativeDispatcher. */
    private static final class DirectInProcessBroker implements PortalWireBroker {
        private final PortalNativeDispatcher dispatcher;

        DirectInProcessBroker(PortalNativeDispatcher dispatcher) {
            this.dispatcher = dispatcher;
        }

        private byte[] dispatchOrTranslate(
                PortalMethod method, byte[] payload, List<Capability.ReadFd> caps) {
            int wireId = ((PortalMethod.Generated) method).getWire();
            try {
                return dispatcher.dispatch(wireId, payload, caps);
            } catch (PortalDeclaredExceptionMapper.DeclaredFailure declared) {
                throw new PortalRemoteCallException(
                        declared.getCause().getClass().getName(),
                        declared.getCause().getMessage() != null ? declared.getCause().getMessage() : "",
                        List.of(),
                        declared.getDeclaredIndex());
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
            byte[] reply = dispatchOrTranslate(method, payload, List.of(granted));
            return decodeReply.invoke(reply);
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
            byte[] reply = dispatchOrTranslate(method, writer.toByteArray(), List.of(granted));
            return decodeReply.invoke(reply);
        }

        @Override
        public <T> T invokeReconstructed(
                PortalMethod method,
                Capability.ReadFd[] granted,
                Function1<? super PortalRequestWriter, Unit> encode,
                Function1<? super byte[], ? extends Function0<? extends T>> decodeReply) {
            byte[] payload;
            if (encode != null) {
                PortalRequestWriter writer = new PortalRequestWriter();
                encode.invoke(writer);
                payload = writer.toByteArray();
            } else {
                payload = new byte[0];
            }
            byte[] reply = dispatchOrTranslate(method, payload, List.of(granted));
            return decodeReply.invoke(reply).invoke();
        }

        @Override
        public PortalBlob invokeOutboundBlob(
                PortalMethod method,
                Capability.ReadFd[] granted,
                Function1<? super PortalRequestWriter, Unit> encode,
                long maxBulkOutputBytes) {
            byte[] payload;
            if (encode != null) {
                PortalRequestWriter writer = new PortalRequestWriter();
                encode.invoke(writer);
                payload = writer.toByteArray();
            } else {
                payload = new byte[0];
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
