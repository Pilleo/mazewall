package dev.mazewall.portal.spi.schema

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalGrantRoots
import dev.mazewall.portal.PortalInputSnapshotAdapter
import dev.mazewall.portal.PortalIsolateConfig
import dev.mazewall.portal.PortalLaunchProfile
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.PortalWorkerProfile
import dev.mazewall.portal.internal.PortalBrokerPolicy
import dev.mazewall.portal.internal.PortalWorkerModulePath
import dev.mazewall.portal.spi.PortalWorkerGeneration
import dev.mazewall.portal.spi.RawPortalLaunchSpec
import dev.mazewall.portal.spi.RuntimePortalLaunchSpec
import dev.mazewall.portal.spi.RuntimePortalProtocol
import dev.mazewall.portal.wire.PortalMethod
import dev.mazewall.portal.wire.PortalRequestWriter
import dev.mazewall.portal.wire.PortalWireBroker
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.math.BigDecimal
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.util.UUID
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider

@OptIn(MazewallInternal::class)
internal class RuntimePortalSchemaAndClassfileTest {
    @Test
    fun `round trips every supported kind through synthesized stub and dispatcher loopback`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileJar(tempDir, "loopback.jar", loopbackSources())
        URLClassLoader(arrayOf(jar.toUri().toURL()), RuntimePortalSchemaAndClassfileTest::class.java.classLoader).use { loader ->
            val contract = loader.loadClass("unit.portal.AllKindsService")
            val implClass = loader.loadClass("unit.portal.AllKindsServiceImpl")
            val modeClass = loader.loadClass("unit.portal.LoopMode")
            val detailClass = loader.loadClass("unit.portal.Detail")
            val pojoClass = loader.loadClass("unit.portal.PublicPojo")
            val schema = RuntimeSchemaCompiler.compile(contract)
            val descriptionWithWorker = PortalWireSchema.describe(schema.descriptor, workerEnabled = true)
            val descriptionNoWorker = PortalWireSchema.describe(schema.descriptor, workerEnabled = false)
            assertTrue(descriptionWithWorker.contains("workerDispatcher="))
            assertFalse(descriptionNoWorker.contains("workerDispatcher="))
            assertTrue(descriptionWithWorker.contains("shape=RecordT"))
            assertTrue(descriptionWithWorker.contains("shape=EnumT"))
            assertTrue(descriptionWithWorker.contains("shape=InputSnapshot"))
            assertTrue(descriptionWithWorker.contains("shape=ListT"))
            assertTrue(descriptionWithWorker.contains("shape=MapT"))

            val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(contract, schema.fingerprint)
            val impl = implClass.getConstructor().newInstance()
            val loopbackBroker = LoopbackWireBroker(dispatcher, impl)
            val stubCtor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schema)
            val stub = RuntimeCodecClassGenerator.instantiateStub(contract, stubCtor, loopbackBroker)
            assertEquals("IsolatedPortalStub(${contract.name})", stub.toString())

            // Void method
            contract.getMethod("ping").invoke(stub)

            // All primitive + scalar types
            val modeA = modeClass.enumConstants[0]
            val id = UUID.fromString("123e4567-e89b-12d3-a456-426614174000")
            val at = Instant.parse("2026-12-25T12:00:00Z")
            val amount = BigDecimal("42.50")
            val detail = detailClass.constructors.single().newInstance("label", 9)
            val pojo = pojoClass.constructors.single().newInstance("p", 3, true)

            val outDetail =
                contract
                    .getMethod(
                        "echoAll",
                        Boolean::class.javaPrimitiveType,
                        Byte::class.javaPrimitiveType,
                        Short::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        Long::class.javaPrimitiveType,
                        Float::class.javaPrimitiveType,
                        Double::class.javaPrimitiveType,
                        Char::class.javaPrimitiveType,
                        String::class.java,
                        ByteArray::class.java,
                        UUID::class.java,
                        Instant::class.java,
                        BigDecimal::class.java,
                        modeClass,
                        detailClass,
                        pojoClass,
                        List::class.java,
                        Map::class.java,
                    ).invoke(
                        stub,
                        true,
                        2.toByte(),
                        3.toShort(),
                        4,
                        5L,
                        6.5f,
                        7.25,
                        'K',
                        "hello",
                        byteArrayOf(9, 8),
                        id,
                        at,
                        amount,
                        modeA,
                        detail,
                        pojo,
                        listOf("x", "y"),
                        mapOf("a" to 1),
                    )
            assertEquals(detail, outDetail)

            // Deferred nested record collections (List<Detail>, Map<String, Detail>, nullable)
            val batch = contract.getMethod("batchDetails", List::class.java).invoke(stub, listOf(detail)) as List<*>
            assertEquals(listOf(detail), batch)
            val mapped = contract.getMethod("mapDetails", Map::class.java).invoke(stub, mapOf("k" to detail)) as Map<*, *>
            assertEquals(mapOf("k" to detail), mapped)
            val nullableHit = contract.getMethod("maybeDetail", String::class.java).invoke(stub, "ok")
            assertEquals(detail, nullableHit)
            val nullableMiss = contract.getMethod("maybeDetail", String::class.java).invoke(stub, null)
            assertNull(nullableMiss)
            val nullableStr = contract.getMethod("maybeString", String::class.java).invoke(stub, null)
            assertNull(nullableStr)
            assertEquals("val", contract.getMethod("maybeString", String::class.java).invoke(stub, "val"))

            // InputSnapshot stream
            val bytes = contract.getMethod("readSnapshot", InputStream::class.java).invoke(stub, ByteArrayInputStream(byteArrayOf(1, 2, 3))) as ByteArray
            assertArrayEquals(byteArrayOf(1, 2, 3), bytes)

            // Unknown method ID on dispatcher
            assertThrows(dev.mazewall.portal.PortalMalformedPayloadException::class.java) {
                dispatcher.dispatch(impl, -99999, ByteArray(0), emptyList())
            }
        }
    }

    @Test
    fun `validates BoundaryTypes, RuntimeSchemaCompiler, Protocol, Policy, and ModulePath rules`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileJar(tempDir, "validation.jar", validationSources())
        URLClassLoader(arrayOf(jar.toUri().toURL()), RuntimePortalSchemaAndClassfileTest::class.java.classLoader).use { loader ->
            assertEquals(BoundaryTypeName("unit.val", listOf("Outer", "Inner")), BoundaryTypeName.fromClass(loader.loadClass("unit.val.Outer\$Inner")))
            assertEquals("unit.val.Outer.Inner", BoundaryTypeName.fromClass(loader.loadClass("unit.val.Outer\$Inner")).canonicalName)
            assertEquals("unit/val/Outer\$Inner", BoundaryTypeName.fromClass(loader.loadClass("unit.val.Outer\$Inner")).internalName)
            assertEquals("Lunit/val/Outer\$Inner;", BoundaryTypeName.fromClass(loader.loadClass("unit.val.Outer\$Inner")).descriptor)

            val subSvc = loader.loadClass("unit.val.SubService")
            val schema = RuntimeSchemaCompiler.compile(subSvc)
            assertTrue(schema.fingerprint.startsWith("sha256:"))
            assertNotEquals("", PortalWireSchema.describe(schema.descriptor, workerEnabled = true))

            // Nullable DTO components wrap in NullableT
            val nullableRecord = BoundaryTypes.kindOfValue(loader.loadClass("unit.val.NullableRecord")) as BoundaryTypes.Kind.RecordT
            assertEquals(BoundaryTypes.Kind.NullableT(BoundaryTypes.Kind.StringT), nullableRecord.components.single().kind)
            val nullablePojo = BoundaryTypes.kindOfValue(loader.loadClass("unit.val.NullablePojo")) as BoundaryTypes.Kind.RecordT
            assertEquals(BoundaryTypes.Kind.NullableT(BoundaryTypes.Kind.StringT), nullablePojo.components.single().kind)
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.val.RecursiveNode"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.val.EmptyRecord"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.val.BadPojo"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.val.Outer\$NonStatic"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(loader.loadClass("unit.val.AbstractDto"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(java.io.File::class.java)
            }
            assertEquals(BoundaryTypes.Kind.IntArrayT, BoundaryTypes.kindOfValue(IntArray::class.java))
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(Array<String>::class.java)
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(Void.TYPE)
            }
            assertThrows(IllegalArgumentException::class.java) {
                BoundaryTypes.kindOfValue(Capability.ReadFd::class.java)
            }
            assertEquals(BoundaryTypes.Kind.UnitT, BoundaryTypes.kindOf(Void.TYPE))
            assertEquals(BoundaryTypes.Kind.ReadFd, BoundaryTypes.kindOf(Capability.ReadFd::class.java))
            assertEquals(BoundaryTypes.Kind.IntT, BoundaryTypes.kindOf(Int::class.javaPrimitiveType!!))
            assertTrue(BoundaryTypes.sameGenericBoundaryType(Int::class.javaPrimitiveType!!, Int::class.javaObjectType))
            assertFalse(BoundaryTypes.sameGenericBoundaryType(Int::class.javaPrimitiveType!!, String::class.java))
            assertEquals(Int::class.javaObjectType, BoundaryTypes.boxed(java.lang.Integer.TYPE))
            assertEquals(String::class.java, BoundaryTypes.boxed(String::class.java))

            val ctx = BoundaryTypes.PathContext
                .parameter("Svc", "op", "p")
                .field("f")
                .element()
                .mapKey()
                .mapValue()
            assertTrue(ctx.toString().contains("Svc.op.p.f"))
            assertThrows(IllegalArgumentException::class.java) {
                RuntimeSchemaCompiler.compile(loader.loadClass("unit.val.EmptyInterface"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                RuntimeSchemaCompiler.compile(loader.loadClass("unit.val.NonPublicInterface"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                RuntimeSchemaCompiler.compile(loader.loadClass("unit.val.AbstractDto"))
            }
            assertThrows(IllegalArgumentException::class.java) {
                RuntimeSchemaCompiler.compile(loader.loadClass("unit.val.WildcardService"))
            }
        }

        // RuntimePortalProtocol & PortalWorkerGeneration.captureRuntime
        val fp = "sha256:" + "0".repeat(64)
        val record = RuntimePortalProtocol.runtimeManifestAttestationRecord("com.example.A", "com.example.B", fp)
        assertTrue(record.contains("runtime-portal-v1"))
        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalProtocol.runtimeManifestAttestationRecord("com.example.A", "com.example.A", fp)
        }
        assertThrows(IllegalArgumentException::class.java) {
            RuntimePortalProtocol.validateSchemaFingerprint("invalid")
        }
        val runtimeJar = writeJar(tempDir.resolve("rt.jar"), emptyMap())
        val gen = PortalWorkerGeneration.captureRuntime(runtimeJar.toString(), "com.example.A", "com.example.B", fp, listOf(jar))
        assertEquals(64, gen.inputs.length)
        assertEquals(64, gen.manifests.length)

        // PortalIsolateConfig & PortalBrokerPolicy & PortalWorkerModulePath
        val cfg = PortalIsolateConfig(workerClasspath = listOf(jar), limits = PortalRuntimeLimits(workers = 1), workerProfile = PortalWorkerProfile())
        assertEquals(listOf(jar), cfg.workerClasspath)
        assertThrows(IllegalArgumentException::class.java) {
            PortalIsolateConfig(launchProfile = PortalLaunchProfile.inheritedEnvironment())
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalIsolateConfig(grantRoots = PortalGrantRoots.scoped(emptyList(), emptyList()))
        }
        val rawSpec = RawPortalLaunchSpec("com.example.Handler", listOf(jar))
        val rtSpec = RuntimePortalLaunchSpec("com.example.A", "com.example.B", fp, listOf(jar))
        assertTrue(PortalWorkerModulePath.launchModeArgs(rawSpec, null).contains("--raw-handler"))
        assertTrue(PortalWorkerModulePath.launchModeArgs(null, rtSpec).contains("--runtime-contract"))
        assertTrue(PortalWorkerModulePath.launchModeArgs(null, null).isEmpty())
        assertThrows(IllegalArgumentException::class.java) {
            PortalBrokerPolicy(rawLaunch = rawSpec, runtimeLaunch = rtSpec).validateLaunchPolicy(false, false, true, false)
        }
        assertThrows(IllegalArgumentException::class.java) {
            PortalBrokerPolicy(runtimeLaunch = rtSpec).validateLaunchPolicy(false, false, true, false)
        }
    }

    @Test
    fun `compiles @PortalHandle schemas with zero-diff stateless fingerprint, scoped handleMethodId, and fail-closed rejections`(
        @TempDir tempDir: Path,
    ) {
        val jar = compileJar(tempDir, "handles.jar", handleSchemaSources())
        URLClassLoader(arrayOf(jar.toUri().toURL()), RuntimePortalSchemaAndClassfileTest::class.java.classLoader).use { loader ->
            // Zero-diff fingerprint invariant: non-handle contracts hash identically to legacy 3-arg overload
            val stateless = loader.loadClass("unit.handle.StatelessOnlyService")
            val statelessSchema = RuntimeSchemaCompiler.compile(stateless)
            assertFalse(statelessSchema.hasHandles)
            assertEquals(
                PortalWireSchema.fingerprint(stateless.name, statelessSchema.descriptor.methods, statelessSchema.descriptor.adapterIds),
                statelessSchema.fingerprint,
            )

            // Valid @PortalHandle contract (including orthogonal sibling callback method)
            val svcA = loader.loadClass("unit.handle.ArchiveServiceA")
            val svcB = loader.loadClass("unit.handle.ArchiveServiceB")
            val schemaA = RuntimeSchemaCompiler.compile(svcA)
            val schemaB = RuntimeSchemaCompiler.compile(svcB)
            assertTrue(schemaA.hasHandles)
            assertTrue(schemaA.hasCallbacks)
            assertEquals(1, schemaA.handles.size)
            val handleA = schemaA.handles.single()
            val handleB = schemaB.handles.single()
            assertEquals(listOf("readEntry"), handleA.methods.map { it.method.name })
            assertNotEquals(handleA.handleTypeId, handleB.handleTypeId)
            assertNotEquals(handleA.methods.single().id, handleB.methods.single().id)
            assertTrue(PortalWireSchema.describe(schemaA.descriptor, workerEnabled = true).contains("handle=unit.handle.ArchiveSession"))

            // Synthesize zero-reflection stub constructor and dispatcher without error
            val stubCtor = RuntimeCodecClassGenerator.synthesizeStubConstructor(schemaA)
            val dispatcher = RuntimePortalSynthesizer.synthesizeDispatcher(svcA, schemaA.fingerprint)
            assertTrue(dispatcher.methodIds.contains(handleA.methods.single().id))
            assertTrue(stubCtor.type().parameterCount() == 1)

            // Boundary-valid 64 business methods on @PortalHandle
            val maxMethodsSchema = RuntimeSchemaCompiler.compile(loader.loadClass("unit.handle.MaxMethodsHandleService"))
            val maxHandle = maxMethodsSchema.handles.single()
            assertEquals(64, maxHandle.methods.size)

            // Fail-closed schema rejections
            val rejected =
                listOf(
                    "unit.handle.ArchiveSession", // root annotated @PortalHandle
                    "unit.handle.BadNonCloseableService",
                    "unit.handle.BadZeroMethodHandleService",
                    "unit.handle.BadTooManyMethodsHandleService",
                    "unit.handle.BadParamHandleService",
                    "unit.handle.BadDtoHandleService",
                    "unit.handle.BadNullableHandleService",
                    "unit.handle.BadSubHandleService",
                    "unit.handle.BadHandleMethodCallbackService",
                    "unit.handle.BadOpenMethodCallbackService",
                )
            for (fqcn in rejected) {
                assertThrows(IllegalArgumentException::class.java, {
                    RuntimeSchemaCompiler.compile(loader.loadClass(fqcn))
                }, "expected RuntimeSchemaCompiler to reject $fqcn")
            }
        }
    }

    private fun handleSchemaSources(): Map<String, String> =
        mapOf(
            "org.jspecify.annotations.Nullable" to
                """
                package org.jspecify.annotations;
                import java.lang.annotation.ElementType;
                import java.lang.annotation.Retention;
                import java.lang.annotation.RetentionPolicy;
                import java.lang.annotation.Target;
                @Retention(RetentionPolicy.RUNTIME)
                @Target({ElementType.PARAMETER, ElementType.METHOD, ElementType.FIELD, ElementType.RECORD_COMPONENT, ElementType.TYPE_USE})
                public @interface Nullable {}
                """.trimIndent(),
            "unit.handle.StatelessOnlyService" to "package unit.handle; public interface StatelessOnlyService { String ping(String s); }",
            "unit.handle.PingCallback" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalCallback;
                @PortalCallback
                public interface PingCallback { String onPing(String v); }
                """.trimIndent(),
            "unit.handle.ArchiveSession" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalHandle;
                @PortalHandle
                public interface ArchiveSession extends AutoCloseable {
                    String readEntry(String name);
                    @Override void close();
                }
                """.trimIndent(),
            "unit.handle.ArchiveServiceA" to
                """
                package unit.handle;
                public interface ArchiveServiceA {
                    ArchiveSession open(String path);
                    String ask(String msg, PingCallback cb);
                }
                """.trimIndent(),
            "unit.handle.ArchiveServiceB" to
                """
                package unit.handle;
                public interface ArchiveServiceB { ArchiveSession open(String path); }
                """.trimIndent(),
            "unit.handle.NonCloseableHandle" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalHandle;
                @PortalHandle
                public interface NonCloseableHandle { String read(); }
                """.trimIndent(),
            "unit.handle.BadNonCloseableService" to "package unit.handle; public interface BadNonCloseableService { NonCloseableHandle open(); }",
            "unit.handle.BadParamHandleService" to "package unit.handle; public interface BadParamHandleService { void use(ArchiveSession s); }",
            "unit.handle.HandleHolder" to "package unit.handle; public record HandleHolder(ArchiveSession session) {}",
            "unit.handle.BadDtoHandleService" to "package unit.handle; public interface BadDtoHandleService { HandleHolder open(); }",
            "unit.handle.BadNullableHandleService" to
                """
                package unit.handle;
                import org.jspecify.annotations.Nullable;
                public interface BadNullableHandleService { @Nullable ArchiveSession open(); }
                """.trimIndent(),
            "unit.handle.SubHandle" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalHandle;
                @PortalHandle
                public interface SubHandle extends AutoCloseable {
                    ArchiveSession nested();
                    @Override void close();
                }
                """.trimIndent(),
            "unit.handle.BadSubHandleService" to "package unit.handle; public interface BadSubHandleService { SubHandle open(); }",
            "unit.handle.HandleWithCb" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalHandle;
                @PortalHandle
                public interface HandleWithCb extends AutoCloseable {
                    String work(PingCallback cb);
                    @Override void close();
                }
                """.trimIndent(),
            "unit.handle.BadHandleMethodCallbackService" to "package unit.handle; public interface BadHandleMethodCallbackService { HandleWithCb open(); }",
            "unit.handle.BadOpenMethodCallbackService" to "package unit.handle; public interface BadOpenMethodCallbackService { ArchiveSession open(PingCallback cb); }",
            "unit.handle.ZeroMethodHandle" to
                """
                package unit.handle;
                import dev.mazewall.portal.PortalHandle;
                @PortalHandle
                public interface ZeroMethodHandle extends AutoCloseable {
                    @Override void close();
                }
                """.trimIndent(),
            "unit.handle.BadZeroMethodHandleService" to "package unit.handle; public interface BadZeroMethodHandleService { ZeroMethodHandle open(); }",
            "unit.handle.SixtyFourMethodHandle" to
                buildString {
                    appendLine("package unit.handle;")
                    appendLine("import dev.mazewall.portal.PortalHandle;")
                    appendLine("@PortalHandle public interface SixtyFourMethodHandle extends AutoCloseable {")
                    for (i in 0 until 64) {
                        appendLine("    int m$i();")
                    }
                    appendLine("    @Override void close();")
                    appendLine("}")
                },
            "unit.handle.MaxMethodsHandleService" to "package unit.handle; public interface MaxMethodsHandleService { SixtyFourMethodHandle open(); }",
            "unit.handle.SixtyFiveMethodHandle" to
                buildString {
                    appendLine("package unit.handle;")
                    appendLine("import dev.mazewall.portal.PortalHandle;")
                    appendLine("@PortalHandle public interface SixtyFiveMethodHandle extends AutoCloseable {")
                    for (i in 0 until 65) {
                        appendLine("    int m$i();")
                    }
                    appendLine("    @Override void close();")
                    appendLine("}")
                },
            "unit.handle.BadTooManyMethodsHandleService" to "package unit.handle; public interface BadTooManyMethodsHandleService { SixtyFiveMethodHandle open(); }",
        )

    private class LoopbackWireBroker(
        private val dispatcher: RuntimePortalSynthesizer.SynthesizedDispatcher,
        private val impl: Any,
    ) : PortalWireBroker {
        override fun <T> invokeValidated(
            method: PortalMethod,
            payload: ByteArray,
            vararg granted: Capability.ReadFd,
            decodeReply: (ByteArray) -> T,
        ): T = decodeReply(dispatcher.dispatch(impl, method.wire, payload, granted.toList()))

        override fun <T> invokeEncoded(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: (PortalRequestWriter) -> Unit,
            decodeReply: (ByteArray) -> T,
        ): T {
            val writer = PortalRequestWriter()
            encode(writer)
            return decodeReply(dispatcher.dispatch(impl, method.wire, writer.toByteArray(), granted.toList()))
        }

        override fun <T> invokeReconstructed(
            method: PortalMethod,
            vararg granted: Capability.ReadFd,
            encode: ((PortalRequestWriter) -> Unit)?,
            decodeReply: (ByteArray) -> (() -> T),
        ): T {
            val payload =
                if (encode == null) {
                    ByteArray(0)
                } else {
                    PortalRequestWriter().apply(encode).toByteArray()
                }
            return decodeReply(dispatcher.dispatch(impl, method.wire, payload, granted.toList()))()
        }
    }

    private fun loopbackSources(): Map<String, String> =
        mapOf(
            "org.jspecify.annotations.Nullable" to
                """
                package org.jspecify.annotations;
                import java.lang.annotation.ElementType;
                import java.lang.annotation.Retention;
                import java.lang.annotation.RetentionPolicy;
                import java.lang.annotation.Target;
                @Retention(RetentionPolicy.RUNTIME)
                @Target({ElementType.PARAMETER, ElementType.METHOD, ElementType.FIELD, ElementType.RECORD_COMPONENT, ElementType.TYPE_USE})
                public @interface Nullable {}
                """.trimIndent(),
            "unit.portal.LoopMode" to "package unit.portal; public enum LoopMode { ALPHA, BETA }",
            "unit.portal.Detail" to "package unit.portal; public record Detail(String label, int value) {}",
            "unit.portal.PublicPojo" to
                """
                package unit.portal;
                public class PublicPojo {
                    public final String name;
                    private final int count;
                    private final boolean active;
                    public PublicPojo(String name, int count, boolean active) {
                        this.name = name;
                        this.count = count;
                        this.active = active;
                    }
                    public int getCount() { return count; }
                    public boolean isActive() { return active; }
                }
                """.trimIndent(),
            "unit.portal.AllKindsService" to
                """
                package unit.portal;
                import dev.mazewall.portal.PortalInputSnapshotAdapter;
                import java.io.InputStream;
                import java.math.BigDecimal;
                import java.time.Instant;
                import java.util.List;
                import java.util.Map;
                import java.util.UUID;
                import org.jspecify.annotations.Nullable;
                public interface AllKindsService {
                    void ping();
                    Detail echoAll(
                        boolean b, byte by, short s, int i, long l, float f, double d, char c,
                        String str, byte[] bytes, UUID id, Instant at, BigDecimal amount,
                        LoopMode mode, Detail detail, PublicPojo pojo,
                        List<String> items, Map<String, Integer> counts
                    );
                    List<Detail> batchDetails(List<Detail> items);
                    Map<String, Detail> mapDetails(Map<String, Detail> items);
                    @Nullable Detail maybeDetail(@Nullable String key);
                    @Nullable String maybeString(@Nullable String key);
                    byte[] readSnapshot(@PortalInputSnapshotAdapter(maximumBytes = 16) InputStream stream);
                }
                """.trimIndent(),
            "unit.portal.AllKindsServiceImpl" to
                """
                package unit.portal;
                import java.io.IOException;
                import java.io.InputStream;
                import java.math.BigDecimal;
                import java.time.Instant;
                import java.util.List;
                import java.util.Map;
                import java.util.UUID;
                public class AllKindsServiceImpl implements AllKindsService {
                    @Override public void ping() {}
                    @Override public Detail echoAll(
                        boolean b, byte by, short s, int i, long l, float f, double d, char c,
                        String str, byte[] bytes, UUID id, Instant at, BigDecimal amount,
                        LoopMode mode, Detail detail, PublicPojo pojo,
                        List<String> items, Map<String, Integer> counts
                    ) { return detail; }
                    @Override public List<Detail> batchDetails(List<Detail> items) { return items; }
                    @Override public Map<String, Detail> mapDetails(Map<String, Detail> items) { return items; }
                    @Override public Detail maybeDetail(String key) { return key == null ? null : new Detail("label", 9); }
                    @Override public String maybeString(String key) { return key; }
                    @Override public byte[] readSnapshot(InputStream stream) {
                        try { return stream.readAllBytes(); } catch (IOException e) { throw new RuntimeException(e); }
                    }
                }
                """.trimIndent(),
        )

    private fun validationSources(): Map<String, String> =
        mapOf(
            "org.jspecify.annotations.Nullable" to
                """
                package org.jspecify.annotations;
                import java.lang.annotation.ElementType;
                import java.lang.annotation.Retention;
                import java.lang.annotation.RetentionPolicy;
                import java.lang.annotation.Target;
                @Retention(RetentionPolicy.RUNTIME)
                @Target({ElementType.PARAMETER, ElementType.METHOD, ElementType.FIELD, ElementType.RECORD_COMPONENT, ElementType.TYPE_USE})
                public @interface Nullable {}
                """.trimIndent(),
            "unit.val.Outer" to
                """
                package unit.val;
                public class Outer {
                    public static class Inner {}
                    public class NonStatic { public final String x; public NonStatic(String x) { this.x = x; } }
                }
                """.trimIndent(),
            "unit.val.BaseService" to
                """
                package unit.val;
                public interface BaseService<T> {
                    T echo(T value);
                }
                """.trimIndent(),
            "unit.val.SubService" to
                """
                package unit.val;
                public interface SubService extends BaseService<String> {}
                """.trimIndent(),
            "unit.val.NullableRecord" to
                """
                package unit.val;
                import org.jspecify.annotations.Nullable;
                public record NullableRecord(@Nullable String name) {}
                """.trimIndent(),
            "unit.val.NullablePojo" to
                """
                package unit.val;
                import org.jspecify.annotations.Nullable;
                public class NullablePojo {
                    @Nullable public final String name;
                    public NullablePojo(@Nullable String name) { this.name = name; }
                }
                """.trimIndent(),
            "unit.val.RecursiveNode" to
                """
                package unit.val;
                public record RecursiveNode(RecursiveNode next) {}
                """.trimIndent(),
            "unit.val.EmptyRecord" to "package unit.val; public record EmptyRecord() {}",
            "unit.val.BadPojo" to "package unit.val; public class BadPojo { public BadPojo() {} }",
            "unit.val.AbstractDto" to "package unit.val; public abstract class AbstractDto {}",
            "unit.val.EmptyInterface" to "package unit.val; public interface EmptyInterface {}",
            "unit.val.NonPublicInterface" to "package unit.val; interface NonPublicInterface { void run(); }",
            "unit.val.WildcardService" to "package unit.val; import java.util.List; public interface WildcardService { int f(List<?> xs); }",
        )

    private fun compileJar(
        tempDir: Path,
        jarName: String,
        sources: Map<String, String>,
    ): Path {
        val work = Files.createTempDirectory(tempDir, "unit-portal-")
        val srcDir = Files.createDirectory(work.resolve("src"))
        val outDir = Files.createDirectory(work.resolve("out"))
        val files =
            sources.map { (fqcn, code) ->
                val file = srcDir.resolve(fqcn.replace('.', '/') + ".java")
                Files.createDirectories(file.parent)
                Files.writeString(file, code)
            }
        val compiler = requireNotNull(ToolProvider.getSystemJavaCompiler())
        compiler.getStandardFileManager(null, null, null).use { fm ->
            val ok =
                compiler
                    .getTask(
                        null,
                        fm,
                        null,
                        listOf("-d", outDir.toString(), "-parameters", "-classpath", System.getProperty("java.class.path")),
                        null,
                        fm.getJavaFileObjectsFromPaths(files),
                    ).call()
            assertTrue(ok, "javac failed for $jarName")
        }
        val entries = LinkedHashMap<String, ByteArray>()
        Files.walk(outDir).use { stream ->
            stream.filter { Files.isRegularFile(it) }.forEach { file ->
                entries[outDir.relativize(file).toString().replace(java.io.File.separatorChar, '/')] = Files.readAllBytes(file)
            }
        }
        return writeJar(tempDir.resolve(jarName), entries)
    }

    private fun writeJar(
        path: Path,
        entries: Map<String, ByteArray>,
    ): Path {
        JarOutputStream(Files.newOutputStream(path)).use { out ->
            for ((name, bytes) in entries) {
                out.putNextEntry(JarEntry(name))
                out.write(bytes)
                out.closeEntry()
            }
        }
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-r--r--"))
        return path
    }
}
