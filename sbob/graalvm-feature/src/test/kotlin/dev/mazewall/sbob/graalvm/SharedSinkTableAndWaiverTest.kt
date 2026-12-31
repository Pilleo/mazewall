package dev.mazewall.sbob.graalvm

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import dev.mazewall.sbob.schema.EscapeKind
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.DirectMethodHandleDesc
import java.lang.constant.MethodHandleDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.time.LocalDate

/** Path B consumes the same sink table as Path A and resolves wildcard JNI waivers like Path A. */
class SharedSinkTableAndWaiverTest {
    @Test
    fun `Path B loads every EXACT row of the shared sink catalog resource`() {
        val text =
            checkNotNull(ClasspathUniverse::class.java.getResourceAsStream("/dev/mazewall/sbob/core/jdk-sink-catalog.tsv"))
                .use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
        val exactRows = text.lines().count { it.startsWith("EXACT\t") }
        assertTrue(exactRows > MIN_EXACT_ROWS)
        assertEquals(exactRows, GraalBytecodeSinkLookup.exactSinkCount)
        assertTrue(
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in
                GraalBytecodeSinkLookup.effectsForExactSignature("java/io/FileWriter#<init>(Ljava/lang/String;)V"),
        )
        assertTrue(GraalBytecodeSinkLookup.isRandomAccessFileModeSink("java/io/RandomAccessFile#<init>(Ljava/lang/String;Ljava/lang/String;)V"))
        assertFalse(GraalBytecodeSinkLookup.isRandomAccessFileModeSink("java/io/FileWriter#<init>(Ljava/lang/String;)V"))
    }

    @Test
    fun `native method is covered by the most specific matching JNI waiver`() {
        val sig = MethodSignature("org/duckdb/DuckDBNative", "open", "()V")
        val prefix = jni("W-PREFIX", "org/duckdb/" + "**", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
        val exact = jni("W-EXACT", sig.toString(), JvmEffect.JVM_EFFECT_FS_READ)

        val viaPrefix = inspect(sig, prefix)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), viaPrefix)

        val viaExact = inspect(sig, prefix, exact)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_FS_READ), viaExact)

        val ex = assertThrows(SbobFailureException::class.java) {
            inspect(MethodSignature("org/duckdb2/Native", "open", "()V"), prefix)
        }
        assertEquals(ExitCode.ERR_UNMODELED_NATIVE_METHOD, ex.exitCode)
    }

    @Test
    fun `Path B does not leak StandardOpenOption READ into a subsequent dynamic FileChannel open`() {
        val owner = "com/acme/graal/ChannelLeakFixture"
        val classBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withMethodBody("openBoth", MethodTypeDesc.ofDescriptor("()V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.aconst_null()
                    code.iconst_1()
                    code.anewarray(ClassDesc.ofInternalName("java/nio/file/OpenOption"))
                    code.dup()
                    code.iconst_0()
                    code.getstatic(
                        ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                        "READ",
                        ClassDesc.ofInternalName("java/nio/file/StandardOpenOption"),
                    )
                    code.aastore()
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                        "open",
                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
                    )
                    code.astore(0)
                    code.aconst_null()
                    code.aconst_null()
                    code.invokestatic(
                        ClassDesc.ofInternalName("java/nio/channels/FileChannel"),
                        "open",
                        MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;"),
                    )
                    code.pop()
                    code.return_()
                }
            }
        val universe = singleClassUniverse(owner, classBytes)
        val effects =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(owner, "openBoth", "()V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = universe,
                waivers = SbobWaivers(),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in effects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects)
    }

    @Test
    fun `covers all six builtin JNI models and CleanerJava24Linker builtin FFI allowlist`() {
        val nettyUnix = inspect(MethodSignature("io/netty/channel/unix/Socket", "connect", "()I"))
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in nettyUnix)
        assertTrue(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET in nettyUnix)

        val nettyQuic = inspect(MethodSignature("io/netty/handler/codec/quic/Quiche", "init", "()V"))
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in nettyQuic)
        assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM in nettyQuic)

        val macosDns = inspect(MethodSignature("io/netty/resolver/dns/macos/MacOSDnsServerAddressStreamProvider", "resolvers", "()V"))
        assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM in macosDns)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in macosDns)

        val tomcatApr = inspect(MethodSignature("org/apache/tomcat/jni/Library", "initialize", "()Z"))
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in tomcatApr)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in tomcatApr)

        val cleanerOwner = "io/netty/util/internal/CleanerJava24Linker\$Holder"
        val cleanerBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(cleanerOwner)) { cb ->
                cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC) { code ->
                    code.aconst_null()
                    code.aconst_null()
                    code.iconst_0()
                    code.anewarray(ClassDesc.ofInternalName("java/lang/foreign/Linker\$Option"))
                    code.invokeinterface(
                        ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                        "downcallHandle",
                        MethodTypeDesc.ofDescriptor(
                            "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                        ),
                    )
                    code.pop()
                    code.return_()
                }
            }
        val cleanerFx =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(cleanerOwner, "<clinit>", "()V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = librarySingleClassUniverse(cleanerOwner, cleanerBytes, "netty-common-4.2.0.jar"),
                waivers = SbobWaivers(),
            )
        assertTrue(cleanerFx.isEmpty(), "Expected CleanerJava24Linker builtin FFI to require no waiver and emit no effects, got $cleanerFx")
    }

    @Test
    fun `jump target prevents RandomAccessFile mode r from leaking across conditional branch`() {
        val owner = "com/acme/graal/BranchRafFixture"
        val classBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(owner)) { cb ->
                cb.withMethodBody("openCond", MethodTypeDesc.ofDescriptor("(Z)V"), ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    val useRead = code.newLabel()
                    val merge = code.newLabel()
                    code.new_(ClassDesc.ofInternalName("java/io/RandomAccessFile"))
                    code.dup()
                    code.ldc(code.constantPool().stringEntry("/tmp/data.bin"))
                    code.iload(0)
                    code.ifeq(useRead)
                    code.ldc(code.constantPool().stringEntry("rw"))
                    code.goto_(merge)
                    code.labelBinding(useRead)
                    code.ldc(code.constantPool().stringEntry("r"))
                    code.labelBinding(merge)
                    code.invokespecial(
                        ClassDesc.ofInternalName("java/io/RandomAccessFile"),
                        "<init>",
                        MethodTypeDesc.ofDescriptor("(Ljava/lang/String;Ljava/lang/String;)V"),
                    )
                    code.pop()
                    code.return_()
                }
            }
        val effects =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(owner, "openCond", "(Z)V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = singleClassUniverse(owner, classBytes),
                waivers = SbobWaivers(),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in effects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects)
    }

    @Test
    fun `resolves inherited JDK supertype sinks and DirectMethodHandleDesc invokedynamic sinks`() {
        val sslEffects =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature("javax/net/ssl/SSLSocketFactory", "createSocket", "(Ljava/lang/String;I)Ljava/net/Socket;"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = null,
                waivers = SbobWaivers(),
            )
        assertTrue(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in sslEffects,
            "Expected SSLSocketFactory#createSocket to inherit NET_CONNECT_TCP from SocketFactory, got $sslEffects",
        )

        val mhOwner = "com/acme/graal/MethodHandleSinkFixture"
        val filesReadHandle =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.STATIC,
                ClassDesc.ofInternalName("java/nio/file/Files"),
                "readString",
                MethodTypeDesc.ofDescriptor("(Ljava/nio/file/Path;)Ljava/lang/String;"),
            )
        val mhBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(mhOwner)) { cb ->
                cb.withMethodBody("viaConstant", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.ldc(filesReadHandle)
                    code.pop()
                    code.return_()
                }
            }
        val mhEffects =
            GraalBytecodeSinkLookup.inspectInvokedMethod(
                sig = MethodSignature(mhOwner, "viaConstant", "()V"),
                isNative = false,
                classModelCache = mutableMapOf(),
                universe = singleClassUniverse(mhOwner, mhBytes),
                waivers = SbobWaivers(),
            )
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in mhEffects, "Expected FS_READ from DirectMethodHandleDesc, got $mhEffects")

        val ffiOwner = "com/acme/graal/MethodHandleFfiFixture"
        val linkerHandle =
            MethodHandleDesc.ofMethod(
                DirectMethodHandleDesc.Kind.INTERFACE_VIRTUAL,
                ClassDesc.ofInternalName("java/lang/foreign/Linker"),
                "downcallHandle",
                MethodTypeDesc.ofDescriptor(
                    "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
                ),
            )
        val ffiBytes =
            ClassFile.of().build(ClassDesc.ofInternalName(ffiOwner)) { cb ->
                cb.withMethodBody("viaRef", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC or ClassFile.ACC_STATIC) { code ->
                    code.ldc(linkerHandle)
                    code.pop()
                    code.return_()
                }
            }
        val ex =
            assertThrows(SbobFailureException::class.java) {
                GraalBytecodeSinkLookup.inspectInvokedMethod(
                    sig = MethodSignature(ffiOwner, "viaRef", "()V"),
                    isNative = false,
                    classModelCache = mutableMapOf(),
                    universe = singleClassUniverse(ffiOwner, ffiBytes),
                    waivers = SbobWaivers(),
                )
            }
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE, ex.exitCode)
    }

    @Test
    fun `fromUniverseData rejects expired waivers and records only actually applied waivers and phase0 pre-init classes`() {
        val expiredSig = MethodSignature("org/duckdb/DuckDBNative", "open", "()V")
        val expired =
            SbobWaivers.WaiverEntry(
                id = "W-EXPIRED",
                caller = expiredSig.toString(),
                escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                justification = "Expired waiver test",
                expiresOnUtc = LocalDate.now().minusDays(2).toString(),
            )
        val expEx =
            assertThrows(SbobFailureException::class.java) {
                PointsToUniverseExtractor.fromUniverseData(
                    PointsToUniverseData(
                        instantiatedTypes = emptySet(),
                        reachableClasses = emptySet(),
                        invokedMethods = listOf(PointsToMethodNode(expiredSig, isNative = true)),
                    ),
                    waivers = SbobWaivers(waivers = listOf(expired)),
                )
            }
        assertEquals(ExitCode.ERR_EXPIRED_WAIVER, expEx.exitCode)

        val used =
            SbobWaivers.WaiverEntry(
                id = "W-DUCKDB",
                caller = "org/duckdb/" + "**",
                escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                justification = "Used wildcard waiver",
                phase0PreInitClass = "org/duckdb/DuckDBDriver",
            )
        val unused =
            SbobWaivers.WaiverEntry(
                id = "W-UNUSED",
                caller = "org/rocksdb/" + "**",
                escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
                declaredEffects = setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                justification = "Unused waiver",
            )
        val snapshot =
            PointsToUniverseExtractor.fromUniverseData(
                PointsToUniverseData(
                    instantiatedTypes = setOf("io/netty/util/NetUtil", "org/duckdb/DuckDBNative"),
                    reachableClasses = setOf("io/netty/util/NetUtil", "org/duckdb/DuckDBNative"),
                    invokedMethods = listOf(PointsToMethodNode(expiredSig, isNative = true)),
                ),
                waivers = SbobWaivers(waivers = listOf(used, unused)),
            )
        assertEquals(listOf("W-DUCKDB"), snapshot.appliedWaivers.map { it.id })
        assertEquals(listOf(expiredSig.toString()), snapshot.appliedWaivers.single().coveredMethods)
        assertTrue("io/netty/util/NetUtil" in snapshot.phase0PreInitClasses)
        assertTrue("org/duckdb/DuckDBDriver" in snapshot.phase0PreInitClasses)
    }

    private fun singleClassUniverse(
        internalName: String,
        bytes: ByteArray,
    ): ClasspathUniverse =
        object : ClasspathUniverse {
            override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
            override val jarName: String = "fixture.jar"
            override val unsealedArchiveSha256: String = "0".repeat(64)
            override val canonicalContentSha256: String = "0".repeat(64)
            override val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR
            override val mainAttributes: Map<String, String> = emptyMap()
            override val allClassNames: Set<String> = setOf(internalName)
            override val appClassNames: Set<String> = setOf(internalName)
            override val libraryClassNames: Set<String> = emptySet()
            override val loaderClassNames: Set<String> = emptySet()
            override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = emptyList()
            override val isSignedOuterJar: Boolean = false

            override fun findClassBytes(internalName: String): ByteArray? = if (internalName in appClassNames) bytes else null

            override fun readResource(path: String): ByteArray? = null

            override fun readAllResources(path: String): List<ByteArray> = emptyList()

            override fun listResources(prefix: String): List<String> = emptyList()

            override fun validateHygiene() {}
        }

    private fun librarySingleClassUniverse(
        internalName: String,
        bytes: ByteArray,
        jarFileName: String,
    ): ClasspathUniverse =
        object : ClasspathUniverse {
            override val runtimeKind: RuntimeKind = RuntimeKind.HOTSPOT_AOT
            override val jarName: String = jarFileName
            override val unsealedArchiveSha256: String = "0".repeat(64)
            override val canonicalContentSha256: String = "0".repeat(64)
            override val packagingLayout: PackagingLayout = PackagingLayout.FAT_JAR
            override val mainAttributes: Map<String, String> = emptyMap()
            override val allClassNames: Set<String> = setOf(internalName)
            override val appClassNames: Set<String> = emptySet()
            override val libraryClassNames: Set<String> = setOf(internalName)
            override val loaderClassNames: Set<String> = emptySet()
            override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = emptyList()
            override val isSignedOuterJar: Boolean = false

            override fun findClassBytes(internalName: String): ByteArray? = if (internalName in libraryClassNames) bytes else null

            override fun readResource(path: String): ByteArray? = null

            override fun readAllResources(path: String): List<ByteArray> = emptyList()

            override fun listResources(prefix: String): List<String> = emptyList()

            override fun findDefiningLibraryJar(internalName: String): String? = if (internalName in libraryClassNames) jarFileName else null

            override fun validateHygiene() {}
        }

    private fun inspect(
        sig: MethodSignature,
        vararg entries: SbobWaivers.WaiverEntry,
    ): Set<JvmEffect> =
        GraalBytecodeSinkLookup.inspectInvokedMethod(
            sig = sig,
            isNative = true,
            classModelCache = mutableMapOf(),
            universe = null,
            waivers = SbobWaivers(waivers = entries.toList()),
        )

    private fun jni(
        id: String,
        caller: String,
        effect: JvmEffect,
    ) = SbobWaivers.WaiverEntry(
        id = id,
        caller = caller,
        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
        declaredEffects = setOf(effect),
        justification = "Audited embedded database JNI driver",
    )

    private companion object {
        const val MIN_EXACT_ROWS = 100
    }
}
