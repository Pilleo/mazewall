package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets

/** Path B consumes the same sink table as Path A and resolves wildcard JNI waivers like Path A. */
class SharedSinkTableAndWaiverTest {
    @Test
    fun `Path B loads every EXACT row of the shared sink catalog resource`() {
        val text =
            checkNotNull(ClasspathUniverse::class.java.getResourceAsStream("/io/mazewall/sbob/core/jdk-sink-catalog.tsv"))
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
