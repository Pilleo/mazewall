package io.mazewall.sbob.graalvm

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.graalvm.internal.GraalBytecodeSinkLookup
import io.mazewall.sbob.schema.EscapeKind
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobWaivers
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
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
