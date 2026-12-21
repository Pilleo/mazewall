package io.mazewall.sbob.schema

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class WaiverPatternTest {
    private fun jni(
        caller: String,
        id: String = "W-JNI",
        justification: String = "audited vendor JNI driver",
        declared: Set<JvmEffect> = setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        steady: Set<JvmEffect>? = null,
        preInit: String? = null,
    ) = SbobWaivers.WaiverEntry(
        id = id,
        caller = caller,
        escapeKind = EscapeKind.JNI_NATIVE_SUMMARY,
        declaredEffects = declared,
        justification = justification,
        steadyStateEffects = steady,
        phase0PreInitClass = preInit,
    )

    private fun assertInvalid(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java) { block() }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    @Test
    fun `exact class-wide and package-prefix callers match and near-miss packages do not`() {
        val sig = "org/duckdb/DuckDBNative#duckdb_jdbc_open([BZ)Ljava/nio/ByteBuffer;"
        assertTrue(jni(sig).matchesCaller(sig))
        assertFalse(jni(sig).isWildcard)
        assertTrue(jni("org/duckdb/DuckDBNative#*").matchesCaller(sig))
        assertTrue(jni("org/duckdb/" + "**").matchesCaller(sig))
        assertTrue(jni("org/duckdb/" + "**").isWildcard)

        assertFalse(jni("org/duck/" + "**").matchesCaller(sig))
        assertFalse(jni("org/duckdb/" + "**").matchesCaller("org/duckdb2/X#y()V"))
        assertFalse(jni("org/duckdb/DuckDB#*").matchesCaller(sig))
        assertFalse(jni("org/duckdb/DuckDBNative#*").matchesCaller("org/duckdb/DuckDBNativeX#y()V"))
    }

    @Test
    fun `wildcard guardrails reject unsafe or ambiguous patterns`() {
        assertInvalid { jni("org/duckdb/" + "**", justification = "  ") }
        assertInvalid { jni("org/" + "**") }
        assertInvalid { jni("/" + "**") }
        assertInvalid { jni("org//" + "**") }
        assertInvalid { jni("org/*/" + "**") }
        assertInvalid { jni("Native#*") }
        assertInvalid { jni("org/a/B#c#*") }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-FFI",
                caller = "org/duckdb/" + "**",
                escapeKind = EscapeKind.FFI_DOWNCALL,
                justification = "not allowed",
            )
        }
    }

    @Test
    fun `steady state effects must be a subset of declared effects`() {
        assertInvalid { jni("org/duckdb/" + "**", steady = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)) }
        val ok = jni("org/duckdb/" + "**", steady = emptySet())
        assertEquals(emptySet<JvmEffect>(), ok.steadyStateEffects)
    }

    @Test
    fun `new waiver fields round trip through yaml and old yaml without them still parses`() {
        val waivers =
            SbobWaivers(
                waivers =
                    listOf(
                        jni(
                            "org/sqlite/" + "**",
                            steady = setOf(JvmEffect.JVM_EFFECT_FS_READ),
                            preInit = "org/sqlite/core/NativeDB",
                        ),
                        jni("org/rocksdb/RocksDB#*", id = "W-ROCKSDB", steady = emptySet()),
                    ),
            )
        val yaml = waivers.toYaml()
        assertTrue(yaml.contains("steadyStateEffects"))
        assertTrue(yaml.contains("phase0PreInitClass"))
        val parsed = SbobWaivers.fromYaml(yaml)
        assertEquals(waivers, parsed)
        assertEquals(emptySet<JvmEffect>(), parsed.waivers[1].steadyStateEffects)

        val legacy =
            """
            schemaVersion: "1.5.4"
            waivers:
              - id: W-OLD
                caller: com/acme/Native#run()V
                escapeKind: JNI_NATIVE_SUMMARY
                declaredEffects: [JVM_EFFECT_FS_READ]
                justification: legacy
            """.trimIndent()
        val old = SbobWaivers.fromYaml(legacy).waivers.single()
        assertNull(old.steadyStateEffects)
        assertNull(old.phase0PreInitClass)
        assertFalse(SbobWaivers(waivers = listOf(old)).toYaml().contains("steadyStateEffects"))
    }

    @Test
    fun `audit digest is canonical and changes with the phase split`() {
        val a = jni("org/duckdb/" + "**")
        assertEquals(a.auditDigest(), a.copy().auditDigest())
        assertTrue(Sha256.isValidHex(a.auditDigest()))
        assertNotEquals(a.auditDigest(), a.copy(steadyStateEffects = emptySet()).auditDigest())
    }
}
