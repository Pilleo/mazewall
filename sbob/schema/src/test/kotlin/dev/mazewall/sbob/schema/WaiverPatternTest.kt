package dev.mazewall.sbob.schema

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

    @Test
    fun `scope waivers require exact signature empty allowedTargets no preInit and non-blank justification`() {
        val sig = "com/acme/Svc#run(Ljava/lang/String;)Ljava/lang/String;"
        val validAsync =
            SbobWaivers.WaiverEntry(
                id = "W-ASYNC",
                caller = sig,
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                declaredEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                justification = "approved async handoff",
            )
        val validHandle =
            SbobWaivers.WaiverEntry(
                id = "W-HANDLE",
                caller = sig,
                escapeKind = EscapeKind.SCOPE_LIVE_HANDLE_OR_POOL,
                justification = "approved borrowed stream",
            )
        val roundTripped = SbobWaivers.fromYaml(SbobWaivers(waivers = listOf(validAsync, validHandle)).toYaml())
        assertEquals(listOf(validAsync, validHandle), roundTripped.waivers)
        assertTrue(validAsync.matchesCaller(sig))
        assertFalse(validAsync.matchesCaller("com/acme/Svc#other()V"))

        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-WILD-CLS",
                caller = "com/acme/Svc#*",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "no wildcards",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-WILD-PKG",
                caller = "com/acme/" + "**",
                escapeKind = EscapeKind.SCOPE_LIVE_HANDLE_OR_POOL,
                justification = "no wildcards",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-SHORT",
                caller = "com/acme/Svc#run",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "missing desc",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-NO-HASH",
                caller = "com/acme/Svc.run()V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "missing hash",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-EMPTY-OWNER",
                caller = "#run()V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "empty owner",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-EMPTY-NAME",
                caller = "com/acme/Svc#()V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "empty name",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-EMPTY-RET",
                caller = "com/acme/Svc#run()",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "empty return",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-NO-CLOSE",
                caller = "com/acme/Svc#run(V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "missing close paren",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-STAR",
                caller = "com/acme/Svc#run*(I)V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "wildcard char",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-SPACE",
                caller = "com/acme/Svc#run (I)V",
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "whitespace",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-TARGETS",
                caller = sig,
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                allowedTargets = listOf("com/acme/Other"),
                justification = "targets forbidden",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-PREINIT",
                caller = sig,
                escapeKind = EscapeKind.SCOPE_LIVE_HANDLE_OR_POOL,
                justification = "preinit forbidden",
                phase0PreInitClass = "com/acme/Init",
            )
        }
        assertInvalid {
            SbobWaivers.WaiverEntry(
                id = "W-BAD-BLANK-JUST",
                caller = sig,
                escapeKind = EscapeKind.SCOPE_ASYNC_ESCAPE,
                justification = "   ",
            )
        }
    }
}
