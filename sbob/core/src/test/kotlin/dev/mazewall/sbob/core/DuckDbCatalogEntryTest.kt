package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.LibraryCapabilityResolver
import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DuckDbCatalogEntryTest {
    @Test
    fun `builtin DuckDB JDBC catalog entry resolves with fail-closed native and filesystem capabilities`() {
        val entry = LibraryCapabilityResolver.loadBuiltinCatalog().firstOrNull { it.id == "builtin:org.duckdb:duckdb_jdbc" }
        assertNotNull(entry, "Expected builtin:org.duckdb:duckdb_jdbc in library-capability-catalog.json")
        assertEquals("org.duckdb:duckdb_jdbc", entry!!.module)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in entry.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in entry.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in entry.ceilingEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in entry.ceilingEffects)
        assertTrue(entry.rationale.contains("ACC_NATIVE"), entry.rationale)
    }
}
