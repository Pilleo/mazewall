package dev.mazewall.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.mazewall.enforcer.api.CanonicalPolicyArtifact
import dev.mazewall.enforcer.internal.artifact.StrictArtifactJson
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals

class StrictArtifactJsonFuzzTest {
    @FuzzTest(maxDuration = "5s")
    fun fuzzStrictArtifactJsonParseAndRoundTrip(data: ByteArray) {
        val input = data.toString(Charsets.UTF_8)
        val parsed =
            try {
                StrictArtifactJson.parse(input)
            } catch (_: IllegalArgumentException) {
                return
            }
        val reencoded = parsed.toJson()
        assertEquals(parsed, StrictArtifactJson.parse(reencoded))
    }

    @FuzzTest(maxDuration = "5s")
    fun fuzzCanonicalPolicyArtifactDecode(data: ByteArray) {
        val input = data.toString(Charsets.UTF_8)
        try {
            val decoded = CanonicalPolicyArtifact.fromJson(input)
            assertEquals(decoded.toJson(), CanonicalPolicyArtifact.fromJson(decoded.toJson()).toJson())
        } catch (_: IllegalArgumentException) {
            // Expected fail-closed rejection for malformed or noncanonical policy artifacts.
        }
    }

    @Test
    fun `regression seeds reject deep nesting duplicate keys surrogates and noncanonical escapes`() {
        val valid =
            """{"formatVersion":1,"scope":"WORKER","runtime":"HOTSPOT_JIT","defaultAction":{"kind":"ALLOW"},"syscalls":[],"arguments":{"executableMappings":true,"nonThreadClone":false,"unsafePrctl":false,"cetLock":false},"filesystem":{"kind":"UNRESTRICTED","read":[],"write":[]},"diagnostics":{"phrases":[],"regexes":[]}}"""
        assertEquals(valid, CanonicalPolicyArtifact.fromJson(valid).toJson())

        assertThrows<IllegalArgumentException> { StrictArtifactJson.parse("{\"a\":".repeat(64) + "1" + "}".repeat(64)) }
        assertThrows<IllegalArgumentException> { StrictArtifactJson.parse("""{"k":1,"k":2}""") }
        assertThrows<IllegalArgumentException> { StrictArtifactJson.parse("{\"s\":\"\uD800\"}") }
        assertThrows<IllegalArgumentException> { StrictArtifactJson.parse("""{"s":"\/"}""") }
    }
}
