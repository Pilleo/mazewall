package io.mazewall.enforcer.internal.artifact

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.CoverageFacet
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class StrictArtifactJsonTest {
    @Test
    fun `round trips canonical strings numbers booleans null nested structures and RFC whitespace`() {
        val obj = buildArtifactJsonObject {
            put("text", "a\"b\\c/d\be\u000Cf\ng\rh\ti\u0007k\u000bl\u001fm\u007fn-π-😀")
            put("zero", 0)
            put("pos", Int.MAX_VALUE)
            put("neg", Int.MIN_VALUE)
            put("flagTrue", true)
            put("flagFalse", false)
            put("nothing", ArtifactJson.Null)
            put(
                "nested",
                ArtifactJson.Arr(
                    listOf(
                        buildArtifactJsonObject { put("k", "v") },
                        ArtifactJson.Arr(emptyList()),
                    ),
                ),
            )
        }
        val canonical = obj.toJson()
        assertTrue(canonical.contains("""\u0007"""))
        assertTrue(canonical.contains("""\u000b"""))
        assertTrue(canonical.contains("""\u001f"""))
        assertTrue(canonical.contains("""\b"""))
        assertTrue(canonical.contains("""\f"""))
        assertTrue(canonical.contains("""\n"""))
        assertTrue(canonical.contains("""\r"""))
        assertTrue(canonical.contains("""\t"""))
        assertTrue(canonical.contains("c/d"))
        assertTrue(canonical.contains("😀"))

        val parsed = StrictArtifactJson.parse(canonical)
        assertEquals(obj, parsed)
        assertEquals(canonical, parsed.toJson())

        val formatted = " \t\r\n{\n  \"a\" : 1 ,\r\n  \"b\" : [ true , false , null ]\t}\r\n "
        assertEquals("""{"a":1,"b":[true,false,null]}""", StrictArtifactJson.parse(formatted).toJson())
    }

    @Test
    fun `canonical policy and operation document emit exact byte-stable JSON and sha256`() {
        val policy = CanonicalPolicyArtifact.worker(
            RuntimeProfile.HOTSPOT_JIT,
            WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build(),
        )
        val expectedPolicyJson =
            """{"formatVersion":1,"scope":"WORKER","runtime":"HOTSPOT_JIT","defaultAction":{"kind":"ALLOW"},"syscalls":[],"arguments":{"executableMappings":true,"nonThreadClone":false,"unsafePrctl":false,"cetLock":false},"filesystem":{"kind":"UNRESTRICTED","read":[],"write":[]},"diagnostics":{"phrases":[],"regexes":[]}}"""
        assertEquals(expectedPolicyJson, policy.toJson())

        val binding = OperationBinding("op", OperationAdapter.CALLABLE, "a".repeat(64), "gen-1", mapOf("entryPoint" to "m()"))
        val doc = OperationPolicyDocument(binding, policy, setOf(CoverageFacet.FILE_PATHS), mapOf(CoverageFacet.FILE_PATHS to "reviewed"))
        val expectedDocJson =
            """{"formatVersion":1,"binding":{"operationId":"op","adapter":"CALLABLE","implementationSha256":"${"a".repeat(64)}","resourceGeneration":"gen-1","identity":{"entryPoint":"m()"}},"policy":$expectedPolicyJson,"missingCoverage":["FILE_PATHS"],"reviewedExceptions":{"FILE_PATHS":"reviewed"}}"""
        assertEquals(expectedDocJson, doc.toJson())
        assertEquals(doc.sha256(), OperationPolicyDocument.fromJson(doc.toJson()).sha256())
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "",
            "   ",
            "[]",
            "\"str\"",
            "1",
            "true",
            "null",
            """{"a":1,"a":2}""",
            """{"nested":{"x":1,"x":1}}""",
            """{"a":"\/"}""",
            """{"a":"\u0061"}""",
            """{"a":"\u0000"}""",
            """{"a":"\u000a"}""",
            """{"a":"\u000B"}""",
            """{"a":"\x"}""",
            """{"a":"\u12"}""",
            "{\"a\":\"\u0000\"}",
            "{\"a\":\"\n\"}",
            "{\"a\":\"\uD800\"}",
            "{\"a\":\"\uDC00\"}",
            """{"a":-0}""",
            """{"a":01}""",
            """{"a":+1}""",
            """{"a":1.0}""",
            """{"a":1e0}""",
            """{"a":2147483648}""",
            """{"a":-2147483649}""",
            """{"a":1,}""",
            """{"a":[1,]}""",
            """{"a":1} trailing""",
            "\u00A0{\"a\":1}",
            """{1:2}""",
            """{"a":1""",
            """{"a":[1}""",
        ],
    )
    fun `rejects noncanonical malformed and ambiguous artifact JSON`(input: String) {
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(input) }
    }

    @Test
    fun `rejects unpaired surrogates when encoding`() {
        assertFailsWith<IllegalArgumentException> { buildArtifactJsonObject { put("bad", "\uD800") }.toJson() }
        assertFailsWith<IllegalArgumentException> { buildArtifactJsonObject { put("bad", "\uDC00") }.toJson() }
    }

    @Test
    fun `rejects excessive nesting depth without stack overflow`() {
        val deepObjects = "{\"a\":".repeat(40) + "1" + "}".repeat(40)
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(deepObjects) }

        val deepArrays = "{\"a\":" + "[".repeat(40) + "]".repeat(40) + "}"
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(deepArrays) }
    }

    @Test
    fun `enforces document string node digit caps and immutable Obj map`() {
        val mutable = linkedMapOf<String, ArtifactJson>("a" to ArtifactJson.Num(1))
        val obj = ArtifactJson.Obj(mutable)
        mutable["b"] = ArtifactJson.Num(2)
        assertEquals(setOf("a"), obj.keys)

        val longStr = """{"k":"${"x".repeat(16_385)}"}"""
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(longStr) }

        val longInt = """{"k":${"9".repeat(12)}}"""
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(longInt) }

        val longDoc = " ".repeat(2_097_153) + "{}"
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(longDoc) }

        val tooManyNodes = """{"k":[""" + "0,".repeat(32_768) + "0]}"
        assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse(tooManyNodes) }

        val dupKey = "d".repeat(200)
        val dupError = assertFailsWith<IllegalArgumentException> { StrictArtifactJson.parse("""{"$dupKey":1,"$dupKey":2}""") }
        assertTrue(dupError.message.orEmpty().length < 150)
    }
}
