package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.BoundedYamlConfigLoader
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.snakeyaml.engine.v2.api.LoadSettings

class BoundedYamlConfigLoaderTest {
    @Test
    fun `parses BOM multi-doc CoreSchema scalars nulls merges and flattens scalar entries`() {
        val yaml =
            """
            \uFEFFbase: &base
              host: localhost
              empty: ~
              quotedTilde: "~"
              explicitNull: null
              ratio: 1.5
              envRef: ${'$'}{LOG_LEVEL}
              forcedStr: !!str 123
              forcedBool: !!bool true
              forcedInt: !!int 42
              forcedFloat: !!float 2.5
              forcedNull: !!null ""
            extra: &extra
              port: 8080
              host: overridden-by-extra
            mergedSingle:
              <<: *base
              host: winner
            mergedList:
              <<: [*base, *extra]
              items:
                - nested: value
                - null
            ---
            second:
              flag: true
            """.trimIndent().replace("\\uFEFF", "\uFEFF")

        val docs = BoundedYamlConfigLoader.parseDocuments(yaml, "app.yml", "Test YAML")
        assertEquals(2, docs.size)
        val first = docs[0] as Map<*, *>
        val base = first["base"] as Map<*, *>
        assertNull(base["empty"])
        assertNull(base["explicitNull"])
        assertNull(base["forcedNull"])
        assertEquals("~", base["quotedTilde"])
        assertEquals(1.5, base["ratio"])
        assertEquals("\${LOG_LEVEL}", base["envRef"])
        assertEquals("123", base["forcedStr"])
        assertEquals(true, base["forcedBool"])
        assertEquals(42, base["forcedInt"])
        assertEquals(2.5, base["forcedFloat"])

        val entries = BoundedYamlConfigLoader.flattenScalarEntries(docs, "app.yml", "Test YAML")
        assertTrue(("mergedSingle.host" to "winner") in entries)
        assertTrue(("mergedList.host" to "localhost") in entries)
        assertTrue(("mergedList.port" to "8080") in entries)
        assertTrue(("mergedList.items.nested" to "value") in entries)
        assertTrue(("second.flag" to "true") in entries)
        assertTrue(("base.quotedTilde" to "~") in entries)
        assertTrue(entries.none { it.first.endsWith(".empty") })
    }

    @Test
    fun `preserves quoted and explicitly tagged merge keys as literals and handles anchor shadowing`() {
        val yaml =
            """
            base: &base
              inherited: yes
            doubleQuoted:
              "<<": "shift-left"
              <<: *base
            singleQuoted:
              '<<':
                a: 1
            explicitStr:
              !!str <<: "literal"
            shadowed: &s
              inner: &s "shadow-value"
              ref: *s
            """.trimIndent()

        val docs = BoundedYamlConfigLoader.parseDocuments(yaml, "keys.yml", "Test YAML")
        val root = docs.single() as Map<*, *>
        val doubleQuoted = root["doubleQuoted"] as Map<*, *>
        assertEquals("shift-left", doubleQuoted["<<"])
        assertEquals("yes", doubleQuoted["inherited"])

        val singleQuoted = root["singleQuoted"] as Map<*, *>
        assertEquals(mapOf("a" to 1), singleQuoted["<<"])

        val explicitStr = root["explicitStr"] as Map<*, *>
        assertEquals("literal", explicitStr["<<"])

        val shadowed = root["shadowed"] as Map<*, *>
        assertEquals("shadow-value", shadowed["ref"])
    }

    @Test
    fun `preserves explicitly tagged tilde distinguishes it from null and rejects non-specific bang and invalid int tilde`() {
        val docs = BoundedYamlConfigLoader.parseDocuments("val: !!str ~\nmap: { !!str ~: 1, null: 2 }\n", "tilde.yml", "Test YAML")
        val root = docs.single() as Map<*, *>
        assertEquals("~", root["val"])
        val map = root["map"] as Map<*, *>
        assertEquals(1, map["~"])
        assertEquals(2, map[null])
        assertEquals(2, map.size)

        for (bad in listOf("x: !!int ~\n", "a: &a { x: 1 }\nb:\n  ! <<: *a\n", "x: ! ~\n")) {
            val ex =
                assertThrows(SbobFailureException::class.java, {
                    BoundedYamlConfigLoader.parseDocuments(bad, "bad-tag.yml", "Test YAML")
                }, "Expected rejection for:\n$bad")
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `rejects cyclic anchors disallowed tags duplicate keys and document anchor leakage`() {
        val invalidSamples =
            listOf(
                "a: &a { <<: *a }\n",
                "a: &a { <<: [*a] }\n",
                "a: &a { !!merge <<: *a }\n",
                "s: !!set { a, b }\n",
                "o: !!java.util.Optional { present: true }\n",
                "b: !!binary aGVsbG8=\n",
                "c: !custom value\n",
                "m: !!str { a: 1 }\n",
                "q: !!int [1, 2]\n",
                "x: !!map foo\n",
                "y: !!seq bar\n",
                "n: !!int notanumber\n",
                "a: 1\na: 2\n",
                "~: 1\nnull: 2\n",
                "a: &a { x: 1 }\nb: &b { y: 2 }\nc:\n  <<: *a\n  <<: *b\n",
                "doc1: &a { x: 1 }\n---\ndoc2: *a\n",
            )
        for (sample in invalidSamples) {
            val ex =
                assertThrows(SbobFailureException::class.java, {
                    BoundedYamlConfigLoader.parseDocuments(sample, "bad.yml", "Test YAML")
                }, "Expected rejection for:\n$sample")
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }
    }

    @Test
    fun `rejects invalid merge keys alias limits depth limits event limits and malformed YAML`() {
        val invalidSamples =
            listOf(
                "bad:\n  <<: \"scalar\"\n",
                "bad:\n  <<: [\"scalar\"]\n",
                "bad:\n  <<: null\n",
                "a: &a [1, 2\n",
                "s: &s val\n" + (1..51).joinToString("\n") { "k$it: *s" },
                "{a:".repeat(33) + "1" + "}".repeat(33),
            )
        for (sample in invalidSamples) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    BoundedYamlConfigLoader.parseDocuments(sample, "bad.yml", "Test YAML")
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        }

        val nestedMerge = "d1: &d1 { a: { b: { c: 1 } } }\nd2:\n  <<: *d1\n"
        val mergeDepthEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.parseDocuments(nestedMerge, "depth.yml", "Test YAML", maxDepth = 3)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, mergeDepthEx.exitCode)

        // Event depth is <= 3 (root -> d1 -> a; root -> d2 -> sub), while expanded depth reaches 4.
        val expandedMergeDepth = "d1: &d1 { a: { b: 1 } }\nd2:\n  sub:\n    <<: *d1\n"
        val expandedDepthEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.parseDocuments(expandedMergeDepth, "exp-depth.yml", "Test YAML", maxDepth = 3)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, expandedDepthEx.exitCode)
        assertTrue(expandedDepthEx.message.orEmpty().contains("nesting depth exceeds 3"))

        val eventLimitEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.verifyYamlEvents(
                    "a: 1\n",
                    LoadSettings.builder().build(),
                    maxDepth = 5,
                    maxEvents = 2,
                ) { detail, cause ->
                    throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, detail, cause = cause)
                }
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, eventLimitEx.exitCode)
    }

    @Test
    fun `rejects alias DAG bombs merge-chain bombs and flattener depth node and cycle violations`() {
        val dagBomb =
            buildString {
                appendLine("a0: &a0 { k: v }")
                for (i in 1..6) {
                    appendLine("a$i: &a$i [*a${i - 1}, *a${i - 1}, *a${i - 1}]")
                }
            }
        val dagEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.parseDocuments(dagBomb, "dag.yml", "Test YAML", maxExpandedNodes = 200)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, dagEx.exitCode)

        val mergeBomb =
            buildString {
                appendLine("m0: &m0 { a: 1, b: 2 }")
                for (i in 1..5) {
                    appendLine("m$i: &m$i { <<: [*m${i - 1}, *m${i - 1}] }")
                }
            }
        val mergeBombEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.parseDocuments(mergeBomb, "merge-bomb.yml", "Test YAML", maxExpandedNodes = 60)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, mergeBombEx.exitCode)

        val smallDocs = BoundedYamlConfigLoader.parseDocuments("a:\n  b:\n    c: 1\n", "ok.yml", "Test YAML")
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.flattenScalarEntries(smallDocs, "ok.yml", "Test YAML", maxDepth = 1)
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.flattenScalarEntries(smallDocs, "ok.yml", "Test YAML", maxExpandedNodes = 1)
            }.exitCode,
        )

        val cyclicMap = LinkedHashMap<String, Any>()
        cyclicMap["self"] = cyclicMap
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.flattenScalarEntries(listOf(cyclicMap), "cycle-map.yml", "Test YAML")
            }.exitCode,
        )

        val cyclicList = ArrayList<Any>()
        cyclicList.add(cyclicList)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.flattenScalarEntries(listOf(cyclicList), "cycle-list.yml", "Test YAML")
            }.exitCode,
        )
    }
}
