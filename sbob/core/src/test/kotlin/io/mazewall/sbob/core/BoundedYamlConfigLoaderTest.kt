package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.BoundedYamlConfigLoader
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class BoundedYamlConfigLoaderTest {
    @Test
    fun `parses BOM multi-doc CoreSchema nulls merges and flattens scalar entries`() {
        val yaml =
            """
            \uFEFFbase: &base
              host: localhost
              empty: ~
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

        val entries = BoundedYamlConfigLoader.flattenScalarEntries(docs, "app.yml", "Test YAML")
        assertTrue(("mergedSingle.host" to "winner") in entries)
        assertTrue(("mergedList.host" to "localhost") in entries)
        assertTrue(("mergedList.port" to "8080") in entries)
        assertTrue(("mergedList.items.nested" to "value") in entries)
        assertTrue(("second.flag" to "true") in entries)
        assertTrue(entries.none { it.first.endsWith(".empty") })
    }

    @Test
    fun `rejects invalid merge keys alias limits depth limits expanded-node bombs cycles and malformed YAML`() {
        val invalidSamples =
            listOf(
                "bad:\n  <<: \"scalar\"\n",
                "bad:\n  <<: [\"scalar\"]\n",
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

        // Alias DAG bomb hits expanded-node budget during normalizeNode.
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

        // Depth limit exceeded via merge expansion inside normalizeNode (event depth <= 4).
        val nestedMerge = "d1: &d1 { a: { b: { c: 1 } } }\nd2:\n  <<: *d1\n"
        val mergeDepthEx =
            assertThrows(SbobFailureException::class.java) {
                BoundedYamlConfigLoader.parseDocuments(nestedMerge, "depth.yml", "Test YAML", maxDepth = 3)
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, mergeDepthEx.exitCode)

        // Flattener rejects depth, expanded-node budget, and cyclic containers.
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
