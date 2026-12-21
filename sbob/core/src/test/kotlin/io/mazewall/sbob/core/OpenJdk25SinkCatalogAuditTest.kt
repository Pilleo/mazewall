package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.JdkRuntimeIndex
import io.mazewall.sbob.core.internal.JdkSinkCatalogDeriver
import io.mazewall.sbob.core.internal.SinkCatalog
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class OpenJdk25SinkCatalogAuditTest {
    private val exclusionsResource = "/io/mazewall/sbob/core/jdk-sink-audit-exclusions.tsv"

    @Test
    fun `every JDK sink signature in SinkCatalog exists verbatim in live OpenJDK 25 jrt modules`() {
        JdkRuntimeIndex.open(null).use { jdk ->
            assertTrue(jdk.allowedJdkHiddenClassCallers.contains("java/lang/invoke/InnerClassLambdaMetafactory"))
            for (entry in SinkCatalog.allEntries) {
                assertTrue(
                    jdk.methodExists(entry.owner, entry.methodName, entry.descriptor),
                    "Missing OpenJDK 25 method in jrt:/: ${entry.owner}#${entry.methodName}${entry.descriptor}",
                )
            }
            for (configurable in SinkCatalog.configurableChannelSinks + SinkCatalog.configurableRandomAccessFileSinks) {
                assertTrue(
                    jdk.methodExists(configurable.owner, configurable.name, configurable.descriptor),
                    "Missing configurable sink in OpenJDK 25 jrt:/: $configurable",
                )
            }
        }
    }

    @Test
    fun `audit backward reachability from native OS choke points with supertype dispatch in live OpenJDK 25`() {
        JdkRuntimeIndex.open(null).use { jdk ->
            val derived = JdkSinkCatalogDeriver.derive(jdk)
            assertTrue(
                derived.missingChokepoints.isEmpty(),
                "Stale jdk-native-chokepoints.tsv entries not found in OpenJDK 25: ${derived.missingChokepoints}",
            )
            val exclusions = loadExclusions()
            val catalogCovered =
                SinkCatalog.allEntries.map { MethodSignature(it.owner, it.methodName, it.descriptor) }.toSet() +
                    SinkCatalog.configurableChannelSinks +
                    SinkCatalog.configurableRandomAccessFileSinks
            val staleExclusions = exclusions.keys.filter { !jdk.methodExists(it.owner, it.name, it.descriptor) }.sorted()
            val duplicateExclusions = exclusions.keys.filter { it in catalogCovered }.sorted()
            val missing = derived.publicSinks.keys
                .filter { it !in catalogCovered && it !in exclusions.keys }
                .sorted()

            assertTrue(
                staleExclusions.isEmpty(),
                "Stale jdk-sink-audit-exclusions.tsv entries not found in OpenJDK 25: $staleExclusions",
            )
            assertTrue(
                duplicateExclusions.isEmpty(),
                "Excluded entries already present in jdk-sink-catalog.tsv: $duplicateExclusions",
            )
            assertTrue(
                missing.isEmpty(),
                "Derived ${derived.publicSinks.size} public sinks from ${derived.chokepointsVerified} choke points; " +
                    "missing ${missing.size}:\n${missing.joinToString("\n")}",
            )
        }
    }

    private fun loadExclusions(): Map<MethodSignature, String> {
        val stream =
            OpenJdk25SinkCatalogAuditTest::class.java.getResourceAsStream(exclusionsResource)
                ?: error("Missing audit exclusions resource: $exclusionsResource")
        val map = linkedMapOf<MethodSignature, String>()
        val lines = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }.lines()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val cols = line.split('\t')
            require(cols.size == 2 && cols[1].isNotBlank()) { "Malformed exclusion line: $line" }
            map[MethodSignature.parse(cols[0])] = cols[1].trim()
        }
        return map
    }
}
