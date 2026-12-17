package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.JdkRuntimeIndex
import io.mazewall.sbob.core.internal.SinkCatalog
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class OpenJdk25SinkCatalogAuditTest {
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
}
