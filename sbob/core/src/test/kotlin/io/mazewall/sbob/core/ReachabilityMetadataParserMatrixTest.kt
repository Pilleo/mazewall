package io.mazewall.sbob.core

import io.mazewall.sbob.core.internal.ReachabilityMetadataParser
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path

class ReachabilityMetadataParserMatrixTest {
    private fun universeWith(
        tmp: Path,
        jarName: String,
        resources: Map<String, String>,
    ): ClasspathUniverse {
        val jar =
            SyntheticSpringJarBuilder.buildFatJar(tmp.resolve(jarName)) {
                for ((path, content) in resources) {
                    resource(path, content)
                }
            }
        return FatJarUniverse.open(jar)
    }

    @Test
    fun `rejects invalid JSON syntax and illegal arguments with ERR_INVALID_CONFIGURATION`(
        @TempDir tmp: Path,
    ) {
        val badSyntax =
            universeWith(
                tmp,
                "bad-syntax.jar",
                mapOf("BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to "{not valid json"),
            )
        val ex1 = assertThrows(SbobFailureException::class.java) { ReachabilityMetadataParser.parse(badSyntax) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex1.exitCode)
        assertTrue(ex1.message.orEmpty().contains("Invalid JSON"))

        val truncated =
            universeWith(
                tmp,
                "truncated.jar",
                mapOf("BOOT-INF/classes/META-INF/native-image/reflect-config.json" to "[{\"name\": \"com.acme.Foo\", \"allPublicMethods\": tru"),
            )
        val ex2 = assertThrows(SbobFailureException::class.java) { ReachabilityMetadataParser.parse(truncated) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex2.exitCode)
    }

    @Test
    fun `parses object proxy entries conditional proxies legacy JsonArray proxies and standalone files`(
        @TempDir tmp: Path,
    ) {
        val reachability =
            """
            {
              "reflection": [
                {
                  "type": { "proxy": ["com.acme.ObjA", "com.acme.ObjB"] }
                },
                {
                  "condition": { "typeReached": "com.acme.Trigger" },
                  "type": { "proxy": ["com.acme.CondA", "com.acme.CondB"] }
                },
                {
                  "type": ["ignored-array"]
                }
              ],
              "proxies": [
                ["com.acme.LegacyA", "com.acme.LegacyB"],
                {
                  "condition": { "typeReachable": "com.acme.LegacyTrigger" },
                  "interfaces": ["com.acme.LegacyCond"]
                }
              ]
            }
            """.trimIndent()
        val standaloneProxy =
            """
            [
              ["com.acme.StandaloneA"],
              { "interfaces": ["com.acme.StandaloneB"] }
            ]
            """.trimIndent()
        val standaloneJni =
            """
            [
              { "type": "com.acme.JniOne[]" },
              { "name": "com.acme.JniTwo" },
              { "name": "[]" },
              "skip-non-object"
            ]
            """.trimIndent()
        val universe =
            universeWith(
                tmp,
                "proxies-jni.jar",
                mapOf(
                    "BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to reachability,
                    "BOOT-INF/classes/META-INF/native-image/proxy-config.json" to standaloneProxy,
                    "BOOT-INF/classes/META-INF/native-image/jni-config.json" to standaloneJni,
                ),
            )

        val parsed = ReachabilityMetadataParser.parse(universe)
        assertTrue(listOf("com/acme/ObjA", "com/acme/ObjB") in parsed.unconditionalProxies)
        assertTrue(listOf("com/acme/LegacyA", "com/acme/LegacyB") in parsed.unconditionalProxies)
        assertTrue(listOf("com/acme/StandaloneA") in parsed.unconditionalProxies)
        assertTrue(listOf("com/acme/StandaloneB") in parsed.unconditionalProxies)
        assertEquals(
            listOf(listOf("com/acme/CondA", "com/acme/CondB")),
            parsed.conditionalProxyByTrigger["com/acme/Trigger"],
        )
        assertEquals(
            listOf(listOf("com/acme/LegacyCond")),
            parsed.conditionalProxyByTrigger["com/acme/LegacyTrigger"],
        )
        assertEquals(setOf("com/acme/JniOne", "com/acme/JniTwo"), parsed.jniTypes)
    }

    @Test
    fun `parses parameterTypes descriptors unsafeAllocated wildcards and skips init clinit blank`(
        @TempDir tmp: Path,
    ) {
        val reflect =
            """
            [
              {
                "name": "com.acme.Service[]",
                "unsafeAllocated": true,
                "allPublicMethods": true,
                "methods": [
                  { "name": "<init>", "parameterTypes": [] },
                  { "name": "<clinit>" },
                  { "name": "   " },
                  { "name": "handleArray", "parameterTypes": ["[Ljava.lang.String;", "int", "java.lang.Long[]"] },
                  { "name": "badEmptyBracket", "parameterTypes": ["[]"] },
                  { "name": "badNonString", "parameterTypes": [42] }
                ]
              },
              {
                "condition": { "typeReached": "com.acme.CondTrigger" },
                "type": "com.acme.CondTarget",
                "allDeclaredMethods": true,
                "methods": [
                  { "name": "<init>", "parameterTypes": [] },
                  { "name": "run", "parameterTypes": ["boolean"] }
                ]
              }
            ]
            """.trimIndent()
        val universe =
            universeWith(
                tmp,
                "reflect-matrix.jar",
                mapOf("BOOT-INF/classes/META-INF/native-image/reflect-config.json" to reflect),
            )

        val parsed = ReachabilityMetadataParser.parse(universe)
        assertTrue("com/acme/Service" in parsed.unconditionalReflection)
        assertTrue("com/acme/Service" in parsed.unsafeAllocatedTypes)
        assertTrue("com/acme/Service" in parsed.instantiableReflectionTypes)
        assertTrue("com/acme/CondTarget" in parsed.instantiableReflectionTypes)
        assertTrue("com/acme/CondTarget" in parsed.conditionalReflectionByTrigger["com/acme/CondTrigger"].orEmpty())

        val svcSpec = checkNotNull(parsed.unconditionalReflectionMethods["com/acme/Service"])
        assertEquals(setOf(ReachabilityMetadataParser.MethodWildcard.ALL_PUBLIC), svcSpec.wildcards)
        val byName = svcSpec.explicit.associateBy { it.name }
        assertEquals(setOf("handleArray", "badEmptyBracket", "badNonString"), byName.keys)
        assertEquals("([Ljava/lang/String;I[Ljava/lang/Long;)", byName.getValue("handleArray").parameterDescriptorPrefix)
        assertEquals("([])", byName.getValue("badEmptyBracket").parameterDescriptorPrefix)
        assertEquals("(L42;)", byName.getValue("badNonString").parameterDescriptorPrefix)

        val condSpec = checkNotNull(parsed.conditionalReflectionMethodsByTrigger["com/acme/CondTrigger"]?.get("com/acme/CondTarget"))
        assertEquals(setOf(ReachabilityMetadataParser.MethodWildcard.ALL_DECLARED), condSpec.wildcards)
        assertEquals(
            setOf(ReachabilityMetadataParser.ReflectiveMethodRef("run", "(Z)")),
            condSpec.explicit,
        )
    }

    @Test
    fun `follows native-image_properties resource pointers with relative dot expansion and deduplication`(
        @TempDir tmp: Path,
    ) {
        val props =
            """
            Args = -H:ReflectionConfigurationResources=${'$'}{.}/custom-reflect.json \
                   -H:DynamicProxyConfigurationResources=META-INF/native-image/io.demo/lib/custom-proxy.json \
                   -H:JNIConfigurationResources=${'$'}{.}/../shared/custom-jni.json
            """.trimIndent()
        val reflectJson = """[{"name":"io.demo.PropReflected","allPublicConstructors":true}]"""
        val proxyJson = """[["io.demo.PropProxyA","io.demo.PropProxyB"]]"""
        val jniJson = """[{"name":"io.demo.PropJni"}]"""
        val universe =
            universeWith(
                tmp,
                "native-image-props.jar",
                mapOf(
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/native-image.properties" to props,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/custom-reflect.json" to reflectJson,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/custom-proxy.json" to proxyJson,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/shared/custom-jni.json" to jniJson,
                ),
            )

        val parsed = ReachabilityMetadataParser.parse(universe)
        assertTrue("io/demo/PropReflected" in parsed.unconditionalReflection)
        assertTrue("io/demo/PropReflected" in parsed.instantiableReflectionTypes)
        assertEquals(listOf(listOf("io/demo/PropProxyA", "io/demo/PropProxyB")), parsed.unconditionalProxies)
        assertEquals(setOf("io/demo/PropJni"), parsed.jniTypes)
    }
}
