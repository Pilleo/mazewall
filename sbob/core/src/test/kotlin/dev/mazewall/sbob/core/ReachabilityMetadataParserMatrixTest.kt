package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.ReachabilityMetadataParser
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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
    fun `rejects invalid JSON syntax wrong root or section types non-strings empty brackets and newline injection`(
        @TempDir tmp: Path,
    ) {
        val badCases =
            listOf(
                "bad-syntax.jar" to ("BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to "{not valid json"),
                "truncated.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reflect-config.json" to
                        "[{\"name\": \"com.acme.Foo\", \"allPublicMethods\": tru"
                ),
                "array-root-unified.jar" to ("BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to "[]"),
                "object-root-reflect.jar" to ("BOOT-INF/classes/META-INF/native-image/reflect-config.json" to "{}"),
                "bad-section.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to
                        """{"reflection": "not-an-array"}"""
                ),
                "non-object-jni.jar" to ("BOOT-INF/classes/META-INF/native-image/jni-config.json" to """["skip-non-object"]"""),
                "empty-bracket-jni.jar" to ("BOOT-INF/classes/META-INF/native-image/jni-config.json" to """[{"name": "[]"}]"""),
                "non-string-param.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reflect-config.json" to
                        """[{"name":"com.acme.Foo","methods":[{"name":"bar","parameterTypes":[42]}]}]"""
                ),
                "empty-bracket-param.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reflect-config.json" to
                        """[{"name":"com.acme.Foo","methods":[{"name":"bar","parameterTypes":["[]"]}]}]"""
                ),
                "newline-injection.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to
                        """{"reflection":[{"type":"com.acme.Dummy\ncom.evil.Backdoor"}]}"""
                ),
                "comma-injection.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/proxy-config.json" to
                        """[["com.acme.A,com.evil.B"]]"""
                ),
                "invalid-prim-x.jar" to ("BOOT-INF/classes/META-INF/native-image/jni-config.json" to """[{"type": "[X"}]"""),
                "invalid-prim-v.jar" to ("BOOT-INF/classes/META-INF/native-image/jni-config.json" to """[{"type": "[V"}]"""),
                "invalid-void-arr.jar" to ("BOOT-INF/classes/META-INF/native-image/reflect-config.json" to """[{"type": "void[]"}]"""),
                "newline-prim-b.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/jni-config.json" to
                        """[{"type": "[B\ncom.evil"}]"""
                ),
                "array-type-field.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to
                        """{"reflection":[{"type":["ignored-array"]}]}"""
                ),
                "corrupt-props.jar" to (
                    "BOOT-INF/classes/META-INF/native-image/demo/native-image.properties" to
                        "Args = \\uZZZZ"
                ),
            )
        for ((jarName, pair) in badCases) {
            val universe = universeWith(tmp, jarName, mapOf(pair.first to pair.second))
            val ex = assertThrows(SbobFailureException::class.java, { ReachabilityMetadataParser.parse(universe) }, "Expected failure for $jarName")
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode, "Wrong exit code for $jarName")
        }
        assertNull(ReachabilityMetadataParser.toInternalName("[I"))
        assertNull(ReachabilityMetadataParser.toInternalName("[]"))
        assertNull(ReachabilityMetadataParser.toInternalName("com.acme.A\ncom.evil.B"))
        assertEquals("com/acme/Foo", ReachabilityMetadataParser.toInternalName("[Lcom.acme.Foo;"))
        assertEquals("com/acme/Foo", ReachabilityMetadataParser.toInternalName("[[Lcom.acme.Foo;"))
    }

    @Test
    fun `parses object proxy entries conditional proxies legacy JsonArray proxies conditional jni and serialization`(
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
                  "type": "com.acme.SerializableBean",
                  "serializable": true
                }
              ],
              "proxies": [
                ["com.acme.LegacyA", "com.acme.LegacyB"],
                {
                  "condition": { "typeReachable": "com.acme.LegacyTrigger" },
                  "interfaces": ["com.acme.LegacyCond"]
                }
              ],
              "jni": [
                {
                  "condition": { "typeReached": "com.acme.JniTrigger" },
                  "type": "[Lcom.acme.CondJni;"
                }
              ],
              "serialization": [
                { "type": "com.acme.SerDto" }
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
              { "name": "com.acme.JniTwo" }
            ]
            """.trimIndent()
        val standaloneSer = """[{"type": "com.acme.StandaloneSer"}]"""
        val universe =
            universeWith(
                tmp,
                "proxies-jni.jar",
                mapOf(
                    "BOOT-INF/classes/META-INF/native-image/reachability-metadata.json" to reachability,
                    "BOOT-INF/classes/META-INF/native-image/proxy-config.json" to standaloneProxy,
                    "BOOT-INF/classes/META-INF/native-image/jni-config.json" to standaloneJni,
                    "BOOT-INF/classes/META-INF/native-image/serialization-config.json" to standaloneSer,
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
        assertEquals(setOf("com/acme/CondJni"), parsed.conditionalJniByTrigger["com/acme/JniTrigger"])
        assertEquals(
            setOf("com/acme/SerializableBean", "com/acme/SerDto", "com/acme/StandaloneSer"),
            parsed.serializationTypes,
        )
    }

    @Test
    fun `isolates dormant conditional entries from unconditional registration unsafeAllocated and instantiable sets`(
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
                  { "name": "handleArray", "parameterTypes": ["[Ljava.lang.String;", "int", "java.lang.Long[]"] }
                ]
              },
              {
                "name": "com.acme.MixedBean",
                "allPublicConstructors": true
              },
              {
                "condition": { "typeReached": "com.acme.CondTrigger" },
                "type": "com.acme.MixedBean",
                "unsafeAllocated": true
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
        // Has unconditional constructor entry, so must NOT be suppressed in unsafeAllocatedTypes
        assertFalse("com/acme/Service" in parsed.unsafeAllocatedTypes)
        assertTrue("com/acme/Service" in parsed.instantiableReflectionTypes)
        // Dormant conditional unsafeAllocated must NOT contaminate unconditional unsafeAllocatedTypes
        assertFalse("com/acme/MixedBean" in parsed.unsafeAllocatedTypes)
        assertTrue("com/acme/MixedBean" in parsed.instantiableReflectionTypes)
        // Dormant conditional entry must NOT pollute unconditional sets
        assertFalse("com/acme/CondTarget" in parsed.allRegisteredReflectionTargets)
        assertFalse("com/acme/CondTarget" in parsed.instantiableReflectionTypes)
        assertTrue("com/acme/CondTarget" in parsed.conditionalReflectionByTrigger["com/acme/CondTrigger"].orEmpty())
        assertTrue("com/acme/CondTarget" in parsed.conditionalInstantiableByTrigger["com/acme/CondTrigger"].orEmpty())

        val svcSpec = checkNotNull(parsed.unconditionalReflectionMethods["com/acme/Service"])
        assertEquals(setOf(ReachabilityMetadataParser.MethodWildcard.ALL_PUBLIC), svcSpec.wildcards)
        val byName = svcSpec.explicit.associateBy { it.name }
        assertEquals(setOf("handleArray"), byName.keys)
        assertEquals("([Ljava/lang/String;I[Ljava/lang/Long;)", byName.getValue("handleArray").parameterDescriptorPrefix)

        val condSpec = checkNotNull(parsed.conditionalReflectionMethodsByTrigger["com/acme/CondTrigger"]?.get("com/acme/CondTarget"))
        assertEquals(setOf(ReachabilityMetadataParser.MethodWildcard.ALL_DECLARED), condSpec.wildcards)
        assertEquals(
            setOf(ReachabilityMetadataParser.ReflectiveMethodRef("run", "(Z)")),
            condSpec.explicit,
        )
    }

    @Test
    fun `follows native-image_properties resource pointers and ConfigurationFileDirectories with relative dot expansion`(
        @TempDir tmp: Path,
    ) {
        val props =
            """
            Args = -H:ReflectionConfigurationResources=${'$'}{.}/custom-reflect.json \
                   -H:DynamicProxyConfigurationResources=META-INF/native-image/io.demo/lib/custom-proxy.json \
                   -H:JNIConfigurationResources=${'$'}{.}/../shared/custom-jni.json \
                   -H:ConfigurationFileDirectories=${'$'}{.}/cfgdir
            """.trimIndent()
        val reflectJson = """[{"name":"io.demo.PropReflected","allPublicConstructors":true}]"""
        val proxyJson = """[["io.demo.PropProxyA","io.demo.PropProxyB"]]"""
        val jniJson = """[{"name":"io.demo.PropJni"}]"""
        val dirSerJson = """[{"type":"io.demo.DirSerialized"}]"""
        val universe =
            universeWith(
                tmp,
                "native-image-props.jar",
                mapOf(
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/native-image.properties" to props,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/custom-reflect.json" to reflectJson,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/custom-proxy.json" to proxyJson,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/shared/custom-jni.json" to jniJson,
                    "BOOT-INF/classes/META-INF/native-image/io.demo/lib/cfgdir/serialization-config.json" to dirSerJson,
                ),
            )

        val parsed = ReachabilityMetadataParser.parse(universe)
        assertTrue("io/demo/PropReflected" in parsed.unconditionalReflection)
        assertTrue("io/demo/PropReflected" in parsed.instantiableReflectionTypes)
        assertEquals(listOf(listOf("io/demo/PropProxyA", "io/demo/PropProxyB")), parsed.unconditionalProxies)
        assertEquals(setOf("io/demo/PropJni"), parsed.jniTypes)
        assertTrue("io/demo/DirSerialized" in parsed.serializationTypes)
    }

    @Test
    fun `ignores valid primitive and primitive-array entries in jni reflection and serialization configs`(
        @TempDir tmp: Path,
    ) {
        val jni =
            """
            [
              { "name": "[B" },
              { "name": "[[B" },
              { "type": "int" },
              { "type": "byte[]" },
              { "type": "com.acme.RealJni" }
            ]
            """.trimIndent()
        val reflect =
            """
            [
              { "name": "[B" },
              { "type": "int" },
              { "type": "byte[]" },
              { "type": "com.acme.RealReflect", "allPublicConstructors": true }
            ]
            """.trimIndent()
        val ser =
            """
            [
              { "type": "[B" },
              { "type": "[[B" },
              { "type": "int" },
              { "type": "byte[]" },
              { "type": "com.acme.RealSer" }
            ]
            """.trimIndent()
        val universe =
            universeWith(
                tmp,
                "prim-entries.jar",
                mapOf(
                    "BOOT-INF/classes/META-INF/native-image/jni-config.json" to jni,
                    "BOOT-INF/classes/META-INF/native-image/reflect-config.json" to reflect,
                    "BOOT-INF/classes/META-INF/native-image/serialization-config.json" to ser,
                ),
            )

        val parsed = ReachabilityMetadataParser.parse(universe)
        assertEquals(setOf("com/acme/RealJni"), parsed.jniTypes)
        assertEquals(setOf("com/acme/RealReflect", "com/acme/RealSer"), parsed.unconditionalReflection)
        assertEquals(setOf("com/acme/RealSer"), parsed.serializationTypes)
    }
}
