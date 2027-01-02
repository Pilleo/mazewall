package dev.mazewall.sbob.schema

import dev.mazewall.sbob.schema.internal.RuntimeProfileEncoder
import dev.mazewall.sbob.schema.internal.YamlSupport
import dev.mazewall.sbob.schema.internal.requireExactInt
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SchemaEdgeCasesTest {
    @Test
    fun `runtime profile codec round trips containers network neighbors ports and nullable fields`() {
        val neighbor =
            RuntimeProfileDocument.NetworkNeighbor(
                identifier = "orders-db",
                type = "dns",
                dns = "orders-db.internal",
                dnsNames = listOf("orders-db.internal"),
                ports = listOf(RuntimeProfileDocument.Port(name = "pg", protocol = "TCP", port = 5432)),
                podSelector = mapOf("matchLabels" to JsonObject(mapOf("app" to JsonPrimitive("postgres")))),
                ipAddress = "10.0.0.5",
                ipAddresses = listOf("10.0.0.5"),
                entity = "world",
                extensions = JsonObject(mapOf("tier" to JsonPrimitive("db"))),
            )
        val container =
            RuntimeProfileDocument.ContainerSpec(
                name = "worker",
                capabilities = listOf("CAP_NET_BIND_SERVICE"),
                execs = SbobPatternRenderer.renderExecs(PackagingLayout.EXTRACTED_LAUNCHER, "app.jar"),
                opens = listOf(RuntimeProfileDocument.OpenCall("/etc/ssl/certs/*", listOf("O_RDONLY"), listOf("java"))),
                syscalls = listOf("socket", "connect"),
                endpoints =
                    listOf(
                        RuntimeProfileDocument.Endpoint(
                            endpoint = SbobPatternRenderer.formatHttpEndpoint(8080, "health/**"),
                            methods = listOf("GET"),
                            internal = true,
                            direction = "inbound",
                            headers = JsonArray(listOf(JsonPrimitive("X-Trace"))),
                            extensions = JsonNull,
                        ),
                    ),
                ingress = listOf(neighbor),
                egress = listOf(neighbor),
                imageTag = "1.0.0",
            )
        val doc =
            RuntimeProfileDocument(
                metadata =
                    RuntimeProfileDocument.Metadata(
                        name = "multi-container",
                        namespace = "prod",
                        labels = mapOf(RuntimeProfileDocument.LABEL_SUBJECT_TYPE to "container"),
                    ),
                spec =
                    RuntimeProfileDocument.Spec(
                        architectures = listOf("arm64"),
                        containers = listOf(container),
                        initContainers = listOf(container),
                        ephemeralContainers = emptyList(),
                        matchLabels = mapOf("role" to "api"),
                    ),
                status = mapOf("ready" to JsonPrimitive(true)),
            )

        val decoded = RuntimeProfileCodec.fromYaml(RuntimeProfileCodec.toYaml(doc))
        assertEquals("prod", decoded.metadata.namespace)
        val containers = checkNotNull(decoded.spec.containers)
        assertEquals(
            5432,
            containers
            .single()
            .egress
            .single()
            .ports
            .single()
            .port,
        )
        assertEquals(
            ":8080/health/*",
            containers
            .single()
            .endpoints
            .single()
            .endpoint,
        )
        assertEquals(
            true,
            containers
            .single()
            .endpoints
            .single()
            .internal,
        )
        assertTrue(RuntimeProfileCodec.toJson(decoded).contains("orders-db.internal"))
    }

    @Test
    fun `invalid configs throw SbobFailureException ERR_INVALID_CONFIGURATION across codecs`() {
        assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml("- just a list") }
        assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml("kind: RuntimeProfile\napiVersion: profiles.sbob/v1beta1\n") }
        assertThrows(SbobFailureException::class.java) { SbobSealManifest.fromYaml("schemaVersion: 1\nsbobSpecVersion: 0.4\nsubject: {jarName: a, canonicalContentSha256: bad}\nartifacts: []\n") }
        assertThrows(SbobFailureException::class.java) { SbobBundleManifest.fromYaml("apiVersion: a\nkind: b\nmerkleRoot: short\nfragments: []\n") }
        assertThrows(SbobFailureException::class.java) { SbobWaivers.fromYaml("schemaVersion: 1\nwaivers: [{id: w, caller: c, escapeKind: NOPE, justification: x}]\n") }
        assertThrows(SbobFailureException::class.java) {
            SbobWaivers.fromYaml("schemaVersion: 1\nwaivers: [{id: w, caller: c, escapeKind: FFI_DOWNCALL, justification: x, expiresOnUtc: bad-date}]\n")
        }
        val excMsg = checkNotNull(SbobFailureException(ExitCode.ERR_EXPIRED_WAIVER, "expired", listOf("root", "leaf")).message)
        assertTrue(excMsg.contains("witness: root -> leaf"))
        assertEquals("", Sha256.hexUtf8("").take(0))
        val emptyMerkle = SbobBundleManifest.computeMerkleRoot(emptyList())
        assertEquals(Sha256.hexUtf8(""), emptyMerkle)
        assertNull(
            SbobPatternRenderer
            .renderExecs(PackagingLayout.NATIVE_BINARY, "/opt/bin/orders", nativeBinaryPath = "/opt/orders")
            .single()
            .envs
            .firstOrNull(),
        )
    }

    @Test
    fun `YamlSupport rejects excessive nesting depth and event count`() {
        val deeplyNested = "[".repeat(260) + "]".repeat(260)
        val depthEx = assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml(deeplyNested) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, depthEx.exitCode)
        assertTrue(depthEx.message.orEmpty().contains("nesting depth"))

        val manyEvents =
            buildString(760_000) {
                append('[')
                repeat(250_005) { append("0,\n") }
                append("0]")
            }
        val eventEx = assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml(manyEvents) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, eventEx.exitCode)
        assertTrue(eventEx.message.orEmpty().contains("event count"))
    }

    @Test
    fun `YamlSupport and RuntimeProfileDecoder reject float truncation Long overflow non-String keys and arbitrary scalars`() {
        val floatPortYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: app
            spec:
              egress:
                - dns: example.com
                  ports:
                    - port: 80.5
                      protocol: TCP
            """.trimIndent()
        assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml(floatPortYaml) }

        val overflowPortYaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            metadata:
              name: app
            spec:
              egress:
                - dns: example.com
                  ports:
                    - port: 99999999999
                      protocol: TCP
            """.trimIndent()
        assertThrows(SbobFailureException::class.java) { RuntimeProfileCodec.fromYaml(overflowPortYaml) }

        assertThrows(SbobFailureException::class.java) {
            YamlSupport.toJsonElement(mapOf(123 to "value"))
        }
        assertThrows(SbobFailureException::class.java) {
            YamlSupport.toJsonElement(Any())
        }
        assertThrows(SbobFailureException::class.java) {
            RuntimeProfileCodec.fromYaml("123: bad\n")
        }

        val floatSchemaMap: Map<String, Any?> = mapOf("schemaVersion" to 1.5)
        assertThrows(SbobFailureException::class.java) {
            requireExactInt(floatSchemaMap["schemaVersion"], "must be int")
        }
        assertThrows(SbobFailureException::class.java) {
            requireExactInt(Long.MAX_VALUE, "must be int")
        }
        assertEquals(42, requireExactInt(42L, "must be int"))
    }

    @Test
    fun `SbobLibraryManifest rejects unknown keys and steadyStateEffects outside ceilingEffects`() {
        val validSha = Sha256.hexUtf8("lib")
        val unknownRootYaml =
            """
            schemaVersion: "0.4.0"
            module: "com.acme:lib"
            jarName: "lib.jar"
            canonicalContentSha256: "$validSha"
            unexpectedKey: true
            """.trimIndent()
        assertThrows(SbobFailureException::class.java) { SbobLibraryManifest.fromYaml(unknownRootYaml) }

        val unknownEntryYaml =
            """
            schemaVersion: "0.4.0"
            module: "com.acme:lib"
            jarName: "lib.jar"
            canonicalContentSha256: "$validSha"
            entrypointEffects:
              - method: "com.acme.Lib#run"
                effects: []
                bogus: 1
            """.trimIndent()
        assertThrows(SbobFailureException::class.java) { SbobLibraryManifest.fromYaml(unknownEntryYaml) }

        val nonSubsetYaml =
            """
            schemaVersion: "0.4.0"
            module: "com.acme:lib"
            jarName: "lib.jar"
            canonicalContentSha256: "$validSha"
            ceilingEffects: [JVM_EFFECT_FS_READ]
            steadyStateEffects: [JVM_EFFECT_FS_WRITE_MUTATE]
            """.trimIndent()
        val subsetEx = assertThrows(SbobFailureException::class.java) { SbobLibraryManifest.fromYaml(nonSubsetYaml) }
        assertTrue(subsetEx.message.orEmpty().contains("steadyStateEffects must be a subset of ceilingEffects"))
    }

    @Test
    fun `RuntimeProfileCodec toJson matches canonical map encoding byte-for-byte`() {
        val yaml =
            """
            apiVersion: profiles.sbob/v1beta1
            kind: RuntimeProfile
            subject: container
            metadata:
              name: demo
              namespace: prod
              labels:
                app: demo
            spec:
              architectures: [amd64]
              syscalls: [read, write]
              opens:
                - path: /etc/hosts
                  flags: [O_RDONLY]
              egress:
                - dns: api.example.com
                  ports:
                    - port: 443
                      protocol: TCP
              seccompProfile:
                defaultAction: SCMP_ACT_ERRNO
            status:
              phase: ready
            """.trimIndent()
        val doc = RuntimeProfileCodec.fromYaml(yaml)
        val expected =
            YamlSupport.encodeCanonicalJson(
                YamlSupport.toJsonElement(RuntimeProfileEncoder.encodeDocumentMap(doc)),
            )
        assertEquals(expected, RuntimeProfileCodec.toJson(doc))
    }
}
