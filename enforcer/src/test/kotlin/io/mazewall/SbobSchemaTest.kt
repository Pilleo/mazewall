package io.mazewall.enforcer.api

import io.mazewall.sbob.BobDeserializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SbobSchemaTest {
    private val validDraft07Types = setOf("object", "array", "string", "boolean", "integer", "number", "null")

    private fun loadSchema(): JsonObject {
        val stream = checkNotNull(SbobSchemaTest::class.java.getResourceAsStream("/sbob.schema.json")) {
            "sbob.schema.json resource not found"
        }
        val text = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        return Json.parseToJsonElement(text).jsonObject
    }

    private fun assertLowercaseTypes(element: JsonElement) {
        when (element) {
            is JsonObject -> {
                val typeNode = element["type"]
                if (typeNode != null) {
                    val values =
                        when (typeNode) {
                            is JsonPrimitive -> listOf(typeNode.content)
                            is JsonArray -> typeNode.map { it.jsonPrimitive.content }
                            else -> error("Unexpected type node: $typeNode")
                        }
                    for (t in values) {
                        assertTrue(t in validDraft07Types, "Invalid Draft-07 type '$t' in sbob.schema.json")
                    }
                }
                element.values.forEach(::assertLowercaseTypes)
            }
            is JsonArray -> element.forEach(::assertLowercaseTypes)
            is JsonPrimitive, JsonNull -> Unit
        }
    }

    private fun validate(
        instance: JsonElement,
        schema: JsonObject,
        root: JsonObject,
        path: String = "$",
    ): List<String> {
        val ref = schema["\$ref"]?.jsonPrimitive?.content
        if (ref != null) {
            val defName = ref.removePrefix("#/definitions/")
            val target =
                root
                    .getValue("definitions")
                    .jsonObject
                    .getValue(defName)
                    .jsonObject
            return validate(instance, target, root, path)
        }
        val errors = mutableListOf<String>()
        val allowedTypes =
            when (val typeNode = schema["type"]) {
                null -> emptySet()
                is JsonPrimitive -> setOf(typeNode.content)
                is JsonArray -> typeNode.map { it.jsonPrimitive.content }.toSet()
                else -> error("Unsupported type node: $typeNode")
            }
        val actualType = jsonSchemaType(instance)
        if (allowedTypes.isNotEmpty() && actualType !in allowedTypes) {
            return listOf("$path: expected one of $allowedTypes but was $actualType")
        }
        if (instance is JsonObject) {
            val props = schema["properties"]?.jsonObject ?: JsonObject(emptyMap())
            val required = schema["required"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
            for (req in required) {
                if (!instance.containsKey(req)) {
                    errors += "$path: missing required property '$req'"
                }
            }
            val allowAdditional = schema["additionalProperties"]?.jsonPrimitive?.booleanOrNull != false
            for ((key, value) in instance) {
                val propSchema = props[key]?.jsonObject
                if (propSchema == null) {
                    if (!allowAdditional) errors += "$path.$key: additional property not allowed"
                } else {
                    errors += validate(value, propSchema, root, "$path.$key")
                }
            }
        } else if (instance is JsonArray) {
            val itemSchema = schema["items"]?.jsonObject
            if (itemSchema != null) {
                instance.forEachIndexed { idx, item ->
                    errors += validate(item, itemSchema, root, "$path[$idx]")
                }
            }
        }
        return errors
    }

    private fun jsonSchemaType(element: JsonElement): String =
        when (element) {
            is JsonNull -> "null"
            is JsonObject -> "object"
            is JsonArray -> "array"
            is JsonPrimitive ->
                when {
                    element.isString -> "string"
                    element.booleanOrNull != null -> "boolean"
                    element.longOrNull != null -> "integer"
                    else -> "number"
                }
        }

    @Test
    fun `sbob schema uses valid lowercase Draft-07 types`() {
        val schema = loadSchema()
        assertEquals("http://json-schema.org/draft-07/schema#", schema["\$schema"]?.jsonPrimitive?.content)
        assertNotNull(schema["properties"]?.jsonObject?.get("stackProfile"))
        assertLowercaseTypes(schema)
    }

    @Test
    fun `serialized BillOfBehaviorDto instances conform to sbob schema`() {
        val schema = loadSchema()
        val minimal = BillOfBehaviorDto()
        val populated = BillOfBehaviorDto(
            opens = setOf("/etc/ld.so.cache", "/app/data.txt"),
            fsWritePaths = setOf("/tmp/out"),
            syscalls = setOf("openat", "read", "close"),
            execs = setOf("/usr/bin/env"),
            connects = setOf("127.0.0.1:443"),
            ioUringOps = setOf("IORING_OP_READ"),
            stackProfile = listOf(
                StackProfileEntryDto(
                    syscall = "openat",
                    paths = listOf("/app/data.txt"),
                    args = listOf(0L, 0L),
                    stackTrace = listOf(
                        StackFrameDto(
                            classLoader = "app",
                            module = null,
                            moduleVersion = null,
                            className = "com.example.App",
                            methodName = "readFile",
                            fileName = "App.kt",
                            lineNumber = 42,
                        ),
                    ),
                    openFlagsEvidenceValue = 0L,
                    openFlagsUnknownSymbols = setOf("O_CUSTOM"),
                ),
                StackProfileEntryDto(
                    syscall = "connect",
                    openFlagsEvidenceValue = null,
                ),
            ),
        )
        for (dto in listOf(minimal, populated)) {
            val encoded = Json.encodeToJsonElement(BillOfBehaviorDto.serializer(), dto)
            val errors = validate(encoded, schema, schema)
            assertEquals(emptyList<String>(), errors, "Schema validation errors: $errors")
            val decoded = BobDeserializer.deserialize(encoded.toString())
            assertEquals(dto.opens, decoded.opens)
            assertEquals(dto.syscalls, decoded.syscalls)
            assertEquals(dto.stackProfile.size, decoded.stackProfile.size)
        }
    }

    @Test
    fun `sbob schema rejects unknown fields and wrong types`() {
        val schema = loadSchema()
        val unknownField = Json.parseToJsonElement("""{"unknownTopLevel": []}""")
        assertTrue(validate(unknownField, schema, schema).isNotEmpty())
        val wrongType = Json.parseToJsonElement("""{"syscalls": [123]}""")
        assertTrue(validate(wrongType, schema, schema).isNotEmpty())
        val missingRequired = Json.parseToJsonElement("""{"stackProfile": [{"paths": ["/a"]}]}""")
        assertTrue(validate(missingRequired, schema, schema).isNotEmpty())
    }
}
