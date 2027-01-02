package dev.mazewall.portal.worker

import dev.mazewall.ffi.internal.PlatformDowncallCatalog
import dev.mazewall.platform.lifecycle.MazewallInternal
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class PortalReachabilityMetadataParityTest {
    private data class DowncallDescriptorKey(
        val returnType: String,
        val parameterTypes: List<String>,
        val captureCallState: Boolean,
        val firstVariadicArg: Int?,
        val critical: Boolean,
    )

    @OptIn(MazewallInternal::class)
    @Test
    fun `reachability metadata covers every non-optional platform downcall descriptor exactly`() {
        val resourcePath = "META-INF/native-image/dev.mazewall.portal.worker/reachability-metadata.json"
        val json =
            checkNotNull(javaClass.classLoader.getResourceAsStream(resourcePath)) {
                "Missing $resourcePath on test classpath"
            }.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }

        val root = MinimalJsonParser(json).parseObject()
        val foreign = checkNotNull(root["foreign"] as? Map<*, *>) { "Missing 'foreign' object in $resourcePath" }
        val downcalls = checkNotNull(foreign["downcalls"] as? List<*>) { "Missing 'foreign.downcalls' array in $resourcePath" }

        val metadataKeys =
            downcalls
                .map { raw ->
                    val entry = checkNotNull(raw as? Map<*, *>)
                    val returnType = checkNotNull(entry["returnType"] as? String)
                    val parameterTypes = checkNotNull(entry["parameterTypes"] as? List<*>).map { it as String }
                    val options = (entry["options"] as? Map<*, *>).orEmpty()
                    val captureCallState =
                        when (val rawCapture = options["captureCallState"]) {
                            null -> false
                            is Boolean -> rawCapture
                            is List<*> -> rawCapture.contains("errno")
                            else -> error("Unsupported captureCallState value: $rawCapture")
                        }
                    val firstVariadicArg = (options["firstVariadicArg"] as? Number)?.toInt()
                    val critical =
                        when (val rawCritical = options["critical"]) {
                            null -> false
                            is Map<*, *> -> rawCritical["allowHeapAccess"] == false
                            else -> error("Unsupported critical value: $rawCritical")
                        }
                    DowncallDescriptorKey(
                        returnType = returnType,
                        parameterTypes = parameterTypes,
                        captureCallState = captureCallState,
                        firstVariadicArg = firstVariadicArg,
                        critical = critical,
                    )
                }.toSet()

        assertEquals(downcalls.size, metadataKeys.size, "Duplicate foreign downcall entries in $resourcePath")

        val nonOptional = PlatformDowncallCatalog.all.filterNot { it.optionalOnHost }
        assertTrue(nonOptional.isNotEmpty(), "Expected non-optional specs in PlatformDowncallCatalog")

        val missing =
            nonOptional.filterNot { spec ->
                DowncallDescriptorKey(
                    returnType = spec.returnLayout.cTypeName,
                    parameterTypes = spec.parameterLayouts.map { it.cTypeName },
                    captureCallState = spec.capturesErrno,
                    firstVariadicArg = spec.firstVariadicArg,
                    critical = spec.critical,
                ) in metadataKeys
            }
        assertTrue(
            missing.isEmpty(),
            "Missing non-optional :platform downcalls in $resourcePath: $missing",
        )
    }

    private class MinimalJsonParser(
        private val input: String,
    ) {
        private var pos = 0

        fun parseObject(): Map<String, Any?> {
            skipWhitespace()
            expect('{')
            skipWhitespace()
            val result = LinkedHashMap<String, Any?>()
            if (peek() == '}') {
                pos++
                return result
            }
            while (true) {
                skipWhitespace()
                val key = parseString()
                skipWhitespace()
                expect(':')
                val value = parseValue()
                result[key] = value
                skipWhitespace()
                when (val next = input[pos++]) {
                    ',' -> continue
                    '}' -> return result
                    else -> error("Expected ',' or '}' at $pos, saw '$next'")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            skipWhitespace()
            val result = ArrayList<Any?>()
            if (peek() == ']') {
                pos++
                return result
            }
            while (true) {
                result.add(parseValue())
                skipWhitespace()
                when (val next = input[pos++]) {
                    ',' -> continue
                    ']' -> return result
                    else -> error("Expected ',' or ']' at $pos, saw '$next'")
                }
            }
        }

        private fun parseValue(): Any? {
            skipWhitespace()
            return when (val ch = peek()) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> {
                    expectLiteral("true")
                    true
                }
                'f' -> {
                    expectLiteral("false")
                    false
                }
                'n' -> {
                    expectLiteral("null")
                    null
                }
                '-', in '0'..'9' -> parseNumber()
                else -> error("Unexpected character '$ch' at $pos")
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < input.length) {
                val ch = input[pos++]
                if (ch == '"') return sb.toString()
                if (ch == '\\') {
                    val esc = input[pos++]
                    sb.append(
                        when (esc) {
                            '"', '\\', '/' -> esc
                            'b' -> '\b'
                            'f' -> '\u000c'
                            'n' -> '\n'
                            'r' -> '\r'
                            't' -> '\t'
                            else -> error("Unsupported escape '\\$esc' at $pos")
                        },
                    )
                } else {
                    sb.append(ch)
                }
            }
            error("Unterminated string literal")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek() == '-') pos++
            while (pos < input.length && input[pos].isDigit()) pos++
            return input.substring(start, pos).toLong()
        }

        private fun expectLiteral(literal: String) {
            check(input.startsWith(literal, pos)) { "Expected '$literal' at $pos" }
            pos += literal.length
        }

        private fun expect(ch: Char) {
            check(pos < input.length && input[pos] == ch) { "Expected '$ch' at $pos" }
            pos++
        }

        private fun peek(): Char {
            check(pos < input.length) { "Unexpected end of JSON" }
            return input[pos]
        }

        private fun skipWhitespace() {
            while (pos < input.length && input[pos].isWhitespace()) pos++
        }
    }
}
