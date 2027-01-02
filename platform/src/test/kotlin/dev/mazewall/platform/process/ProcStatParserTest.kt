package dev.mazewall.platform.process

import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class ProcStatParserTest {
    data class ValidCase(
        val label: String,
        val raw: String,
        val expected: ProcStatResult.Parsed,
    ) {
        override fun toString(): String = label
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("validCases")
    fun `parses valid proc stat lines`(case: ValidCase) {
        assertEquals(case.expected, ProcStatParser.parse(case.raw))
    }

    @Test
    fun `returns Unavailable for null or blank input`() {
        assertIs<ProcStatResult.Unavailable>(ProcStatParser.parse(null))
        assertIs<ProcStatResult.Unavailable>(ProcStatParser.parse(""))
        assertIs<ProcStatResult.Unavailable>(ProcStatParser.parse("   \n"))
    }

    @ParameterizedTest
    @MethodSource("malformedCases")
    fun `returns Malformed for invalid proc stat lines`(raw: String) {
        assertIs<ProcStatResult.Malformed>(ProcStatParser.parse(raw))
    }

    companion object {
        private fun makeTail(
            state: Char = 'S',
            ppid: Int = 100,
            startTime: String = "123456",
        ): String {
            // 20 tokens: state(0), ppid(1), tokens 2..18 (17 placeholders), startTime(19)
            val middle = List(17) { "0" }.joinToString(" ")
            return "$state $ppid $middle $startTime"
        }

        @JvmStatic
        fun validCases(): Stream<ValidCase> =
            Stream.of(
                ValidCase(
                    label = "standard comm",
                    raw = "42 (java) ${makeTail('R', 1, "98765")}\n",
                    expected = ProcStatResult.Parsed(42, "java", 'R', 1, 98765L),
                ),
                ValidCase(
                    label = "comm with spaces and nested parens",
                    raw = "1337 (my (weird) proc ) name) ${makeTail('S', 77, "0")}\r\n",
                    expected = ProcStatResult.Parsed(1337, "my (weird) proc ) name", 'S', 77, 0L),
                ),
                ValidCase(
                    label = "multiple spaces between tokens",
                    raw = "99 (worker)   Z   5   ${List(17) { "0" }.joinToString("  ")}   4242  ",
                    expected = ProcStatResult.Parsed(99, "worker", 'Z', 5, 4242L),
                ),
            )

        @JvmStatic
        fun malformedCases(): Stream<String> =
            Stream.of(
                "not-a-pid (java) ${makeTail()}",
                "42 missing-parens ${makeTail()}",
                "42 (unclosed ${makeTail()}",
                "42 (java)",
                "42 (java) S 1 0 0",
                "42 (java) ${makeTail('S', 1, "-5")}",
                "42 (java) ${makeTail('S', 1, "abc")}",
                "-1 (java) ${makeTail()}",
                "42 (java) RS 1 ${List(18) { "0" }.joinToString(" ")}",
            )
    }
}
