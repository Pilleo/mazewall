package dev.mazewall.sbob.schema

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Random

/**
 * Deterministic YAML and canonical JSON AST idempotence tests for [RuntimeProfileCodec].
 */
class RuntimeProfileIdempotenceTest {
    @Test
    fun `RuntimeProfileCodec YAML and JSON encoding are idempotent across 200 seeded documents`() {
        val rng = Random(SEED)
        repeat(DOC_COUNT) { idx ->
            val doc = randomDocument(idx, rng)
            val yaml1 = RuntimeProfileCodec.toYaml(doc)
            val decodedYaml = RuntimeProfileCodec.fromYaml(yaml1)
            assertEquals(doc, decodedYaml, "YAML round-trip mismatch at doc $idx")
            val yaml2 = RuntimeProfileCodec.toYaml(decodedYaml)
            assertEquals(yaml1, yaml2, "YAML AST idempotence mismatch at doc $idx")

            val json1 = RuntimeProfileCodec.toJson(doc)
            val decodedJson = RuntimeProfileCodec.fromYaml(json1)
            assertEquals(doc, decodedJson, "JSON round-trip mismatch at doc $idx")
            val json2 = RuntimeProfileCodec.toJson(decodedJson)
            assertEquals(json1, json2, "JSON canonical idempotence mismatch at doc $idx")
        }
    }

    @Test
    fun `malformed YAML mutations fail closed cleanly`() {
        val base = RuntimeProfileCodec.toYaml(randomDocument(0, Random(SEED)))
        val rng = Random(SEED xor 0xBEEFL)
        var rejected = 0
        repeat(MUTATION_COUNT) {
            val mutated = mutateString(base, rng)
            val parsed =
                try {
                    RuntimeProfileCodec.fromYaml(mutated)
                } catch (_: SbobFailureException) {
                    rejected++
                    return@repeat
                } catch (_: IllegalArgumentException) {
                    rejected++
                    return@repeat
                } catch (_: org.snakeyaml.engine.v2.exceptions.YamlEngineException) {
                    rejected++
                    return@repeat
                }
            assertEquals(parsed, RuntimeProfileCodec.fromYaml(RuntimeProfileCodec.toYaml(parsed)))
        }
        assertTrue(rejected > 0, "Expected malformed YAML mutations to fail closed")
    }

    private fun randomDocument(
        idx: Int,
        rng: Random,
    ): RuntimeProfileDocument {
        val syscalls = listOf("openat", "read", "write", "close", "futex").filter { rng.nextBoolean() }.sorted()
        val opens =
            listOf("/etc/hosts", "/tmp/data.txt", "/var/log/app.log")
                .filter { rng.nextBoolean() }
                .map { path ->
                    RuntimeProfileDocument.OpenCall(
                        path = path,
                        flags = if (rng.nextBoolean()) listOf("O_RDONLY") else listOf("O_RDWR", "O_CREAT"),
                        processes = if (rng.nextBoolean()) emptyList() else listOf("java"),
                    )
                }
        val execs =
            if (rng.nextBoolean()) {
                listOf(RuntimeProfileDocument.ExecCall(path = "/usr/bin/java", args = listOf("-version")))
            } else {
                emptyList()
            }
        val annotations =
            buildMap {
                put("example.com/run", "run-$idx")
                if (rng.nextBoolean()) put("example.com/tier", "host")
            }
        return RuntimeProfileDocument(
            metadata = RuntimeProfileDocument.Metadata(name = "profile-$idx", annotations = annotations),
            spec =
                RuntimeProfileDocument.Spec(
                    syscalls = syscalls,
                    opens = opens,
                    execs = execs,
                    architectures = if (rng.nextBoolean()) listOf("amd64") else listOf("amd64", "arm64"),
                ),
        )
    }

    private fun mutateString(
        input: String,
        rng: Random,
    ): String {
        if (input.isEmpty()) return input
        val chars = input.toCharArray()
        when (rng.nextInt(3)) {
            0 -> chars[rng.nextInt(chars.size)] = listOf(':', '[', ']', '{', '}', '\n', '\t')[rng.nextInt(7)]
            1 -> return input.substring(0, rng.nextInt(input.length))
            else -> return input + "\nunknownField: [1, 2"
        }
        return String(chars)
    }

    private companion object {
        const val SEED = 0x5B0B_6A02L
        const val DOC_COUNT = 200
        const val MUTATION_COUNT = 200
    }
}
