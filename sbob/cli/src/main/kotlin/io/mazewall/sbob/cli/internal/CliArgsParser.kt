package io.mazewall.sbob.cli.internal

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal data class ParsedCliArgs(
    val subcommand: String,
    val singleFlags: Map<String, String>,
    val multiFlags: Map<String, List<String>>,
    val booleanFlags: Set<String>,
) {
    fun requiredSingle(flag: String): String =
        singleFlags[flag]?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("Missing required flag '--$flag' for command '$subcommand'")

    fun optionalSingle(flag: String): String? = singleFlags[flag]

    fun multi(flag: String): List<String> = multiFlags[flag].orEmpty()

    fun hasFlag(flag: String): Boolean = flag in booleanFlags || singleFlags[flag]?.equals("true", ignoreCase = true) == true
}

internal object CliArgsParser {
    private val repeatableFlags = setOf("adapter-jar", "app-package", "classes-dir", "dependency-jar", "metadata-repo", "observe-report", "profile", "target")
    private val switchFlags =
        setOf(
            "allow-partial",
            "assert-vendor",
            "fail-on-escalation",
            "fail-on-escape",
            "help",
            "no-builtin-library-summaries",
            "require-readonly-mount",
        )

    fun parse(args: List<String>): ParsedCliArgs {
        require(args.isNotEmpty()) {
            "Expected subcommand: generate | explain | diff | reconcile | xray | xray-diff | seal-jar | seal-classpath-dir | seal-native | " +
                "generate-library | seal-library | attach-signature | verify-digest | benchmark-graalvm | print-jlink"
        }
        val subcommand = args.first()
        val singles = linkedMapOf<String, String>()
        val multis = linkedMapOf<String, MutableList<String>>()
        val switches = linkedSetOf<String>()

        var index = 1
        while (index < args.size) {
            val token = args[index]
            index += consumeToken(token, args.getOrNull(index + 1), singles, multis, switches)
        }
        return ParsedCliArgs(subcommand, singles, multis, switches)
    }

    private fun consumeToken(
        token: String,
        next: String?,
        singles: MutableMap<String, String>,
        multis: MutableMap<String, MutableList<String>>,
        switches: MutableSet<String>,
    ): Int {
        require(token.startsWith("--") && token.length > 2) { "Unexpected positional or malformed argument '$token'" }
        val body = token.removePrefix("--")
        val eqIdx = body.indexOf('=')
        if (eqIdx > 0) {
            val name = body.substring(0, eqIdx)
            val value = body.substring(eqIdx + 1)
            storeValue(name, value, singles, multis)
            return 1
        }
        if (body in switchFlags) {
            switches.add(body)
            return 1
        }
        val value = next ?: throw IllegalArgumentException("Flag '--$body' requires a value")
        storeValue(body, value, singles, multis)
        return 2
    }

    private fun storeValue(
        name: String,
        value: String,
        singles: MutableMap<String, String>,
        multis: MutableMap<String, MutableList<String>>,
    ) {
        if (name in repeatableFlags) {
            multis.computeIfAbsent(name) { mutableListOf() }.add(value)
        } else {
            singles[name] = value
        }
    }
}
