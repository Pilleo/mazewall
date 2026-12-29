package io.mazewall.sbob.cli.internal

import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal data class ParsedCliArgs(
    val subcommand: String,
    val singleFlags: Map<String, String>,
    val multiFlags: Map<String, List<String>>,
    val booleanFlags: Set<String>,
    val seenBooleanFlags: Set<String> = booleanFlags,
) {
    fun requiredSingle(flag: String): String =
        singleFlags[flag]?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("Missing required flag '--$flag' for command '$subcommand'")

    fun optionalSingle(flag: String): String? = singleFlags[flag]

    fun multi(flag: String): List<String> = multiFlags[flag].orEmpty()

    fun hasFlag(flag: String): Boolean = flag in booleanFlags

    fun hasSeenFlag(flag: String): Boolean = flag in seenBooleanFlags
}

internal object CliArgsParser {
    private val repeatableFlags =
        setOf(
            "adapter-jar",
            "app-package",
            "classes-dir",
            "dependency-jar",
            "extra-sinks",
            "metadata-repo",
            "observe-report",
            "profile",
            "report",
            "target",
        )
    private val perCommandRepeatableFlags: Map<String, Set<String>> =
        mapOf(
            "xray-compare" to setOf("jar"),
        )
    private val switchFlags =
        setOf(
            "allow-partial",
            "assert-vendor",
            "fail-on-escalation",
            "fail-on-escape",
            "help",
            "no-builtin-library-summaries",
            "require-readonly-mount",
            "update-baseline",
        )
    private val generatorFlags =
        setOf(
            "adapter-jar",
            "app-package",
            "assert-vendor",
            "container-jar-path",
            "embed-framework-properties",
            "entry-class",
            "library-capabilities",
            "metadata-repo",
            "native-binary-path",
            "no-builtin-library-summaries",
            "observe-report",
            "packaging-layout",
            "profile",
            "profile-name",
            "reference-date",
            "start-class",
            "target-jdk-home",
            "waivers",
        )
    private val universeFlags = setOf("jar", "extracted-root", "classpath-dir", "classes-dir", "dependency-jar")

    private val allowedFlagsByCommand: Map<String, Set<String>> =
        mapOf(
            "generate" to (universeFlags + generatorFlags + "output-dir"),
            "explain" to (universeFlags + generatorFlags + setOf("format", "max-witnesses", "output", "sink-sites-out", "target")),
            "diff" to setOf("baseline", "candidate", "fail-on-escalation", "format", "output"),
            "reconcile" to (
                universeFlags + generatorFlags +
                    setOf(
                        "admission-draft-out",
                        "container",
                        "fail-on-escape",
                        "format",
                        "min-coverage",
                        "min-steady-state-coverage",
                        "output",
                        "profile-doc",
                        "sink-sites",
                        "sink-sites-out",
                        "trace",
                    )
            ),
            "xray" to setOf(
                "allow-partial",
                "app-package",
                "dir",
                "entry-class",
                "extra-sinks",
                "format",
                "html-out",
                "image",
                "image-tag",
                "jar",
                "json-out",
                "markdown-out",
                "max-witnesses",
                "output",
                "platform",
                "rootfs-dir",
                "target-jdk-home",
                "text-out",
            ),
            "xray-diff" to setOf(
                "allow-partial",
                "app-package",
                "baseline",
                "candidate",
                "dir",
                "entry-class",
                "extra-sinks",
                "fail-on-escalation",
                "format",
                "github-summary",
                "image",
                "image-tag",
                "jar",
                "json-out",
                "markdown-out",
                "max-witnesses",
                "output",
                "platform",
                "policy",
                "rootfs-dir",
                "sarif-out",
                "target-jdk-home",
                "text-out",
                "update-baseline",
                "write-candidate",
            ),
            "xray-compare" to setOf(
                "allow-partial",
                "extra-sinks",
                "format",
                "jar",
                "json-out",
                "markdown-out",
                "max-witnesses",
                "output",
                "report",
                "target-jdk-home",
                "text-out",
            ),
            "seal-jar" to (generatorFlags + setOf("input-jar", "output-jar")),
            "seal-classpath-dir" to (generatorFlags + setOf("input-dir", "output-dir")),
            "seal-native" to (
                generatorFlags +
                    setOf("classes-dir", "dependency-jar", "detached-seal", "input-binary", "objcopy", "output-binary", "sbob-dir")
            ),
            "generate-library" to setOf(
                "baseline",
                "fail-on-escalation",
                "input-jar",
                "metadata-repo",
                "module",
                "output",
                "target-jdk-home",
                "version",
                "waivers",
            ),
            "seal-library" to setOf("input-jar", "metadata-repo", "module", "output-jar", "target-jdk-home", "version", "waivers"),
            "attach-signature" to setOf("input-jar", "output-jar", "sigstore-bundle"),
            "verify-digest" to setOf("classpath-dir", "detached-seal", "extracted-root", "jar", "native-binary", "require-readonly-mount"),
            "benchmark-graalvm" to (universeFlags + generatorFlags + "output-json"),
            "print-jlink" to (generatorFlags + setOf("jar", "jlink-output", "sbob-jvm")),
        )

    private class ParseState(
        val subcommand: String,
        val allowedFlags: Set<String>?,
    ) {
        val singles = linkedMapOf<String, String>()
        val multis = linkedMapOf<String, MutableList<String>>()
        val switches = linkedSetOf<String>()
        val seenSwitches = linkedSetOf<String>()
    }

    fun parse(args: List<String>): ParsedCliArgs {
        require(args.isNotEmpty()) {
            "Expected subcommand: ${allowedFlagsByCommand.keys.joinToString(" | ")}"
        }
        val first = args.first()
        if (first == "--help" || first == "-h") {
            return ParsedCliArgs("help", emptyMap(), emptyMap(), setOf("help"))
        }
        val allowed = allowedFlagsByCommand[first]
        val state = ParseState(first, allowed)
        var index = 1
        while (index < args.size) {
            index += consumeToken(args[index], args.getOrNull(index + 1), state)
        }
        require(allowed != null || "help" in state.switches) { "Unknown subcommand '$first'" }
        return ParsedCliArgs(state.subcommand, state.singles, state.multis, state.switches, state.seenSwitches.toSet())
    }

    private fun consumeToken(
        token: String,
        next: String?,
        state: ParseState,
    ): Int {
        if (token == "-h") {
            recordSwitch("help", true, state)
            return 1
        }
        require(token.startsWith("--") && token.length > 2) { "Unexpected positional or malformed argument '$token'" }
        val body = token.removePrefix("--")
        val eqIdx = body.indexOf('=')
        require(eqIdx != 0) { "Malformed flag '$token'" }
        return if (eqIdx > 0) {
            consumeAssignedToken(body.substring(0, eqIdx), body.substring(eqIdx + 1), state)
        } else {
            consumeBareFlag(body, next, state)
        }
    }

    private fun consumeAssignedToken(
        name: String,
        value: String,
        state: ParseState,
    ): Int {
        validateFlagAllowed(name, state)
        if (name in switchFlags) {
            recordSwitch(name, parseStrictSwitchValue(name, value), state)
        } else {
            require(value.isNotEmpty()) { "Flag '--$name' requires a non-empty value" }
            storeValue(name, value, state)
        }
        return 1
    }

    private fun consumeBareFlag(
        name: String,
        next: String?,
        state: ParseState,
    ): Int {
        validateFlagAllowed(name, state)
        if (name in switchFlags) {
            recordSwitch(name, true, state)
            return 1
        }
        val value = next ?: throw IllegalArgumentException("Flag '--$name' requires a value")
        require(value.isNotEmpty() && !value.startsWith("--")) {
            "Flag '--$name' requires a non-empty value (got '$value')"
        }
        storeValue(name, value, state)
        return 2
    }

    private fun validateFlagAllowed(
        name: String,
        state: ParseState,
    ) {
        if (name == "help") {
            return
        }
        val allowed = state.allowedFlags ?: return
        require(name in allowed) {
            "Unknown or unsupported flag '--$name' for command '${state.subcommand}'"
        }
    }

    private fun parseStrictSwitchValue(
        name: String,
        raw: String,
    ): Boolean =
        when (raw.lowercase(Locale.ROOT)) {
            "true" -> true
            "false" -> false
            else -> throw IllegalArgumentException("Flag '--$name' expects 'true' or 'false', got '$raw'")
        }

    private fun recordSwitch(
        name: String,
        enabled: Boolean,
        state: ParseState,
    ) {
        require(state.seenSwitches.add(name)) {
            "Duplicate flag '--$name' for command '${state.subcommand}'"
        }
        if (enabled) {
            state.switches.add(name)
        }
    }

    private fun storeValue(
        name: String,
        value: String,
        state: ParseState,
    ) {
        val repeatable = name in repeatableFlags || name in perCommandRepeatableFlags[state.subcommand].orEmpty()
        if (repeatable) {
            state.multis.computeIfAbsent(name) { mutableListOf() }.add(value)
        } else {
            require(name !in state.singles) {
                "Duplicate flag '--$name' for command '${state.subcommand}'"
            }
            state.singles[name] = value
        }
    }
}
