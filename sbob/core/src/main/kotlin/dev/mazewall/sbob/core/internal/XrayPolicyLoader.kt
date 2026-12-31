package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayPolicy
import dev.mazewall.sbob.core.XrayPolicyIgnoreRule
import dev.mazewall.sbob.core.XrayRiskFlag
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.util.Collections
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Strict, bounded YAML loader and wildcard matcher for [XrayPolicy]. */
internal object XrayPolicyLoader {
    internal const val MAX_POLICY_BYTES: Long = 1L * 1024L * 1024L
    private const val SUPPORTED_VERSION = 1
    private const val POLICY_LABEL = "X-Ray policy"
    private const val EFFECT_PREFIX = "JVM_EFFECT_"
    internal const val ENV_READ_CAPABILITY: String = "ENV_READ"

    private val allowedTopLevelKeys = setOf("version", "ignore", "omitPaths")
    private val allowedRuleKeys = setOf("artifact", "capabilities", "reason")

    private val effectByExactOrShort: Map<String, String> =
        buildMap {
            for (effect in JvmEffect.entries) {
                put(effect.name, effect.name)
                put(effect.name.removePrefix(EFFECT_PREFIX), effect.name)
            }
        }

    private val riskFlagNames: Set<String> = XrayRiskFlag.entries.mapTo(HashSet()) { it.name }

    private val shorthandExpansions: Map<String, Set<String>> =
        mapOf(
            "NET" to
                setOf(
                    JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name,
                    JvmEffect.JVM_EFFECT_NET_BIND_LISTEN.name,
                    JvmEffect.JVM_EFFECT_NET_ACCEPT.name,
                    JvmEffect.JVM_EFFECT_NET_DATAGRAM.name,
                    JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET.name,
                ),
            "FS" to
                setOf(
                    JvmEffect.JVM_EFFECT_FS_READ.name,
                    JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE.name,
                ),
            "NATIVE" to
                setOf(
                    JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD.name,
                    JvmEffect.JVM_EFFECT_FFI_DOWNCALL.name,
                ),
            "EXEC" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC.name),
            "PROCESS" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC.name),
            "ENV" to setOf(ENV_READ_CAPABILITY),
        )

    fun readYaml(path: Path): XrayPolicy {
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (_: NoSuchFileException) {
                failPolicy(path.toString(), "missing policy file")
            } catch (ex: IOException) {
                failPolicy(path.toString(), "failed to stat policy file: ${ex.message.orEmpty()}", ex)
            }
        if (attrs.isSymbolicLink) {
            failPolicy(path.toString(), "refusing symlink policy file")
        }
        if (!attrs.isRegularFile) {
            failPolicy(path.toString(), "policy path is not a regular file")
        }
        if (attrs.size() > MAX_POLICY_BYTES) {
            failPolicy(path.toString(), "file size (${attrs.size()} bytes) exceeds limit ($MAX_POLICY_BYTES bytes)")
        }
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((MAX_POLICY_BYTES + 1L).toInt())
                }
            } catch (ex: IOException) {
                failPolicy(path.toString(), "failed to read policy file: ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > MAX_POLICY_BYTES) {
            failPolicy(path.toString(), "file exceeds limit ($MAX_POLICY_BYTES bytes)")
        }
        val text = decodeStrictUtf8(path.toString(), bytes)
        return parseYaml(text, path.toString())
    }

    fun parseYaml(
        rawYaml: String,
        sourcePath: String = "<policy>",
    ): XrayPolicy {
        val byteLen = XrayReportJsonCodec.utf8ByteLengthBounded(rawYaml, MAX_POLICY_BYTES)
        if (byteLen > MAX_POLICY_BYTES) {
            failPolicy(sourcePath, "payload ($byteLen bytes) exceeds limit ($MAX_POLICY_BYTES bytes)")
        }
        val docs = BoundedYamlConfigLoader.parseDocuments(rawYaml, sourcePath, POLICY_LABEL)
        if (docs.size != 1) {
            failPolicy(sourcePath, "expected exactly 1 YAML document (got ${docs.size})")
        }
        val root =
            docs[0] as? Map<*, *>
                ?: failPolicy(sourcePath, "root document must be a YAML mapping")
        validateAllowedKeys(root, allowedTopLevelKeys, sourcePath, "top-level")
        validateVersion(root["version"], sourcePath)
        val ignoreRules = parseIgnoreRules(root, sourcePath)
        val omitPaths = parseOmitPaths(root, sourcePath)
        return XrayPolicy(version = SUPPORTED_VERSION, ignoreRules = ignoreRules, omitPaths = omitPaths)
    }

    /**
     * Non-backtracking two-pointer `*` wildcard matcher running in O(n*m) worst-case time and O(1) space.
     * Avoids regex compilation and eliminates catastrophic backtracking (ReDoS).
     */
    fun matchesGlob(
        pattern: String,
        text: String,
    ): Boolean {
        var pi = 0
        var ti = 0
        var starIdx = -1
        var matchIdx = 0
        while (ti < text.length) {
            when {
                pi < pattern.length && pattern[pi] == text[ti] -> {
                    pi++
                    ti++
                }
                pi < pattern.length && pattern[pi] == '*' -> {
                    starIdx = pi
                    matchIdx = ti
                    pi++
                }
                starIdx != -1 -> {
                    pi = starIdx + 1
                    matchIdx++
                    ti = matchIdx
                }
                else -> return false
            }
        }
        while (pi < pattern.length && pattern[pi] == '*') {
            pi++
        }
        return pi == pattern.length
    }

    private fun decodeStrictUtf8(
        sourcePath: String,
        bytes: ByteArray,
    ): String =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (ex: CharacterCodingException) {
            failPolicy(sourcePath, "invalid UTF-8 encoding: ${ex.message.orEmpty()}", ex)
        }

    private fun validateAllowedKeys(
        map: Map<*, *>,
        allowed: Set<String>,
        sourcePath: String,
        scope: String,
    ) {
        for (rawKey in map.keys) {
            val key =
                rawKey as? String
                    ?: failPolicy(sourcePath, "$scope key must be a string")
            if (key !in allowed) {
                failPolicy(sourcePath, "unknown $scope key '$key'")
            }
        }
    }

    private fun validateVersion(
        rawVersion: Any?,
        sourcePath: String,
    ) {
        if (rawVersion !is Int || rawVersion != SUPPORTED_VERSION) {
            failPolicy(sourcePath, "unsupported or missing policy version (expected integer $SUPPORTED_VERSION)")
        }
    }

    private fun parseIgnoreRules(
        root: Map<*, *>,
        sourcePath: String,
    ): List<XrayPolicyIgnoreRule> {
        if (!root.containsKey("ignore")) return emptyList()
        val rawList =
            root["ignore"] as? List<*>
                ?: failPolicy(sourcePath, "'ignore' must be a list of rule mappings")
        return rawList.mapIndexed { idx, item -> parseSingleRule(item, sourcePath, idx) }
    }

    private fun parseSingleRule(
        item: Any?,
        sourcePath: String,
        index: Int,
    ): XrayPolicyIgnoreRule {
        val ctx = "ignore[$index]"
        val map =
            item as? Map<*, *>
                ?: failPolicy(sourcePath, "'$ctx' must be a mapping")
        validateAllowedKeys(map, allowedRuleKeys, sourcePath, ctx)
        val artifact = requireSafeNonBlankString(map["artifact"], sourcePath, "$ctx.artifact")
        val reason = requireSafeNonBlankString(map["reason"], sourcePath, "$ctx.reason")
        val capabilities = parseCapabilities(map["capabilities"], sourcePath, "$ctx.capabilities")
        return XrayPolicyIgnoreRule(
            artifactPattern = artifact,
            capabilities = capabilities,
            reason = reason,
        )
    }

    private fun parseCapabilities(
        raw: Any?,
        sourcePath: String,
        ctx: String,
    ): Set<String> {
        val rawList =
            raw as? List<*>
                ?: failPolicy(sourcePath, "'$ctx' must be a non-empty list of capability names")
        if (rawList.isEmpty()) {
            failPolicy(sourcePath, "'$ctx' must not be empty")
        }
        val expanded = TreeSet<String>()
        rawList.forEachIndexed { idx, entry ->
            val token = requireSafeNonBlankString(entry, sourcePath, "$ctx[$idx]")
            if (token != token.trim()) {
                failPolicy(sourcePath, "'$ctx[$idx]' must not have leading or trailing whitespace")
            }
            expanded.addAll(expandCapabilityToken(token, sourcePath, "$ctx[$idx]"))
        }
        return Collections.unmodifiableSet(expanded)
    }

    private fun expandCapabilityToken(
        token: String,
        sourcePath: String,
        ctx: String,
    ): Set<String> {
        shorthandExpansions[token]?.let { return it }
        effectByExactOrShort[token]?.let { return setOf(it) }
        if (token in riskFlagNames) return setOf(token)
        failPolicy(sourcePath, "unrecognized capability '$token' at '$ctx'")
    }

    private fun parseOmitPaths(
        root: Map<*, *>,
        sourcePath: String,
    ): List<String> {
        if (!root.containsKey("omitPaths")) return emptyList()
        val rawList =
            root["omitPaths"] as? List<*>
                ?: failPolicy(sourcePath, "'omitPaths' must be a list of glob strings")
        return rawList.mapIndexed { idx, entry ->
            requireSafeNonBlankString(entry, sourcePath, "omitPaths[$idx]")
        }
    }

    private fun requireSafeNonBlankString(
        raw: Any?,
        sourcePath: String,
        ctx: String,
    ): String {
        val value =
            raw as? String
                ?: failPolicy(sourcePath, "'$ctx' must be a non-blank string")
        if (value.isBlank()) {
            failPolicy(sourcePath, "'$ctx' must not be blank")
        }
        if (value.any(MarkdownSanitizer::isControlOrBidiChar)) {
            failPolicy(sourcePath, "'$ctx' must not contain control or BiDi characters")
        }
        return value
    }

    private fun failPolicy(
        sourcePath: String,
        detail: String,
        cause: Throwable? = null,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Invalid $POLICY_LABEL '$sourcePath': $detail",
            cause = cause,
        )
}
