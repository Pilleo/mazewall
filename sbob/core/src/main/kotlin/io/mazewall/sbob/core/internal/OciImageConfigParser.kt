package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayImageContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Secret-safe parser for OCI/Docker image `config.json` payloads. Extracts only env variable names,
 * redacted JVM command flags, shell-wrapper detection, root-user status, and referenced agent/jar paths.
 */
internal object OciImageConfigParser {
    private val jvmOptionsEnvVars =
        setOf("JAVA_TOOL_OPTIONS", "JAVA_OPTS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CATALINA_OPTS")
    private val shellExecutables =
        setOf("sh", "bash", "ash", "dash", "/bin/sh", "/bin/bash", "/bin/ash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash")
    private val shellCFlagRegex = Regex("""^-[a-zA-Z]*c$""")
    private val jarArgRegex = Regex("""-jar\s+(?:"([^"]+)"|'([^']+)'|(\S+))""")
    private val agentArgRegex = Regex("""-javaagent:([^\s=,"']+)""")
    private val agentLibArgRegex = Regex("""-agentlib:([^\s=,"']+)""")
    private val agentPathArgRegex = Regex("""-agentpath:([^\s=,"']+)""")
    private val bootCpArgRegex = Regex("""(-Xbootclasspath(?:/[ap])?):([^\s,"']+)""")
    private val nativeAccessArgRegex = Regex("""--enable-native-access=([^\s,"']+)""")
    private val quotedWholeFlagRegex =
        Regex("""(["'])(-(?:D[^\s="']+|(?:javaagent|agentlib|agentpath):[^\s="']+))=([^"']*)\1""")
    private val inlineSensitiveFlagRegex =
        Regex("""(-(D[^\s="']+|(?:javaagent|agentlib|agentpath):[^\s="']+))=("[^"]*"|'[^']*'|[^\s"']+)""")
    private val directSensitivePrefixes = listOf("-D", "-javaagent:", "-agentlib:", "-agentpath:")
    private val shellSeparatorTokens = listOf(" -", ";", "&&", "||", "\n")

    internal data class ParsedImageConfig(
        val context: XrayImageContext,
        val javaAgentPaths: List<String>,
        val agentLibNames: List<String>,
        val bootClasspathPaths: List<String>,
        val launchJarPath: String?,
        val agentPaths: List<String> = emptyList(),
        val workingDir: String? = null,
    )

    private class FlagCollector {
        val sanitizedFlags = TreeSet<String>()
        val javaAgentPaths = LinkedHashSet<String>()
        val agentLibNames = LinkedHashSet<String>()
        val agentPaths = LinkedHashSet<String>()
        val bootClasspathPaths = LinkedHashSet<String>()
        var launchJarPath: String? = null

        fun inspectTokens(tokens: List<String>) {
            var idx = 0
            while (idx < tokens.size) {
                val tok = tokens[idx]
                when {
                    tok.startsWith("-javaagent:") -> recordJavaAgent(tok.removePrefix("-javaagent:"))
                    tok.startsWith("-agentlib:") -> recordAgentLib(tok.removePrefix("-agentlib:"))
                    tok.startsWith("-agentpath:") -> recordAgentPath(tok.removePrefix("-agentpath:"))
                    tok.startsWith("-Xbootclasspath:") ||
                        tok.startsWith("-Xbootclasspath/a:") ||
                        tok.startsWith("-Xbootclasspath/p:") -> recordBootCp(tok)
                    tok.startsWith("--enable-native-access=") -> sanitizedFlags.add(tok)
                    tok == "--enable-native-access" && idx + 1 < tokens.size -> {
                        sanitizedFlags.add("--enable-native-access=${tokens[idx + 1]}")
                        idx++
                    }
                    tok == "-XX:+EnableDynamicAgentLoading" -> sanitizedFlags.add(tok)
                    tok == "-jar" && idx + 1 < tokens.size && launchJarPath == null -> {
                        launchJarPath = tokens[idx + 1]
                        idx++
                    }
                }
                idx++
            }
        }

        fun inspectShellSnippet(snippet: String) {
            agentArgRegex.findAll(snippet).forEach { recordJavaAgent(it.groupValues[1]) }
            agentLibArgRegex.findAll(snippet).forEach { recordAgentLib(it.groupValues[1]) }
            agentPathArgRegex.findAll(snippet).forEach { recordAgentPath(it.groupValues[1]) }
            bootCpArgRegex.findAll(snippet).forEach { recordBootCp("${it.groupValues[1]}:${it.groupValues[2]}") }
            nativeAccessArgRegex.findAll(snippet).forEach { sanitizedFlags.add(it.value) }
            if (snippet.contains("-XX:+EnableDynamicAgentLoading")) {
                sanitizedFlags.add("-XX:+EnableDynamicAgentLoading")
            }
            if (launchJarPath == null) {
                jarArgRegex.find(snippet)?.let { match ->
                    launchJarPath = match.groupValues.drop(1).firstOrNull { it.isNotEmpty() }
                }
            }
        }

        private fun recordJavaAgent(raw: String) {
            val path = raw.substringBefore('=')
            if (path.isNotEmpty()) {
                javaAgentPaths.add(path)
                sanitizedFlags.add("-javaagent:$path")
            }
        }

        private fun recordAgentLib(raw: String) {
            val name = raw.substringBefore('=')
            if (name.isNotEmpty()) {
                agentLibNames.add(name)
                sanitizedFlags.add("-agentlib:$name")
            }
        }

        private fun recordAgentPath(raw: String) {
            val path = raw.substringBefore('=')
            if (path.isNotEmpty()) {
                agentPaths.add(path)
                sanitizedFlags.add("-agentpath:$path")
            }
        }

        private fun recordBootCp(token: String) {
            val sep = token.indexOf(':')
            if (sep <= 0 || sep == token.lastIndex) return
            val prefix = token.substring(0, sep)
            val rawPaths = token.substring(sep + 1)
            sanitizedFlags.add("$prefix:$rawPaths")
            rawPaths.split(':').filter { it.isNotEmpty() }.forEach { bootClasspathPaths.add(it) }
        }
    }

    fun parse(
        jsonText: String,
        imageFormat: String,
        platform: String?,
        imageDigest: String?,
    ): ParsedImageConfig {
        val root =
            try {
                Json.parseToJsonElement(jsonText).jsonObject
            } catch (_: SerializationException) {
                JsonObject(emptyMap())
            } catch (_: IllegalArgumentException) {
                JsonObject(emptyMap())
            }
        val configObj = root["config"] as? JsonObject ?: JsonObject(emptyMap())
        val rawEntrypoint = stringArray(configObj, "Entrypoint")
        val rawCmd = stringArray(configObj, "Cmd")
        val rawEnv = stringArray(configObj, "Env")
        val workingDir = (configObj["WorkingDir"] as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
        val user = (configObj["User"] as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
        val runsAsRoot = isRootUser(user)
        val collector = FlagCollector()

        val envNames = TreeSet<String>()
        for (entry in rawEnv) {
            val eqIdx = entry.indexOf('=')
            val name = if (eqIdx >= 0) entry.substring(0, eqIdx) else entry
            if (name.isNotBlank()) envNames.add(name)
            if (eqIdx > 0 && name in jvmOptionsEnvVars) {
                val value = entry.substring(eqIdx + 1)
                collector.inspectTokens(tokenizeShellLike(value))
                collector.inspectShellSnippet(value)
            }
        }

        val combinedCmd = rawEntrypoint + rawCmd
        val shellWrapped = isShellWrapped(rawEntrypoint, rawCmd)
        collector.inspectTokens(combinedCmd)
        if (shellWrapped) {
            combinedCmd.forEach { collector.inspectShellSnippet(it) }
        }

        val context =
            XrayImageContext(
                imageFormat = imageFormat,
                platform = platform,
                imageDigest = imageDigest,
                user = user,
                runsAsRoot = runsAsRoot,
                entrypoint = rawEntrypoint.map(::redactJvmPropertyValue),
                cmd = rawCmd.map(::redactJvmPropertyValue),
                shellWrappedEntrypoint = shellWrapped,
                envVarNames = envNames.toList(),
                detectedJvmFlags = collector.sanitizedFlags.toList(),
            )
        return ParsedImageConfig(
            context = context,
            javaAgentPaths = collector.javaAgentPaths.sorted(),
            agentLibNames = collector.agentLibNames.sorted(),
            bootClasspathPaths = collector.bootClasspathPaths.sorted(),
            launchJarPath = collector.launchJarPath,
            agentPaths = collector.agentPaths.sorted(),
            workingDir = workingDir,
        )
    }

    internal fun redactJvmPropertyValue(token: String): String {
        val directPrefix = directSensitivePrefixes.firstOrNull { token.startsWith(it) }
        if (directPrefix != null && shellSeparatorTokens.none { token.contains(it) }) {
            val eqIdx = token.indexOf('=')
            if (eqIdx > directPrefix.length) {
                return "${token.substring(0, eqIdx)}=<redacted>"
            }
        }
        val step1 =
            quotedWholeFlagRegex.replace(token) { match ->
                "${match.groupValues[1]}${match.groupValues[2]}=<redacted>${match.groupValues[1]}"
            }
        return inlineSensitiveFlagRegex.replace(step1) { match ->
            "${match.groupValues[1]}=<redacted>"
        }
    }

    internal fun tokenizeShellLike(raw: String): List<String> {
        val tokens = ArrayList<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var idx = 0
        while (idx < raw.length) {
            val ch = raw[idx]
            when {
                quote != null -> {
                    if (ch == quote) quote = null else cur.append(ch)
                }
                ch == '\'' || ch == '"' -> quote = ch
                ch.isWhitespace() -> {
                    if (cur.isNotEmpty()) {
                        tokens.add(cur.toString())
                        cur.clear()
                    }
                }
                else -> cur.append(ch)
            }
            idx++
        }
        if (cur.isNotEmpty()) tokens.add(cur.toString())
        return tokens
    }

    private fun isShellWrapped(
        entrypoint: List<String>,
        cmd: List<String>,
    ): Boolean {
        val firstEntry = entrypoint.firstOrNull()
        val firstCmd = cmd.firstOrNull()
        val entryIsShell = firstEntry != null && firstEntry in shellExecutables
        val cmdIsShell = entrypoint.isEmpty() && firstCmd != null && firstCmd in shellExecutables
        if (!entryIsShell && !cmdIsShell) return false
        val activeArgs = if (entryIsShell) entrypoint.drop(1) + cmd else cmd.drop(1)
        val hasShellCFlag = activeArgs.any { shellCFlagRegex.matches(it) }
        val runsScriptFile = activeArgs.firstOrNull()?.let { !it.startsWith('-') } == true
        return hasShellCFlag || runsScriptFile || (entryIsShell && entrypoint.size == 1)
    }

    private fun isRootUser(user: String?): Boolean {
        if (user.isNullOrBlank()) return true
        val trimmed = user.trim()
        return trimmed == "0" || trimmed == "root" || trimmed.startsWith("0:") || trimmed.startsWith("root:")
    }

    private fun stringArray(
        obj: JsonObject,
        key: String,
    ): List<String> {
        val arr = obj[key] as? JsonArray ?: return emptyList()
        return arr.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
    }
}
