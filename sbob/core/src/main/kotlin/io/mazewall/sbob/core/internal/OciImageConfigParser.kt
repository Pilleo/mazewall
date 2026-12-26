package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayImageContext
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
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
        setOf(
            "sh",
            "bash",
            "ash",
            "dash",
            "zsh",
            "/bin/sh",
            "/bin/bash",
            "/bin/ash",
            "/bin/dash",
            "/bin/zsh",
            "/usr/bin/sh",
            "/usr/bin/bash",
            "/usr/bin/ash",
            "/usr/bin/dash",
            "/usr/bin/zsh",
        )
    private val envWrappers = setOf("env", "/bin/env", "/usr/bin/env")
    private val envValueFlags = setOf("-u", "--unset", "-C", "--chdir", "-S", "--split-string")
    private val tiniWrappers = setOf("tini", "/sbin/tini", "/bin/tini", "/usr/bin/tini")
    private val tiniValueFlags = setOf("-e", "-p")
    private val dumbInitWrappers = setOf("dumb-init", "/sbin/dumb-init", "/bin/dumb-init", "/usr/bin/dumb-init")
    private val dumbInitValueFlags = setOf("-r", "--rewrite")
    private val busyboxWrappers = setOf("busybox", "/bin/busybox", "/usr/bin/busybox")
    private val shellCFlagRegex = Regex("""^-[a-zA-Z]*c$""")
    private val jarArgRegex = Regex("""-jar\s+(?:"([^"]+)"|'([^']+)'|(\S+))""")
    private val agentArgRegex = Regex("""-javaagent:([^\s=,"']+)""")
    private val agentLibArgRegex = Regex("""-agentlib:([^\s=,"']+)""")
    private val agentPathArgRegex = Regex("""-agentpath:([^\s=,"']+)""")
    private val bootCpArgRegex = Regex("""(-Xbootclasspath(?:/[ap])?):([^\s,"']+)""")
    private val nativeAccessArgRegex = Regex("""--enable-native-access=([^\s,"']+)""")
    private val directSensitivePrefixes = listOf("-D", "-javaagent:", "-agentlib:", "-agentpath:")
    private val shellSeparatorTokens = listOf(" -", ";", "&&", "||", "\n")
    private val snippetFlagHints =
        listOf("-javaagent:", "-agentlib:", "-agentpath:", "-Xbootclasspath", "--enable-native-access", "-XX:+EnableDynamicAgentLoading", "-jar ")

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
            } catch (ex: SerializationException) {
                throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, "Invalid container image config.json", cause = ex)
            } catch (ex: IllegalArgumentException) {
                throw SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, "Invalid container image config.json", cause = ex)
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
        combinedCmd.forEach { tok ->
            if (shellWrapped || (tok.any(Char::isWhitespace) && snippetFlagHints.any(tok::contains))) {
                collector.inspectShellSnippet(tok)
            }
        }

        val context =
            XrayImageContext(
                imageFormat = imageFormat,
                platform = platform,
                imageDigest = imageDigest,
                user = user,
                runsAsRoot = runsAsRoot,
                entrypoint = rawEntrypoint.map { redactJvmPropertyValue(it, isExecToken = !shellWrapped) },
                cmd = rawCmd.map { redactJvmPropertyValue(it, isExecToken = !shellWrapped) },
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

    internal fun redactJvmPropertyValue(
        token: String,
        isExecToken: Boolean = false,
    ): String {
        val directPrefix = directSensitivePrefixes.firstOrNull { token.startsWith(it) }
        if (directPrefix != null && (isExecToken || shellSeparatorTokens.none { token.contains(it) })) {
            val eqIdx = token.indexOf('=')
            if (eqIdx > directPrefix.length) {
                return "${token.substring(0, eqIdx)}=<redacted>"
            }
        }
        return redactShellSensitiveFlags(token)
    }

    private fun redactShellSensitiveFlags(token: String): String {
        val out = StringBuilder(token.length)
        var idx = 0
        while (idx < token.length) {
            val flagEnd = matchSensitiveFlagKeyEnd(token, idx)
            if (flagEnd != null) {
                val initialQuote = if (idx > 0 && (token[idx - 1] == '"' || token[idx - 1] == '\'')) token[idx - 1] else null
                out.append(token, idx, flagEnd).append("=<redacted>")
                idx = consumeShellValue(token, flagEnd + 1, initialQuote)
            } else {
                out.append(token[idx])
                idx++
            }
        }
        return out.toString()
    }

    private fun matchSensitiveFlagKeyEnd(
        token: String,
        start: Int,
    ): Int? {
        val prevOk = start == 0 || token[start - 1].isWhitespace() || token[start - 1] in "\"';"
        val prefix = if (token[start] == '-' && prevOk) directSensitivePrefixes.firstOrNull { token.startsWith(it, start) } else null
        val keyStart = if (prefix != null) start + prefix.length else -1
        val eqIdx = if (keyStart >= 0) token.indexOf('=', startIndex = keyStart) else -1
        return eqIdx.takeIf { eqIdx > keyStart && keyStart >= 0 && isCleanFlagKey(token.substring(keyStart, eqIdx)) }
    }

    private fun isCleanFlagKey(key: String): Boolean = key.none { it.isWhitespace() || it == '"' || it == '\'' }

    private fun consumeShellValue(
        token: String,
        start: Int,
        initialQuote: Char?,
    ): Int {
        var idx = start
        var quote: Char? = initialQuote
        while (idx < token.length) {
            val ch = token[idx]
            when {
                quote == '"' && ch == '\\' && idx + 1 < token.length -> idx += 2
                quote != null -> {
                    if (ch == quote) {
                        if (quote == initialQuote) return idx
                        quote = null
                    }
                    idx++
                }
                ch == '"' || ch == '\'' -> {
                    quote = ch
                    idx++
                }
                ch.isWhitespace() || ch == ';' || ch == '&' || ch == '|' -> return idx
                else -> idx++
            }
        }
        return idx
    }

    internal fun tokenizeShellLike(raw: String): List<String> {
        val tokens = ArrayList<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var idx = 0
        while (idx < raw.length) {
            val ch = raw[idx]
            when {
                quote == '"' && ch == '\\' && idx + 1 < raw.length -> {
                    cur.append(raw[idx + 1])
                    idx += 2
                    continue
                }
                quote != null -> if (ch == quote) quote = null else cur.append(ch)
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
        val unwrappedEntry = unwrapLaunchPrefixes(entrypoint)
        val unwrappedCmd = if (entrypoint.isEmpty()) unwrapLaunchPrefixes(cmd) else cmd
        val firstEntry = unwrappedEntry.firstOrNull()
        val firstCmd = unwrappedCmd.firstOrNull()
        val entryIsShell = firstEntry != null && firstEntry in shellExecutables
        val cmdIsShell = entrypoint.isEmpty() && firstCmd != null && firstCmd in shellExecutables
        if (!entryIsShell && !cmdIsShell) return false
        val activeArgs = if (entryIsShell) unwrappedEntry.drop(1) + cmd else unwrappedCmd.drop(1)
        val hasShellCFlag = activeArgs.any { shellCFlagRegex.matches(it) }
        val runsScriptFile = activeArgs.firstOrNull()?.let { !it.startsWith('-') } == true
        return hasShellCFlag || runsScriptFile || (entryIsShell && unwrappedEntry.size == 1)
    }

    private fun unwrapLaunchPrefixes(tokens: List<String>): List<String> {
        var idx = 0
        while (idx < tokens.size) {
            val head = tokens[idx]
            val next =
                when (head) {
                    in envWrappers -> skipWrapperArgs(tokens, idx + 1, envValueFlags, skipEnvAssignments = true)
                    in tiniWrappers -> skipWrapperArgs(tokens, idx + 1, tiniValueFlags, skipEnvAssignments = false)
                    in dumbInitWrappers -> skipWrapperArgs(tokens, idx + 1, dumbInitValueFlags, skipEnvAssignments = false)
                    in busyboxWrappers -> idx + 1
                    else -> return tokens.subList(idx, tokens.size)
                }
            if (next <= idx) return tokens.subList(idx, tokens.size)
            idx = next
        }
        return emptyList()
    }

    private fun skipWrapperArgs(
        tokens: List<String>,
        start: Int,
        valueFlags: Set<String>,
        skipEnvAssignments: Boolean,
    ): Int {
        var idx = start
        while (idx < tokens.size) {
            val tok = tokens[idx]
            when {
                tok == "--" -> return idx + 1
                tok in valueFlags -> idx += 2
                tok.startsWith('-') && tok.length > 1 -> idx++
                skipEnvAssignments && isEnvAssignmentToken(tok) -> idx++
                else -> return idx
            }
        }
        return idx
    }

    private fun isEnvAssignmentToken(token: String): Boolean {
        val eq = token.indexOf('=')
        return eq > 0 && (token[0].isLetter() || token[0] == '_')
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

    internal fun isJvmArtifactPath(path: String): Boolean =
        path.endsWith(".jar", ignoreCase = true) ||
            path.endsWith(".war", ignoreCase = true) ||
            path.endsWith(".class", ignoreCase = true)

    internal fun resolveConfigPaths(
        rootfs: OciImageReader.VirtualRootfs,
        parsedConfig: ParsedImageConfig,
        forceIncluded: MutableSet<String>,
        reportedSymlinkPaths: MutableSet<String>,
        gaps: MutableList<io.mazewall.sbob.core.XrayGuaranteeGap>,
    ): String? {
        val baseDir = parsedConfig.workingDir?.let { OciPathResolver.normalizeBaseDir(it) }.orEmpty()
        parsedConfig.javaAgentPaths.forEach {
            resolveExplicitConfigPath(rootfs, "-javaagent:$it", it, baseDir, forceIncluded, reportedSymlinkPaths, gaps)
        }
        parsedConfig.bootClasspathPaths.forEach {
            resolveExplicitConfigPath(rootfs, "-Xbootclasspath:$it", it, baseDir, forceIncluded, reportedSymlinkPaths, gaps)
        }
        parsedConfig.agentLibNames.forEach { agentLib -> gaps.add(nativeAgentGap("-agentlib:$agentLib", agentLib)) }
        parsedConfig.agentPaths.forEach { agentPath -> gaps.add(nativeAgentGap("-agentpath:$agentPath", agentPath)) }
        val launchJar = parsedConfig.launchJarPath ?: return null
        return resolveLaunchJarPath(rootfs, launchJar, baseDir, forceIncluded, reportedSymlinkPaths, gaps)
    }

    internal fun checkJvmSymlinks(
        rootfs: OciImageReader.VirtualRootfs,
        excludedRuntimeFiles: Set<String>,
        forceIncluded: Set<String>,
        reportedSymlinkPaths: Set<String>,
        gaps: MutableList<io.mazewall.sbob.core.XrayGuaranteeGap>,
    ) {
        for ((linkPath, _) in rootfs.virtualSymlinks) {
            if (!isJvmArtifactPath(linkPath) || linkPath in reportedSymlinkPaths) continue
            when (val res = OciPathResolver.resolveVirtualPath(rootfs, "/$linkPath")) {
                is OciImageReader.SymlinkResult.Resolved -> {
                    val target = res.virtualPath
                    if (target !in rootfs.virtualFiles && target !in excludedRuntimeFiles && target !in forceIncluded) {
                        gaps.add(brokenJvmSymlinkGap("/$linkPath", "Target '/$target' does not exist inside the image"))
                    }
                }
                is OciImageReader.SymlinkResult.Broken -> gaps.add(brokenJvmSymlinkGap("/$linkPath", res.reason))
                is OciImageReader.SymlinkResult.Escaped -> gaps.add(brokenJvmSymlinkGap("/$linkPath", "Symlink escapes image root to '${res.target}'"))
            }
        }
    }

    private fun resolveLaunchJarPath(
        rootfs: OciImageReader.VirtualRootfs,
        launchJar: String,
        baseDir: String,
        forceIncluded: MutableSet<String>,
        reportedSymlinkPaths: MutableSet<String>,
        gaps: MutableList<io.mazewall.sbob.core.XrayGuaranteeGap>,
    ): String? {
        val flagLabel = "-jar:$launchJar"
        val dedupKey = OciPathResolver.normalizeInitialPath(launchJar, baseDir) ?: launchJar
        return when (val res = OciPathResolver.resolveVirtualPath(rootfs, launchJar, baseDir)) {
            is OciImageReader.SymlinkResult.Resolved ->
                if (res.virtualPath in rootfs.virtualFiles) {
                    forceIncluded.add(res.virtualPath)
                    res.virtualPath
                } else {
                    gaps.add(unresolvedImagePathGap(flagLabel, "Launch JAR '$launchJar' did not resolve to a staged JVM artifact inside the image."))
                    null
                }
            is OciImageReader.SymlinkResult.Broken -> {
                if (reportedSymlinkPaths.add(dedupKey)) gaps.add(brokenJvmSymlinkGap(flagLabel, res.reason))
                gaps.add(unresolvedImagePathGap(flagLabel, "Launch JAR '$launchJar' could not be resolved: ${res.reason}"))
                null
            }
            is OciImageReader.SymlinkResult.Escaped -> {
                if (reportedSymlinkPaths.add(dedupKey)) gaps.add(brokenJvmSymlinkGap(flagLabel, "Symlink escapes image root to '${res.target}'"))
                gaps.add(unresolvedImagePathGap(flagLabel, "Launch JAR '$launchJar' escapes the image rootfs."))
                null
            }
        }
    }

    private fun resolveExplicitConfigPath(
        rootfs: OciImageReader.VirtualRootfs,
        flagLabel: String,
        rawPath: String,
        baseDir: String,
        forceIncluded: MutableSet<String>,
        reportedSymlinkPaths: MutableSet<String>,
        gaps: MutableList<io.mazewall.sbob.core.XrayGuaranteeGap>,
    ) {
        val dedupKey = OciPathResolver.normalizeInitialPath(rawPath, baseDir) ?: rawPath
        when (val res = OciPathResolver.resolveVirtualPath(rootfs, rawPath, baseDir)) {
            is OciImageReader.SymlinkResult.Resolved -> {
                if (res.virtualPath in rootfs.virtualFiles && isJvmArtifactPath(res.virtualPath)) {
                    forceIncluded.add(res.virtualPath)
                } else {
                    gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' did not resolve to a JAR/class artifact inside the image."))
                }
            }
            is OciImageReader.SymlinkResult.Broken -> {
                if (reportedSymlinkPaths.add(dedupKey)) gaps.add(brokenJvmSymlinkGap(flagLabel, res.reason))
                gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' could not be resolved: ${res.reason}"))
            }
            is OciImageReader.SymlinkResult.Escaped -> {
                if (reportedSymlinkPaths.add(dedupKey)) gaps.add(brokenJvmSymlinkGap(flagLabel, "Symlink escapes image root to '${res.target}'"))
                gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' escapes the image rootfs."))
            }
        }
    }

    private fun nativeAgentGap(
        subject: String,
        label: String,
    ): io.mazewall.sbob.core.XrayGuaranteeGap =
        io.mazewall.sbob.core.XrayGuaranteeGap(
            code = io.mazewall.sbob.core.XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
            severity = io.mazewall.sbob.core.XrayGuaranteeGapSeverity.WARNING,
            subject = subject,
            why = "Container JVM options attach native agent '$label'.",
            whatCannotBeGuaranteed = "Native agent libraries run machine code outside JVM bytecode visibility.",
        )

    private fun unresolvedImagePathGap(
        subject: String,
        why: String,
    ): io.mazewall.sbob.core.XrayGuaranteeGap =
        io.mazewall.sbob.core.XrayGuaranteeGap(
            code = io.mazewall.sbob.core.XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
            severity = io.mazewall.sbob.core.XrayGuaranteeGapSeverity.WARNING,
            subject = subject,
            why = why,
            whatCannotBeGuaranteed = "Code loaded via this JVM flag was not analyzed statically.",
        )

    internal fun brokenJvmSymlinkGap(
        subject: String,
        reason: String,
    ): io.mazewall.sbob.core.XrayGuaranteeGap =
        io.mazewall.sbob.core.XrayGuaranteeGap(
            code = io.mazewall.sbob.core.XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            severity = io.mazewall.sbob.core.XrayGuaranteeGapSeverity.INCOMPLETE,
            subject = subject,
            why = "JVM symlink or referenced artifact could not be resolved: $reason",
            whatCannotBeGuaranteed = "Target artifact bytecode was not scanned.",
        )
}
