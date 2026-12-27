package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.Properties
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over Logback, Log4j2 (XML/YAML/JSON/Properties), and JUL/JBoss
 * `logging.properties` descriptors to detect file/network appenders and fail closed on dynamic
 * `<include>` or `${...}` class injection.
 */
internal object LoggingConfigAnalyzer {
    private const val MAX_CONFIG_BYTES = 4 * 1024 * 1024
    private const val MAX_YAML_ALIASES = 50
    private const val MAX_WALK_DEPTH = 32
    private const val MAX_INCLUDE_DEPTH = 8
    private const val MAX_INCLUDED_FILES = 64

    private val HANDLER_LIST_SEPARATOR = Regex("[,\\s]+")
    private val json = Json { ignoreUnknownKeys = true }

    private val xmlPaths =
        listOf(
            "logback.xml",
            "logback-test.xml",
            "log4j2.xml",
            "log4j2-test.xml",
        )

    private val log4j2JsonPaths = listOf("log4j2.json", "log4j2-test.json")
    private val log4j2YamlPaths = listOf("log4j2.yaml", "log4j2.yml", "log4j2-test.yaml", "log4j2-test.yml")
    private val propertiesPaths =
        listOf(
            "log4j2.properties",
            "log4j2-test.properties",
            "logging.properties",
            "META-INF/logging.properties",
        )

    private val fileAppenderClasses =
        setOf(
            "ch.qos.logback.core.FileAppender",
            "ch.qos.logback.core.rolling.RollingFileAppender",
            "ch.qos.logback.core.rolling.SizeAndTimeBasedRollingPolicy",
            "ch.qos.logback.core.rolling.TimeBasedRollingPolicy",
            "ch.qos.logback.core.rolling.FixedWindowRollingPolicy",
            "org.apache.logging.log4j.core.appender.FileAppender",
            "org.apache.logging.log4j.core.appender.RollingFileAppender",
            "org.apache.logging.log4j.core.appender.RandomAccessFileAppender",
            "org.apache.logging.log4j.core.appender.RollingRandomAccessFileAppender",
            "org.apache.logging.log4j.core.appender.MemoryMappedFileAppender",
            "org.jboss.logmanager.handlers.FileHandler",
            "org.jboss.logmanager.handlers.PeriodicRotatingFileHandler",
            "org.jboss.logmanager.handlers.SizeRotatingFileHandler",
            "org.jboss.logmanager.handlers.PeriodicSizeRotatingFileHandler",
            "java.util.logging.FileHandler",
        )

    private val tcpNetworkAppenderClasses =
        setOf(
            "ch.qos.logback.classic.net.SocketAppender",
            "ch.qos.logback.classic.net.SSLSocketAppender",
            "ch.qos.logback.classic.net.SMTPAppender",
            "org.apache.logging.log4j.core.appender.SocketAppender",
            "org.apache.logging.log4j.core.appender.SmtpAppender",
            "org.apache.logging.log4j.core.appender.HttpAppender",
            "org.apache.logging.log4j.core.appender.mom.kafka.KafkaAppender",
            "java.util.logging.SocketHandler",
            "org.jboss.logmanager.handlers.SocketHandler",
        )

    private val serverNetworkAppenderClasses =
        setOf(
            "ch.qos.logback.classic.net.server.ServerSocketAppender",
            "ch.qos.logback.classic.net.server.SSLServerSocketAppender",
        )

    private val datagramNetworkAppenderClasses =
        setOf(
            "ch.qos.logback.classic.net.SyslogAppender",
            "org.apache.logging.log4j.core.appender.SyslogAppender",
            "org.jboss.logmanager.handlers.SyslogHandler",
        )

    private val fileAppenderTags =
        setOf(
            "file",
            "rollingfile",
            "randomaccessfile",
            "rollingrandomaccessfile",
            "memorymappedfile",
            "fileappender",
            "rollingfileappender",
            "randomaccessfileappender",
            "rollingrandomaccessfileappender",
            "memorymappedfileappender",
        )

    private val tcpAppenderTags =
        setOf("socket", "smtp", "http", "kafka", "socketappender", "smtpappender", "httpappender", "kafkaappender")
    private val datagramAppenderTags = setOf("syslog", "syslogappender")
    private val forbiddenJndiTags =
        setOf(
            "insertfromjndi",
            "jms",
            "jndi",
            "jmsqueue",
            "jmstopic",
            "jmsappender",
            "jmsqueueappender",
            "jmstopicappender",
            "jmsmanager",
            "insertfromjndiaction",
            "insertfromjndimodelhandler",
            "contextjndiselector",
            "jndiconnectionsource",
            "jndilookup",
        )
    private val jndiLookupPlaceholderRegex = Regex("\\$\\{\\s*jndi\\s*:", RegexOption.IGNORE_CASE)
    private val nestedLookupPrefixRegex = Regex("\\$\\{[^}:]*\\$\\{")

    private val defaultLogbackTagClasses =
        mapOf(
            "encoder" to "ch/qos/logback/classic/encoder/PatternLayoutEncoder",
            "layout" to "ch/qos/logback/classic/PatternLayout",
            "discriminator" to "ch/qos/logback/classic/sift/MDCBasedDiscriminator",
            "ssl" to "ch/qos/logback/core/net/ssl/SSLConfiguration",
            "parameters" to "ch/qos/logback/core/net/ssl/SSLParametersConfiguration",
            "keystore" to "ch/qos/logback/core/net/ssl/KeyStoreFactoryBean",
            "truststore" to "ch/qos/logback/core/net/ssl/KeyStoreFactoryBean",
            "keymanagerfactory" to "ch/qos/logback/core/net/ssl/KeyManagerFactoryFactoryBean",
            "trustmanagerfactory" to "ch/qos/logback/core/net/ssl/TrustManagerFactoryFactoryBean",
            "securerandom" to "ch/qos/logback/core/net/ssl/SecureRandomFactoryBean",
        )

    data class LoggingAnalysisResult(
        val usesFileAppender: Boolean,
        val referencedClassesInternal: Set<String>,
        val detectedEffects: Set<JvmEffect> =
            if (usesFileAppender) setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) else emptySet(),
    )

    private class MutableFindings {
        val referenced = sortedSetOf<String>()
        val effects = linkedSetOf<JvmEffect>()

        fun recordClass(rawClassName: String) {
            val cleaned = rawClassName.trim()
            if (cleaned.isEmpty()) return
            referenced.add(cleaned.replace('.', '/'))
            if (cleaned in fileAppenderClasses) {
                effects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            }
            if (cleaned in tcpNetworkAppenderClasses) {
                effects.add(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            }
            if (cleaned in serverNetworkAppenderClasses) {
                effects.add(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
                effects.add(JvmEffect.JVM_EFFECT_NET_ACCEPT)
            }
            if (cleaned in datagramNetworkAppenderClasses) {
                effects.add(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            }
        }

        fun recordTagOrType(
            rawName: String,
            protocol: String? = null,
        ) {
            val lower = rawName.trim().lowercase(Locale.ROOT)
            if (lower in fileAppenderTags) {
                effects.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            }
            if (lower in tcpAppenderTags) {
                effects.add(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
                if (protocol.equals("UDP", ignoreCase = true)) {
                    effects.add(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
                }
            }
            if (lower in datagramAppenderTags) {
                effects.add(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
                if (protocol.equals("TCP", ignoreCase = true) || protocol.equals("SSL", ignoreCase = true)) {
                    effects.add(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
                }
            }
        }

        fun build(): LoggingAnalysisResult =
            LoggingAnalysisResult(
                usesFileAppender = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in effects,
                referencedClassesInternal = referenced,
                detectedEffects = effects.toSet(),
            )
    }

    fun analyze(
        universe: ClasspathUniverse,
        additionalXmlPaths: List<String> = emptyList(),
    ): LoggingAnalysisResult {
        val findings = MutableFindings()
        val visitedXmlPaths = HashSet<String>()
        for (xmlPath in (xmlPaths + additionalXmlPaths).distinct()) {
            val rawList = universe.readAllResources(xmlPath)
            if (rawList.isEmpty()) continue
            val norm = xmlPath.removePrefix("/")
            visitedXmlPaths.add(norm)
            for (raw in rawList) {
                enforceMaxSize(raw, xmlPath)
                inspectXml(String(raw, StandardCharsets.UTF_8), xmlPath, findings, universe, visitedXmlPaths)
            }
        }
        for (jsonPath in log4j2JsonPaths) {
            for (raw in universe.readAllResources(jsonPath)) {
                enforceMaxSize(raw, jsonPath)
                inspectJson(String(raw, StandardCharsets.UTF_8), jsonPath, findings)
            }
        }
        for (yamlPath in log4j2YamlPaths) {
            for (raw in universe.readAllResources(yamlPath)) {
                enforceMaxSize(raw, yamlPath)
                inspectYaml(String(raw, StandardCharsets.UTF_8), yamlPath, findings)
            }
        }
        for (propsPath in propertiesPaths) {
            for (raw in universe.readAllResources(propsPath)) {
                enforceMaxSize(raw, propsPath)
                inspectProperties(raw, propsPath, findings)
            }
        }
        return findings.build()
    }

    private fun enforceMaxSize(
        raw: ByteArray,
        path: String,
    ) {
        if (raw.size > MAX_CONFIG_BYTES) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Logging descriptor '$path' exceeds maximum allowed size ($MAX_CONFIG_BYTES bytes)",
            )
        }
    }

    private fun inspectXml(
        xmlContent: String,
        path: String,
        findings: MutableFindings,
        universe: ClasspathUniverse,
        visitedXmlPaths: MutableSet<String>,
        includeDepth: Int = 0,
        forceLogbackXml: Boolean = false,
    ) {
        val doc = parseXmlDocument(xmlContent, path)
        val fileName = path.substringAfterLast('/').lowercase(Locale.ROOT)
        val rootTag = doc.documentElement
            ?.tagName
            .orEmpty()
            .lowercase(Locale.ROOT)
        val isLogbackXml =
            forceLogbackXml ||
                fileName.startsWith("logback") ||
                (!fileName.startsWith("log4j") && (rootTag == "configuration" || rootTag == "included"))
        val elements = doc.getElementsByTagName("*")
        val importAliases = if (isLogbackXml) collectLogbackImports(elements, path) else emptyMap()
        for (i in 0 until elements.length) {
            val el = elements.item(i) as? Element ?: continue
            inspectXmlElement(el, path, isLogbackXml, importAliases, findings, universe, visitedXmlPaths, includeDepth)
        }
    }

    private fun collectLogbackImports(
        elements: org.w3c.dom.NodeList,
        path: String,
    ): Map<String, String> {
        val aliases = HashMap<String, String>()
        for (i in 0 until elements.length) {
            val el = elements.item(i) as? Element
            if (el != null && el.tagName.equals("import", ignoreCase = true)) {
                val classAttr = el.getAttribute("class").trim()
                if (classAttr.isNotEmpty()) {
                    rejectDynamicPlaceholder(classAttr, "Logback <import class>", path)
                    rejectJndiTagOrType(classAttr, path)
                    val simple = classAttr.substringAfterLast('.')
                    if (simple.isNotEmpty()) {
                        aliases[simple] = classAttr
                    }
                }
            }
        }
        return aliases
    }

    private fun inspectXmlElement(
        el: Element,
        path: String,
        isLogbackXml: Boolean,
        importAliases: Map<String, String>,
        findings: MutableFindings,
        universe: ClasspathUniverse,
        visitedXmlPaths: MutableSet<String>,
        includeDepth: Int,
    ) {
        val tag = el.tagName
        rejectJndiTagOrType(tag, path)
        checkXmlAttrsAndText(el, path)
        if (tag.equals("include", ignoreCase = true)) {
            validateAndFollowLogbackInclude(el, path, findings, universe, visitedXmlPaths, includeDepth)
        }
        val protocol = el.getAttribute("protocol").trim().ifEmpty { null }
        findings.recordTagOrType(tag, protocol)
        if (tag.equals("Appender", ignoreCase = true)) {
            val typeAttr = el.getAttribute("type").trim()
            if (typeAttr.isNotEmpty()) {
                rejectDynamicPlaceholder(typeAttr, "Log4j2 <Appender type>", path)
                rejectJndiTagOrType(typeAttr, path)
                findings.recordTagOrType(typeAttr, protocol)
            }
        }
        if (tag.equals("conversionRule", ignoreCase = true)) {
            val converterClass = el.getAttribute("converterClass").trim()
            if (converterClass.isNotEmpty()) {
                rejectDynamicPlaceholder(converterClass, "Logback <conversionRule converterClass>", path)
                val resolvedConverter = importAliases[converterClass] ?: converterClass
                rejectJndiTagOrType(resolvedConverter, path)
                findings.recordClass(resolvedConverter)
            }
        }
        val rawClassAttr = el.getAttribute("class").trim()
        if (rawClassAttr.isNotEmpty()) {
            rejectDynamicPlaceholder(rawClassAttr, "logging class attribute", path)
            val resolved = if (isLogbackXml && '.' !in rawClassAttr) importAliases[rawClassAttr] ?: rawClassAttr else rawClassAttr
            rejectJndiTagOrType(resolved, path)
            findings.recordClass(resolved)
        } else if (isLogbackXml) {
            defaultLogbackTagClasses[tag.lowercase(Locale.ROOT)]?.let(findings.referenced::add)
        }
    }

    private fun checkXmlAttrsAndText(
        el: Element,
        path: String,
    ) {
        val attrs = el.attributes
        for (i in 0 until attrs.length) {
            val attr = attrs.item(i) ?: continue
            rejectJndiLookup(attr.nodeValue.orEmpty(), "XML attribute '${attr.nodeName}'", path)
        }
        var child = el.firstChild
        while (child != null) {
            if (child.nodeType == org.w3c.dom.Node.TEXT_NODE || child.nodeType == org.w3c.dom.Node.CDATA_SECTION_NODE) {
                rejectJndiLookup(child.nodeValue.orEmpty(), "XML text in <${el.tagName}>", path)
            }
            child = child.nextSibling
        }
    }

    private fun validateAndFollowLogbackInclude(
        el: Element,
        path: String,
        findings: MutableFindings,
        universe: ClasspathUniverse,
        visitedXmlPaths: MutableSet<String>,
        includeDepth: Int,
    ) {
        val fileAttr = el.getAttribute("file").trim()
        val urlAttr = el.getAttribute("url").trim()
        val resourceAttr = el.getAttribute("resource").trim()
        if (fileAttr.isNotEmpty() || urlAttr.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Dynamic Logback <include file/url> is forbidden in '$path'",
            )
        }
        if (resourceAttr.isEmpty()) return
        rejectDynamicPlaceholder(resourceAttr, "Logback <include resource>", path)
        val normalized = resourceAttr.removePrefix("/")
        if (!isValidLogbackResourcePath(normalized)) {
            throwConfigFailure("Invalid Logback <include resource=\"$resourceAttr\"/> path in '$path'", null)
        }
        if (includeDepth >= MAX_INCLUDE_DEPTH || (normalized !in visitedXmlPaths && visitedXmlPaths.size >= MAX_INCLUDED_FILES)) {
            throwConfigFailure("Logback <include> depth/count exceeds limits in '$path'", null)
        }
        if (normalized in visitedXmlPaths) return
        val rawResources = universe.readAllResources(normalized)
        if (rawResources.isEmpty()) {
            if (!el.getAttribute("optional").trim().equals("true", ignoreCase = true)) {
                throwConfigFailure("Unresolved Logback <include resource=\"$resourceAttr\"/> in '$path'", null)
            }
            return
        }
        visitedXmlPaths.add(normalized)
        rawResources.forEach { raw ->
            enforceMaxSize(raw, normalized)
            inspectXml(String(raw, StandardCharsets.UTF_8), normalized, findings, universe, visitedXmlPaths, includeDepth + 1, true)
        }
    }

    private fun isValidLogbackResourcePath(normalized: String): Boolean =
        normalized.isNotEmpty() &&
            !normalized.contains('\u0000') &&
            !normalized.contains('\\') &&
            normalized.split('/').none { it.isEmpty() || it == ".." || it == "." }

    private fun inspectJson(
        content: String,
        path: String,
        findings: MutableFindings,
    ) {
        val root =
            try {
                json.parseToJsonElement(content)
            } catch (ex: SerializationException) {
                throwConfigFailure("Malformed logging JSON '$path'", ex)
            } catch (ex: IllegalArgumentException) {
                throwConfigFailure("Malformed logging JSON '$path'", ex)
            }
        walkJsonElement(root, path, findings, depth = 0)
    }

    private fun walkJsonElement(
        element: JsonElement,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        if (depth > MAX_WALK_DEPTH) {
            throwConfigFailure("Logging JSON nesting exceeds limit ($MAX_WALK_DEPTH) in '$path'", null)
        }
        when (element) {
            is JsonObject -> walkJsonObject(element, path, findings, depth)
            is JsonArray -> element.forEach { walkJsonElement(it, path, findings, depth + 1) }
            is JsonPrimitive -> if (element.isString) rejectJndiLookup(element.contentOrNull.orEmpty(), "JSON value", path)
        }
    }

    private fun walkJsonObject(
        obj: JsonObject,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        val protocol = (obj["protocol"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.trim()
        for ((key, value) in obj) {
            inspectJsonEntry(key, value, protocol, path, findings, depth)
        }
    }

    private fun inspectJsonEntry(
        key: String,
        value: JsonElement,
        protocol: String?,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        rejectJndiLookup(key, "JSON key", path)
        rejectJndiTagOrType(key, path)
        when (value) {
            is JsonArray -> value.forEach { item -> findings.recordTagOrType(key, extractProtocol(item)) }
            is JsonObject, is JsonPrimitive -> findings.recordTagOrType(key, extractProtocol(value))
        }
        if ((key.equals("type", ignoreCase = true) || key.equals("class", ignoreCase = true)) && value is JsonPrimitive) {
            recordTypedValue(key, value.contentOrNull.orEmpty(), protocol, "JSON", path, findings)
        } else {
            walkJsonElement(value, path, findings, depth + 1)
        }
    }

    private fun extractProtocol(element: JsonElement): String? {
        val raw = (element as? JsonObject)?.get("protocol") as? JsonPrimitive
        return raw?.takeIf { it.isString }?.contentOrNull?.trim()
    }

    private fun inspectYaml(
        content: String,
        path: String,
        findings: MutableFindings,
    ) {
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setCodePointLimit(MAX_CONFIG_BYTES)
                .setMaxAliasesForCollections(MAX_YAML_ALIASES)
                .build()
        KubescapeCrdDocumentParser.verifyYamlEventDepth(content, settings, MAX_WALK_DEPTH) { msg, cause ->
            throwConfigFailure("Logging YAML '$path': $msg", cause)
        }
        val root =
            try {
                Load(settings).loadFromString(content)
            } catch (ex: YamlEngineException) {
                throwConfigFailure("Malformed logging YAML '$path'", ex)
            } catch (ex: IllegalArgumentException) {
                throwConfigFailure("Malformed logging YAML '$path'", ex)
            }
        walkYamlValue(root, path, findings, depth = 0)
    }

    private fun walkYamlValue(
        value: Any?,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        if (depth > MAX_WALK_DEPTH) {
            throwConfigFailure("Logging YAML nesting exceeds limit ($MAX_WALK_DEPTH) in '$path'", null)
        }
        when (value) {
            is Map<*, *> -> walkYamlMap(value, path, findings, depth)
            is List<*> -> value.forEach { walkYamlValue(it, path, findings, depth + 1) }
            is String -> rejectJndiLookup(value, "YAML value", path)
        }
    }

    private fun walkYamlMap(
        map: Map<*, *>,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        val protocol = yamlProtocol(map)
        for ((k, v) in map) {
            inspectYamlEntry(k?.toString().orEmpty(), v, protocol, path, findings, depth)
        }
    }

    private fun inspectYamlEntry(
        key: String,
        value: Any?,
        protocol: String?,
        path: String,
        findings: MutableFindings,
        depth: Int,
    ) {
        rejectJndiLookup(key, "YAML key", path)
        rejectJndiTagOrType(key, path)
        when (value) {
            is List<*> -> value.forEach { item -> findings.recordTagOrType(key, yamlProtocol(item as? Map<*, *>)) }
            else -> findings.recordTagOrType(key, yamlProtocol(value as? Map<*, *>))
        }
        if ((key.equals("type", ignoreCase = true) || key.equals("class", ignoreCase = true)) && value is String) {
            recordTypedValue(key, value, protocol, "YAML", path, findings)
        } else {
            walkYamlValue(value, path, findings, depth + 1)
        }
    }

    private fun yamlProtocol(map: Map<*, *>?): String? =
        map
            ?.entries
            ?.firstOrNull { it.key?.toString().equals("protocol", ignoreCase = true) }
            ?.value
            ?.toString()
            ?.trim()

    private fun recordTypedValue(
        key: String,
        rawValue: String,
        protocol: String?,
        format: String,
        path: String,
        findings: MutableFindings,
    ) {
        val raw = rawValue.trim()
        if (raw.isEmpty()) return
        rejectDynamicPlaceholder(raw, "logging $format '$key'", path)
        rejectJndiTagOrType(raw, path)
        if (key.equals("class", ignoreCase = true)) findings.recordClass(raw) else findings.recordTagOrType(raw, protocol)
    }

    private fun inspectProperties(
        raw: ByteArray,
        path: String,
        findings: MutableFindings,
    ) {
        val props = Properties()
        try {
            ByteArrayInputStream(raw).use(props::load)
        } catch (ex: IOException) {
            throwConfigFailure("Failed reading logging properties '$path'", ex)
        } catch (ex: IllegalArgumentException) {
            throwConfigFailure("Malformed logging properties '$path'", ex)
        }
        val protocols = HashMap<String, String>()
        for (name in props.stringPropertyNames()) {
            if (name.startsWith("appender.") && name.endsWith(".protocol")) {
                val id = name.removePrefix("appender.").removeSuffix(".protocol")
                protocols[id] = props.getProperty(name).trim()
            }
        }
        for (name in props.stringPropertyNames()) {
            inspectPropertyEntry(name, props.getProperty(name).trim(), path, protocols, findings)
        }
    }

    private fun inspectPropertyEntry(
        name: String,
        value: String,
        path: String,
        protocols: Map<String, String>,
        findings: MutableFindings,
    ) {
        if (value.isEmpty()) return
        rejectJndiLookup(value, "logging property '$name'", path)
        when {
            name.startsWith("appender.") && name.endsWith(".type") -> {
                rejectDynamicPlaceholder(value, "logging property '$name'", path)
                rejectJndiTagOrType(value, path)
                val id = name.removePrefix("appender.").removeSuffix(".type")
                findings.recordTagOrType(value, protocols[id])
            }
            name == "handlers" || name.endsWith(".handlers") ->
                value
                    .split(HANDLER_LIST_SEPARATOR)
                    .map(String::trim)
                    .filter(String::isNotEmpty)
                    .forEach { handler ->
                        rejectDynamicPlaceholder(handler, "logging property '$name'", path)
                        rejectJndiTagOrType(handler, path)
                        if ('.' in handler) findings.recordClass(handler)
                    }
            name.startsWith("handler.") && (name.count { it == '.' } == 1 || name.endsWith(".class")) -> {
                rejectDynamicPlaceholder(value, "logging property '$name'", path)
                rejectJndiTagOrType(value, path)
                if ('.' in value) findings.recordClass(value)
            }
        }
    }

    private fun rejectJndiTagOrType(
        rawName: String,
        path: String,
    ) {
        val cleaned = rawName.trim()
        val lower = cleaned.lowercase(Locale.ROOT)
        val simpleLower = cleaned.replace('/', '.').substringAfterLast('.').lowercase(Locale.ROOT)
        if (lower in forbiddenJndiTags || simpleLower in forbiddenJndiTags || lower.contains("jndi")) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Forbidden JNDI/JMS logging tag or class '$cleaned' in '$path'",
            )
        }
    }

    private fun rejectJndiLookup(
        value: String,
        label: String,
        path: String,
    ) {
        if (jndiLookupPlaceholderRegex.containsMatchIn(value) || nestedLookupPrefixRegex.containsMatchIn(value)) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Forbidden JNDI or nested lookup placeholder in $label ('$value') in '$path'",
            )
        }
    }

    private fun rejectDynamicPlaceholder(
        value: String,
        label: String,
        path: String,
    ) {
        if (value.contains("\${")) {
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "Dynamic placeholder in $label ('$value') is forbidden in '$path'",
            )
        }
    }

    private fun parseXmlDocument(
        xmlContent: String,
        path: String,
    ): Document =
        try {
            newSecureBuilder().parse(InputSource(StringReader(xmlContent)))
        } catch (ex: ParserConfigurationException) {
            throwConfigFailure("Invalid XML parser for '$path'", ex)
        } catch (ex: SAXException) {
            throwConfigFailure("Unsafe or malformed XML '$path'", ex)
        } catch (ex: IOException) {
            throwConfigFailure("Failed reading XML '$path'", ex)
        }

    private fun throwConfigFailure(
        message: String,
        cause: Throwable?,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun newSecureBuilder() =
        DocumentBuilderFactory
            .newInstance()
            .apply {
                setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                setFeature("http://xml.org/sax/features/external-general-entities", false)
                setFeature("http://xml.org/sax/features/external-parameter-entities", false)
                setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
                isXIncludeAware = false
                isExpandEntityReferences = false
            }.newDocumentBuilder()
}
