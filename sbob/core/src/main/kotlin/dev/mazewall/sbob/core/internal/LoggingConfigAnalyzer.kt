package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import java.io.IOException
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.util.Locale
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over Logback, Log4j2 (XML/YAML/JSON/Properties), and JUL/JBoss
 * `logging.properties` descriptors to detect file/network appenders and fail closed on dynamic
 * `<include>` or `${...}` class injection.
 */
public object LoggingConfigAnalyzer {
    internal const val MAX_CONFIG_BYTES = 4 * 1024 * 1024
    internal const val MAX_YAML_ALIASES = 50
    internal const val MAX_WALK_DEPTH = 32
    private const val MAX_INCLUDE_DEPTH = 8
    private const val MAX_INCLUDED_FILES = 64

    internal val HANDLER_LIST_SEPARATOR = Regex("[,\\s]+")
    internal val json = Json { ignoreUnknownKeys = true }

    private val xmlPaths =
        listOf(
            "logback.xml",
            "logback-test.xml",
            "log4j2.xml",
            "log4j2-test.xml",
        )

    private val log4j2JsonPaths = listOf("log4j2.json", "log4j2-test.json")
    private val log4j2YamlPaths = listOf("log4j2.yaml", "log4j2.yml", "log4j2-test.yaml", "log4j2-test.yml")
    private val normalizedLoggingOverrideKeys =
        setOf(
            "loggingfilename",
            "loggingfilepath",
            "loggerconfig",
            "loggingconfig",
            "logbackconfigurationfile",
            "log4j2configurationfile",
            "log4jconfigurationfile",
            "javautilloggingconfigfile",
        )

    private val propertiesPaths =
        listOf(
            "log4j2.properties",
            "log4j2-test.properties",
            "logging.properties",
            "META-INF/logging.properties",
        )

    public fun normalizePropertyKey(raw: String): String {
        val lowered = raw.trim().lowercase(Locale.ROOT)
        val out = StringBuilder(lowered.length)
        for (ch in lowered) {
            if (ch != '.' && ch != '_' && ch != '-') {
                out.append(ch)
            }
        }
        return out.toString()
    }

    public fun isLoggingOverrideKey(key: String): Boolean = normalizePropertyKey(key) in normalizedLoggingOverrideKeys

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

    internal data class LoggingAnalysisResult(
        val usesFileAppender: Boolean,
        val referencedClassesInternal: Set<String>,
        val detectedEffects: Set<JvmEffect> =
            if (usesFileAppender) setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) else emptySet(),
    )

    internal class MutableFindings {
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

    internal fun analyze(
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
                LoggingStructuredConfigInspector.inspectJson(String(raw, StandardCharsets.UTF_8), jsonPath, findings)
            }
        }
        for (yamlPath in log4j2YamlPaths) {
            for (raw in universe.readAllResources(yamlPath)) {
                enforceMaxSize(raw, yamlPath)
                LoggingStructuredConfigInspector.inspectYaml(String(raw, StandardCharsets.UTF_8), yamlPath, findings)
            }
        }
        for (propsPath in propertiesPaths) {
            for (raw in universe.readAllResources(propsPath)) {
                enforceMaxSize(raw, propsPath)
                LoggingStructuredConfigInspector.inspectProperties(raw, propsPath, findings)
            }
        }
        return findings.build()
    }

    internal fun enforceMaxSize(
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

    internal fun rejectJndiTagOrType(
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

    internal fun rejectJndiLookup(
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

    internal fun rejectDynamicPlaceholder(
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

    internal fun throwConfigFailure(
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
