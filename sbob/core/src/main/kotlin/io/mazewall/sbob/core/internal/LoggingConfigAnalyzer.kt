package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.snakeyaml.engine.v2.api.Load
import org.snakeyaml.engine.v2.api.LoadSettings
import org.snakeyaml.engine.v2.exceptions.YamlEngineException
import org.w3c.dom.Element
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.util.Properties
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over Logback, Log4j2, and Spring logging properties/YAML
 * to detect filesystem logging appenders (`JVM_EFFECT_FS_WRITE_MUTATE`).
 */
internal object LoggingConfigAnalyzer {
    private const val MAX_YAML_CODE_POINTS = 2 * 1024 * 1024

    private val fileAppenderClasses = setOf(
        "ch.qos.logback.core.FileAppender",
        "ch.qos.logback.core.rolling.RollingFileAppender",
        "ch.qos.logback.core.rolling.SizeAndTimeBasedRollingPolicy",
        "org.apache.logging.log4j.core.appender.FileAppender",
        "org.apache.logging.log4j.core.appender.RollingFileAppender",
        "org.apache.logging.log4j.core.appender.RollingRandomAccessFileAppender",
    )

    private val xmlPaths = listOf(
        "BOOT-INF/classes/logback-spring.xml",
        "BOOT-INF/classes/logback.xml",
        "BOOT-INF/classes/log4j2-spring.xml",
        "BOOT-INF/classes/log4j2.xml",
        "logback-spring.xml",
        "logback.xml",
        "log4j2-spring.xml",
        "log4j2.xml",
    )

    data class LoggingAnalysisResult(
        val usesFileAppender: Boolean,
        val referencedClassesInternal: Set<String>,
    )

    fun analyze(universe: ClasspathUniverse): LoggingAnalysisResult {
        var usesFile = false
        val referenced = sortedSetOf<String>()

        for (xmlPath in xmlPaths) {
            for (raw in universe.readAllResources(xmlPath)) {
                val (fileFlag, classes) = inspectXml(String(raw, StandardCharsets.UTF_8), xmlPath)
                usesFile = usesFile || fileFlag
                referenced.addAll(classes)
            }
        }

        val propertyPaths = universe.listResources("BOOT-INF/classes/application") +
            universe.listResources("application")
        for (cfgPath in propertyPaths.distinct()) {
            for (raw in universe.readAllResources(cfgPath)) {
                if (configWritesLogFile(cfgPath, raw)) {
                    usesFile = true
                }
            }
        }
        return LoggingAnalysisResult(
            usesFileAppender = usesFile,
            referencedClassesInternal = referenced,
        )
    }

    private fun inspectXml(
        xmlContent: String,
        path: String,
    ): Pair<Boolean, Set<String>> {
        val doc = parseXmlDocument(xmlContent, path)
        var usesFile = false
        val referenced = sortedSetOf<String>()
        val elements = doc.getElementsByTagName("*")
        for (i in 0 until elements.length) {
            val el = elements.item(i) as? Element ?: continue
            val tag = el.tagName
            if (tag.equals("File", ignoreCase = true) ||
                tag.equals("RollingFile", ignoreCase = true) ||
                tag.equals("RollingRandomAccessFile", ignoreCase = true)
            ) {
                usesFile = true
            }
            val classAttr = el.getAttribute("class").trim()
            if (classAttr.isNotEmpty()) {
                referenced.add(classAttr.replace('.', '/'))
                if (classAttr in fileAppenderClasses) {
                    usesFile = true
                }
            }
        }
        return usesFile to referenced
    }

    private fun parseXmlDocument(
        xmlContent: String,
        path: String,
    ): org.w3c.dom.Document =
        try {
            newSecureBuilder().parse(InputSource(StringReader(xmlContent)))
        } catch (ex: ParserConfigurationException) {
            throwXmlFailure("Invalid XML parser for '$path'", ex)
        } catch (ex: SAXException) {
            throwXmlFailure("Unsafe or malformed XML '$path'", ex)
        } catch (ex: IOException) {
            throwXmlFailure("Failed reading XML '$path'", ex)
        }

    private fun throwXmlFailure(
        message: String,
        cause: Throwable,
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

    private fun configWritesLogFile(
        path: String,
        bytes: ByteArray,
    ): Boolean =
        when {
            path.endsWith(".properties") -> {
                val props = Properties().apply { load(ByteArrayInputStream(bytes)) }
                !props.getProperty("logging.file.name").isNullOrBlank() ||
                    !props.getProperty("logging.file.path").isNullOrBlank()
            }
            path.endsWith(".yml") || path.endsWith(".yaml") -> {
                parseSafeYamlDocuments(String(bytes, StandardCharsets.UTF_8), path).any(::yamlDocWritesLogFile)
            }
            else -> false
        }

    private fun yamlDocWritesLogFile(map: Map<String, Any?>): Boolean {
        val logging = map["logging"] as? Map<*, *>
        val file = logging?.get("file") as? Map<*, *>
        return file != null &&
            (!file["name"]?.toString().isNullOrBlank() || !file["path"]?.toString().isNullOrBlank())
    }

    private fun parseSafeYamlDocuments(
        yaml: String,
        path: String,
    ): List<Map<String, Any?>> {
        val settings =
            LoadSettings
                .builder()
                .setAllowDuplicateKeys(false)
                .setAllowRecursiveKeys(false)
                .setMaxAliasesForCollections(0)
                .setCodePointLimit(MAX_YAML_CODE_POINTS)
                .build()
        val parsedDocs =
            try {
                Load(settings).loadAllFromString(yaml).toList()
            } catch (ex: YamlEngineException) {
                val detail = ex.message.orEmpty()
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Failed parsing YAML '$path': $detail",
                    cause = ex,
                )
            }
        return parsedDocs.mapNotNull { doc ->
            val rawMap = doc as? Map<*, *> ?: return@mapNotNull null
            rawMap.entries.associate { (k, v) -> k?.toString().orEmpty() to v }
        }
    }
}
