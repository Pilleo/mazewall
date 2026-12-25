package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.w3c.dom.Element
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import java.io.IOException
import java.io.StringReader
import java.nio.charset.StandardCharsets
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * XXE-safe static analyzer over standard JVM `logback.xml` and `log4j2.xml` descriptors
 * to detect filesystem logging appenders (`JVM_EFFECT_FS_WRITE_MUTATE`).
 */
internal object LoggingConfigAnalyzer {
    private val fileAppenderClasses = setOf(
        "ch.qos.logback.core.FileAppender",
        "ch.qos.logback.core.rolling.RollingFileAppender",
        "ch.qos.logback.core.rolling.SizeAndTimeBasedRollingPolicy",
        "org.apache.logging.log4j.core.appender.FileAppender",
        "org.apache.logging.log4j.core.appender.RollingFileAppender",
        "org.apache.logging.log4j.core.appender.RollingRandomAccessFileAppender",
    )

    private val xmlPaths = listOf(
        "logback.xml",
        "log4j2.xml",
    )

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
    )

    fun analyze(
        universe: ClasspathUniverse,
        additionalXmlPaths: List<String> = emptyList(),
    ): LoggingAnalysisResult {
        var usesFile = false
        val referenced = sortedSetOf<String>()

        for (xmlPath in (xmlPaths + additionalXmlPaths).distinct()) {
            for (raw in universe.readAllResources(xmlPath)) {
                val (fileFlag, classes) = inspectXml(String(raw, StandardCharsets.UTF_8), xmlPath)
                usesFile = usesFile || fileFlag
                referenced.addAll(classes)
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
        val isLogbackXml = path.substringAfterLast('/').lowercase(java.util.Locale.ROOT).startsWith("logback")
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
            } else if (isLogbackXml) {
                defaultLogbackTagClasses[tag.lowercase(java.util.Locale.ROOT)]?.let(referenced::add)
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
}
