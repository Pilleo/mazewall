package dev.mazewall.sbob.adapters.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.Properties
import java.util.jar.Manifest

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Hardened `spring.properties` and manifest helpers for Spring Boot JAR and WAR archives.
 * Performs UTF-8 loading, deterministic RFC-compatible properties escaping, and fail-closed
 * wrapping of malformed input into [ExitCode.ERR_INVALID_CONFIGURATION].
 */
public object SpringPropertiesMergeSupport {
    public const val BOOT_INF_CLASSES: String = "BOOT-INF/classes/"
    public const val WEB_INF_CLASSES: String = "WEB-INF/classes/"
    public const val BOOT_SPRING_PROPS_PATH: String = "${BOOT_INF_CLASSES}spring.properties"
    public const val WEB_SPRING_PROPS_PATH: String = "${WEB_INF_CLASSES}spring.properties"
    public const val ROOT_SPRING_PROPS_PATH: String = "spring.properties"
    private const val WAR_LAUNCHER = "org.springframework.boot.loader.launch.WarLauncher"
    private const val LEGACY_WAR_LAUNCHER = "org.springframework.boot.loader.WarLauncher"
    private const val UTF8_BOM = '\uFEFF'
    private const val ASCII_MIN_PRINTABLE = 0x20
    private const val ASCII_MAX_PRINTABLE = 0x7E
    private const val HEX_DIGITS = "0123456789ABCDEF"
    private const val ESCAPE_BUFFER_PADDING = 8
    private const val SHIFT_NIBBLE_3 = 12
    private const val SHIFT_NIBBLE_2 = 8
    private const val SHIFT_NIBBLE_1 = 4
    private const val NIBBLE_MASK = 0xF

    public val allSpringPropsPaths: List<String> =
        listOf(
            BOOT_SPRING_PROPS_PATH,
            WEB_SPRING_PROPS_PATH,
            ROOT_SPRING_PROPS_PATH,
        )

    public fun detectClassesPrefix(entries: Map<String, ByteArray>): String {
        val manifestBytes = entries["META-INF/MANIFEST.MF"]
        if (manifestBytes != null) {
            val mainClass = parseManifestSafe(manifestBytes).mainAttributes.getValue("Main-Class")
            if (mainClass == WAR_LAUNCHER || mainClass == LEGACY_WAR_LAUNCHER) {
                return WEB_INF_CLASSES
            }
        }
        val hasWebClasses = entries.keys.any { it.startsWith(WEB_INF_CLASSES) }
        val hasBootClasses = entries.keys.any { it.startsWith(BOOT_INF_CLASSES) }
        return if (hasWebClasses && !hasBootClasses) WEB_INF_CLASSES else BOOT_INF_CLASSES
    }

    public fun parseManifestSafe(manifestBytes: ByteArray): Manifest =
        try {
            Manifest(ByteArrayInputStream(manifestBytes))
        } catch (ex: IOException) {
            throwInvalidConfig("Malformed META-INF/MANIFEST.MF", ex)
        } catch (ex: IllegalArgumentException) {
            throwInvalidConfig("Malformed META-INF/MANIFEST.MF", ex)
        }

    public fun loadPropertiesUtf8(
        bytes: ByteArray,
        source: String,
    ): Properties {
        val text =
            try {
                StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes))
                    .toString()
            } catch (_: java.nio.charset.CharacterCodingException) {
                String(bytes, StandardCharsets.ISO_8859_1)
            }
        return loadPropertiesFromString(text, source)
    }

    public fun loadPropertiesFromString(
        rawText: String,
        source: String,
    ): Properties {
        val text = if (rawText.startsWith(UTF8_BOM)) rawText.substring(1) else rawText
        val props = Properties()
        try {
            props.load(StringReader(text))
        } catch (ex: IOException) {
            throwInvalidConfig("Failed reading properties '$source'", ex)
        } catch (ex: IllegalArgumentException) {
            throwInvalidConfig("Malformed properties '$source'", ex)
        }
        return props
    }

    public fun mergeSpringAotProperty(
        existing: ByteArray?,
        sourcePath: String = BOOT_SPRING_PROPS_PATH,
    ): ByteArray {
        val props = existing?.let { loadPropertiesUtf8(it, sourcePath) } ?: Properties()
        if (props.getProperty("spring.aot.enabled")?.trim()?.lowercase(Locale.ROOT) == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                "Explicit spring.aot.enabled=false in archive spring.properties conflicts with SBoB sealing",
            )
        }
        props.setProperty("spring.aot.enabled", "true")
        val sortedLines =
            props.stringPropertyNames().sorted().map { key ->
                "${escapeProperty(key, isKey = true)}=${escapeProperty(props.getProperty(key).orEmpty(), isKey = false)}"
            }
        return sortedLines.joinToString("\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8)
    }

    public fun checkSpringPropertiesFlag(universe: ClasspathUniverse) {
        for (path in allSpringPropsPaths) {
            for (bytes in universe.readAllResources(path)) {
                val props = loadPropertiesUtf8(bytes, path)
                val raw = props.getProperty("spring.aot.enabled")?.trim()?.lowercase(Locale.ROOT)
                if (raw == "false") {
                    throw SbobFailureException(
                        ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                        "spring.aot.enabled=false is forbidden inside SBoB artifacts ($path)",
                    )
                }
            }
        }
    }

    public fun escapeProperty(
        value: String,
        isKey: Boolean,
    ): String {
        val out = StringBuilder(value.length + ESCAPE_BUFFER_PADDING)
        var leading = true
        for (ch in value) {
            if (ch != ' ') {
                leading = false
            }
            appendEscapedChar(out, ch, escapeSpace = isKey || leading)
        }
        return out.toString()
    }

    private fun appendEscapedChar(
        out: StringBuilder,
        ch: Char,
        escapeSpace: Boolean,
    ) {
        when (ch) {
            '\\' -> out.append("\\\\")
            '\n' -> out.append("\\n")
            '\r' -> out.append("\\r")
            '\t' -> out.append("\\t")
            '\u000C' -> out.append("\\f")
            ' ' -> if (escapeSpace) out.append("\\ ") else out.append(' ')
            '=', ':', '#', '!' -> out.append('\\').append(ch)
            else ->
                if (ch.code < ASCII_MIN_PRINTABLE || ch.code > ASCII_MAX_PRINTABLE) {
                    appendUnicodeEscape(out, ch.code)
                } else {
                    out.append(ch)
                }
        }
    }

    private fun appendUnicodeEscape(
        out: StringBuilder,
        codePoint: Int,
    ) {
        out.append("\\u")
        out.append(HEX_DIGITS[(codePoint ushr SHIFT_NIBBLE_3) and NIBBLE_MASK])
        out.append(HEX_DIGITS[(codePoint ushr SHIFT_NIBBLE_2) and NIBBLE_MASK])
        out.append(HEX_DIGITS[(codePoint ushr SHIFT_NIBBLE_1) and NIBBLE_MASK])
        out.append(HEX_DIGITS[codePoint and NIBBLE_MASK])
    }

    private fun throwInvalidConfig(
        message: String,
        cause: Throwable,
    ): Nothing =
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "$message: ${cause.message.orEmpty()}",
            cause = cause,
        )
}
