package dev.mazewall.sbob.core.internal

import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Loads offline HTML report templates and safely escapes inline JSON payloads. */
internal object XrayHtmlTemplateSupport {
    fun renderInlineJsonHtml(
        resourcePath: String,
        placeholder: String,
        json: String,
    ): String {
        val stream =
            checkNotNull(XrayHtmlTemplateSupport::class.java.getResourceAsStream(resourcePath)) {
                "Missing HTML template resource: $resourcePath"
            }
        val template = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
        check(template.contains(placeholder)) {
            "Missing HTML template placeholder '$placeholder' in resource: $resourcePath"
        }
        return template.replace(placeholder, escapeJsonForInlineScript(json))
    }

    fun escapeJsonForInlineScript(json: String): String =
        buildString(json.length) {
            for (ch in json) {
                when (ch) {
                    '<' -> append("\\u003c")
                    '>' -> append("\\u003e")
                    '&' -> append("\\u0026")
                    '\u2028' -> append("\\u2028")
                    '\u2029' -> append("\\u2029")
                    else -> append(ch)
                }
            }
        }
}
