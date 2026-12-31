package dev.mazewall.detekt

import dev.detekt.api.Config
import dev.detekt.api.Configuration
import dev.detekt.api.Entity
import dev.detekt.api.Finding
import dev.detekt.api.Rule
import dev.detekt.api.config
import org.jetbrains.kotlin.psi.KtFile

/** Prevents multi-class file packing from bypassing class-scoped length limits. */
class MaxFileLength(
    config: Config,
) : Rule(
    config,
    "Kotlin files exceeding this line limit should split cohesive responsibilities into separate files.",
) {
    @Configuration("Maximum number of lines allowed in a Kotlin file.")
    private val threshold: Int by config(DEFAULT_THRESHOLD)

    override fun visitKtFile(file: KtFile) {
        super.visitKtFile(file)
        val lineCount = countLines(file.text)
        if (lineCount > threshold) {
            report(
                Finding(
                    Entity.from(file),
                    "File has $lineCount lines (max $threshold). Split cohesive responsibilities or add @file:Suppress(\"MaxFileLength\") with a rationale if genuinely cohesive.",
                ),
            )
        }
    }

    private fun countLines(text: String): Int {
        if (text.isEmpty()) return 0
        val trimmed = if (text.endsWith('\n')) text.dropLast(1) else text
        if (trimmed.isEmpty()) return 1
        return trimmed.count { it == '\n' } + 1
    }

    private companion object {
        const val DEFAULT_THRESHOLD = 800
    }
}
