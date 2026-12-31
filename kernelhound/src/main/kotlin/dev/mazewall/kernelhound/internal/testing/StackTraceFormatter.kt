package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure stack-frame classifier and folder shared by `KernelHound` diagnostics and `ScopedBillOfBehavior`.
 *
 * Keeps the top syscall-entry frame for context, folds contiguous JDK/framework/Mazewall runs into
 * compact one-line summaries with their top distinct root packages, highlights user frames with `> `,
 * and falls back to raw frames whenever no user frames are present so output is never empty.
 */
internal object StackTraceFormatter {
    private const val DEFAULT_MAX_USER_FRAMES = 8
    private const val DEFAULT_MAX_JFR_USER_FRAMES = 6
    private const val FALLBACK_RAW_FRAMES = 6
    private const val MAX_FOLDED_ROOT_PACKAGES = 2
    private const val DEMO_PREFIX = "demo."
    private val HIDDEN_CLASS_HEX_SUFFIX = Regex("/0x[0-9a-fA-F]+")

    private val FRAMEWORK_PREFIXES =
        listOf(
            "org.springframework.",
            "com.zaxxer.hikari.",
            "org.hibernate.",
            "org.h2.",
            "org.postgresql.",
            "com.mysql.",
            "io.netty.",
            "reactor.",
            "io.vertx.",
            "kotlinx.coroutines.",
            "okhttp3.",
            "io.micronaut.",
            "io.quarkus.",
            "org.apache.tomcat.",
            "org.apache.coyote.",
            "org.apache.catalina.",
            "org.eclipse.jetty.",
            "org.thymeleaf.",
            "org.attoparser.",
            "jakarta.servlet.",
            "jakarta.persistence.",
            "jakarta.transaction.",
        )

    private val JDK_PREFIXES =
        listOf(
            "java.",
            "javax.",
            "jdk.",
            "sun.",
            "com.sun.",
            "kotlin.",
            "org.junit.",
            "org.gradle.",
            "org.apache.maven.",
        )

    private val MAZEWALL_PREFIXES =
        listOf(
            "dev.mazewall.kernelhound.internal.",
            "dev.mazewall.kernelhound.api.",
            "dev.mazewall.profiler.internal.",
            "dev.mazewall.profiler.api.",
            "dev.mazewall.platform.",
            "dev.mazewall.ffi.",
            "dev.mazewall.enforcer.internal.",
        )

    private enum class FrameKind {
        USER,
        FRAMEWORK,
        JDK,
        MAZEWALL,
    }

    private class FrameEntry(
        val className: String,
        val displayText: String,
        val kind: FrameKind,
    )

    fun firstUserFrame(frames: List<StackTraceElement>): StackTraceElement? = frames.firstOrNull { classifyClassName(it.className) == FrameKind.USER }

    fun formatFrame(frame: StackTraceElement): String {
        val location =
            when {
                frame.isNativeMethod -> "Native Method"
                frame.fileName != null && frame.lineNumber >= 0 -> "${frame.fileName}:${frame.lineNumber}"
                frame.fileName != null -> frame.fileName
                else -> "Unknown Source"
            }
        return "${frame.className}.${frame.methodName}($location)"
    }

    fun formatStack(
        frames: List<StackTraceElement>,
        indent: String = "    ",
        maxUserFrames: Int = DEFAULT_MAX_USER_FRAMES,
    ): List<String> {
        if (frames.isEmpty()) return emptyList()
        val entries =
            frames.map { frame ->
                FrameEntry(
                    className = frame.className,
                    displayText = formatFrame(frame),
                    kind = classifyClassName(frame.className),
                )
            }
        return formatEntries(entries, indent, maxUserFrames.coerceAtLeast(1))
    }

    fun formatJfrFrames(
        frames: List<String>,
        indent: String = "  ",
        maxUserFrames: Int = DEFAULT_MAX_JFR_USER_FRAMES,
    ): List<String> {
        if (frames.isEmpty()) return emptyList()
        val entries =
            frames.map { raw ->
                val className = extractClassNameFromJfrFrame(raw)
                FrameEntry(
                    className = className,
                    displayText = raw,
                    kind = classifyClassName(className),
                )
            }
        return formatEntries(entries, indent, maxUserFrames.coerceAtLeast(1))
    }

    internal fun extractClassNameFromJfrFrame(frame: String): String {
        val beforeLocation = if ('(' in frame) frame.substringBefore('(') else frame.substringBeforeLast(':')
        val withoutHiddenSuffix = beforeLocation.replace(HIDDEN_CLASS_HEX_SUFFIX, "")
        val withoutModule = withoutHiddenSuffix.substringAfterLast('/', withoutHiddenSuffix)
        val lastDot = withoutModule.lastIndexOf('.')
        return if (lastDot > 0) withoutModule.substring(0, lastDot) else withoutModule
    }

    private fun formatEntries(
        entries: List<FrameEntry>,
        indent: String,
        maxUserFrames: Int,
    ): List<String> =
        if (entries.none { it.kind == FrameKind.USER }) {
            formatAllInternalFallback(entries, indent)
        } else {
            formatWithUserFrames(entries, indent, maxUserFrames)
        }

    private fun formatAllInternalFallback(
        entries: List<FrameEntry>,
        indent: String,
    ): List<String> {
        val out = ArrayList<String>(FALLBACK_RAW_FRAMES + 1)
        val shownCount = entries.size.coerceAtMost(FALLBACK_RAW_FRAMES)
        for (idx in 0 until shownCount) {
            out += "$indent${entries[idx].displayText}"
        }
        if (entries.size > shownCount) {
            flushFolded(entries.subList(shownCount, entries.size), indent, out)
        }
        return out
    }

    private fun formatWithUserFrames(
        entries: List<FrameEntry>,
        indent: String,
        maxUserFrames: Int,
    ): List<String> {
        val out = ArrayList<String>()
        val folded = ArrayList<FrameEntry>()
        val top = entries[0]
        var userCount =
            if (top.kind == FrameKind.USER) {
                out += "$indent> ${top.displayText}"
                1
            } else {
                out += "$indent${top.displayText}"
                0
            }
        for (idx in 1 until entries.size) {
            val entry = entries[idx]
            if (entry.kind != FrameKind.USER) {
                folded += entry
            } else if (userCount < maxUserFrames) {
                flushFolded(folded, indent, out)
                folded.clear()
                out += "$indent> ${entry.displayText}"
                userCount++
            } else {
                val omitted = folded.size + (entries.size - idx)
                folded.clear()
                out += "$indent... $omitted more frame(s) omitted"
                break
            }
        }
        if (folded.isNotEmpty()) {
            flushFolded(folded, indent, out)
        }
        return out
    }

    private fun flushFolded(
        folded: List<FrameEntry>,
        indent: String,
        out: MutableList<String>,
    ) {
        if (folded.isEmpty()) return
        val noun = if (folded.size == 1) "frame" else "frames"
        val packages = topDistinctRootPackages(folded)
        out += "$indent... ${folded.size} JDK/framework $noun folded ($packages)"
    }

    private fun topDistinctRootPackages(entries: List<FrameEntry>): String {
        val distinct = LinkedHashSet<String>()
        for (entry in entries) {
            distinct += rootPackageOf(entry.className)
            if (distinct.size >= MAX_FOLDED_ROOT_PACKAGES) break
        }
        return distinct.joinToString(", ")
    }

    private fun rootPackageOf(className: String): String {
        val pkg = className.substringBeforeLast('.', missingDelimiterValue = "")
        if (pkg.isEmpty()) return className.substringBefore('$')
        val firstDot = pkg.indexOf('.')
        if (firstDot < 0) return pkg
        val secondDot = pkg.indexOf('.', startIndex = firstDot + 1)
        return if (secondDot < 0) pkg else pkg.substring(0, secondDot)
    }

    private fun classifyClassName(className: String): FrameKind =
        when {
            className.startsWith(DEMO_PREFIX) -> FrameKind.USER
            JDK_PREFIXES.any { className.startsWith(it) } -> FrameKind.JDK
            FRAMEWORK_PREFIXES.any { className.startsWith(it) } -> FrameKind.FRAMEWORK
            MAZEWALL_PREFIXES.any { className.startsWith(it) } ->
                if (isTestClassName(className)) FrameKind.USER else FrameKind.MAZEWALL
            else -> FrameKind.USER
        }

    private fun isTestClassName(className: String): Boolean {
        val simpleWithNested = className.substringAfterLast('.')
        val outerSimple = simpleWithNested.substringBefore('$')
        return outerSimple.endsWith("Test") ||
            outerSimple.endsWith("IT") ||
            simpleWithNested.endsWith("Test") ||
            simpleWithNested.endsWith("IT")
    }
}
