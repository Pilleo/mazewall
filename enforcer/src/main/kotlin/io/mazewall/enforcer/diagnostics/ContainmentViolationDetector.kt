package io.mazewall.enforcer.diagnostics

import io.mazewall.enforcer.api.ContainmentViolationEvidence
import io.mazewall.enforcer.api.ContainmentViolationException
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.util.ServiceLoader
import java.util.concurrent.CopyOnWriteArrayList
import java.util.logging.Logger

private const val FALLBACK_LOG_MESSAGE_LIMIT = 120

private fun defaultSupervisorDefunctCheck(): Boolean =
    io.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
        .getInstance()
        .isDefunct

/**
 * Strategy interface for identifying containment violations from exceptions.
 */
public fun interface ViolationMatcher {
    public fun matches(t: Throwable): Boolean
}

/**
 * Caller-facing result for exception diagnosis.
 *
 * [evidence] distinguishes an observed Mazewall policy verdict from an exception that merely
 * resembles a permission failure. Callers must not treat inferred evidence as proof of a kernel
 * decision.
 */
public data class ContainmentDiagnostic(
    public val cause: Throwable,
    public val evidence: ContainmentViolationEvidence,
    public val violation: ContainmentViolationException? = null,
)

public class ContainmentViolationDetector
    @JvmOverloads
    constructor(
        private val customMatchers: List<ViolationMatcher> = emptyList(),
        private val useDefaults: Boolean = true,
        private val classLoader: ClassLoader? = Thread.currentThread().contextClassLoader ?: ContainmentViolationDetector::class.java.classLoader,
        private val loadServices: Boolean = true,
        private val initialCustomPhrases: List<String> = emptyList(),
        private val initialCustomRegexes: List<Regex> = emptyList(),
    ) {
    private val logger = Logger.getLogger(ContainmentViolationDetector::class.java.name)
    private val matchers = CopyOnWriteArrayList<ViolationMatcher>()
    private val customPhrases = CopyOnWriteArrayList<String>()
    private val customRegexes = CopyOnWriteArrayList<Regex>()

    init {
        resetToDefaults()
    }

    internal fun registerDefaultMatchers(isSupervisorDefunct: () -> Boolean = ::defaultSupervisorDefunctCheck) {
        // PRECEDENCE 2: structured NIO denial (typed, locale-independent).
        registerMatcher { t -> t is AccessDeniedException }

        // PRECEDENCE 3 (FALLBACK): message heuristics for third-party exceptions raised inside
        // JDK/library internals, where no structured errno exists. Logged when they decide, so
        // coverage gaps and JDK message drift surface instead of silently depending on them.
        registerMatcher { t ->
            val msg = t.message ?: return@registerMatcher false
            val matched = ERRNO_VIOLATION_REGEX.containsMatchIn(msg)
            if (matched) logFallback("errno-regex", t)
            matched
        }
        registerMatcher { t ->
            val msg = t.message ?: return@registerMatcher false
            val matched = t is IOException &&
                (VIOLATION_PHRASES_REGEX.containsMatchIn(msg) || ERRNO_VIOLATION_REGEX.containsMatchIn(msg))
            if (matched) logFallback("io-phrase", t)
            matched
        }
        registerDefunctSupervisorMatcher(isSupervisorDefunct)
    }

    private fun registerDefunctSupervisorMatcher(isSupervisorDefunct: () -> Boolean) {
        registerMatcher { t ->
            if (!isSupervisorDefunct()) return@registerMatcher false
            val msg = t.message ?: return@registerMatcher false
            val matched = ENOSYS_VIOLATION_REGEX.containsMatchIn(msg) ||
                (t is IOException && ENOSYS_PHRASES_REGEX.containsMatchIn(msg))
            if (matched) logFallback("defunct-supervisor-enosys", t)
            matched
        }
    }

    /**
     * Logs at FINE that a message-heuristic fallback decided a violation. Operators aggregating
     * these logs can detect JDK/locale drift before it breaks detection.
     */
    private fun logFallback(
        strategy: String,
        t: Throwable,
    ) {
        logger.fine(
            "[VIOLATION-FALLBACK] strategy=$strategy type=${t.javaClass.name} " +
                "msg='${t.message?.take(FALLBACK_LOG_MESSAGE_LIMIT) ?: t.javaClass.simpleName}' — prefer structured errno/syscallNr reporting " +
                "(see issue-20260823-171958)",
        )
    }

    private fun loadServiceMatchers(classLoader: ClassLoader?) {
        if (!loadServices) return
        try {
            val loader = if (classLoader != null) {
                ServiceLoader.load(ViolationMatcher::class.java, classLoader)
            } else {
                ServiceLoader.load(ViolationMatcher::class.java)
            }
            for (matcher in loader) {
                registerMatcher(matcher)
            }
        } catch (e: java.util.ServiceConfigurationError) {
            if (e.cause is Error) throw e
            logServiceMatcherFailure(e)
        } catch (e: LinkageError) {
            logServiceMatcherFailure(e)
        } catch (e: SecurityException) {
            logServiceMatcherFailure(e)
        }
    }

    private fun logServiceMatcherFailure(cause: Throwable) {
        logger.log(java.util.logging.Level.WARNING, "Unable to load a containment-violation matcher service", cause)
    }

    /**
     * Registers a custom violation matcher.
     */
    public fun registerMatcher(matcher: ViolationMatcher) {
        matchers.add(matcher)
    }

    /**
     * Registers a custom violation phrase (matched with word boundaries, case-insensitive).
     */
    public fun registerPhrase(phrase: String) {
        customPhrases.add(phrase)
    }

    /**
     * Registers a custom violation regex.
     */
    public fun registerRegex(regex: Regex) {
        customRegexes.add(regex)
    }

    /** Java-friendly overload for registering a custom violation regex pattern string. */
    public fun registerRegex(pattern: String) {
        registerRegex(Regex(pattern))
    }

    /** Java-friendly overload for registering a custom violation [java.util.regex.Pattern]. */
    public fun registerRegex(pattern: java.util.regex.Pattern) {
        registerRegex(pattern.toRegex())
    }

    public fun getRegisteredPhrases(): List<String> = customPhrases.toList()

    public fun getRegisteredRegexes(): List<Regex> = customRegexes.toList()

    private fun getCustomPhrasesRegex(): Regex? {
        val phrases = customPhrases.toList()
        if (phrases.isEmpty()) return null
        val escaped = phrases.map { Regex.escape(it) }
        return Regex("(?U)\\b(${escaped.joinToString("|")})\\b", RegexOption.IGNORE_CASE)
    }

    /**
     * Resets matchers to default ones. Useful for testing.
     */
    public fun resetToDefaults() {
        customPhrases.clear()
        customPhrases.addAll(initialCustomPhrases)
        customRegexes.clear()
        customRegexes.addAll(initialCustomRegexes)

        matchers.clear()

        // PRECEDENCE 1 (issue-20260823-171958): structured violations — mazewall observed the
        // kernel decision itself; no message parsing involved. Registered unconditionally
        // (even with useDefaults=false): this type is a violation by construction.
        registerMatcher { t -> t is io.mazewall.enforcer.api.ContainmentViolationException }
        if (useDefaults) {
            registerDefaultMatchers()
        }
        for (matcher in customMatchers) {
            registerMatcher(matcher)
        }
        if (loadServices) {
            loadServiceMatchers(classLoader)
        }
        registerMatcher { t ->
            val msg = t.message ?: return@registerMatcher false
            val customPhrasesRegex = getCustomPhrasesRegex()
            if (customPhrasesRegex != null && customPhrasesRegex.containsMatchIn(msg)) {
                return@registerMatcher true
            }
            customRegexes.any { it.containsMatchIn(msg) }
        }
    }

    /**
     * Finds the ranges of all violation "reason" phrases in the message.
     * This intentionally excludes generic "Cannot run" prefixes to aid in path extraction.
     */
    public fun findViolationRanges(msg: String): Sequence<IntRange> {
        val defaultRanges = REASON_PHRASES_REGEX.findAll(msg).map { it.range }
        val customPhrasesRegex = getCustomPhrasesRegex()
        val customPhrasesRanges = if (customPhrasesRegex != null) {
            customPhrasesRegex.findAll(msg).map { it.range }
        } else {
            emptySequence()
        }
        val customRegexRanges = customRegexes.asSequence().flatMap { regex ->
            regex.findAll(msg).map { it.range }
        }
        return (defaultRanges + customPhrasesRanges + customRegexRanges)
            .sortedWith(compareBy({ it.first }, { it.last }))
    }

    /** Java-friendly eager list variant of [findViolationRanges]. */
    public fun findViolationRangesList(msg: String): List<IntRange> = findViolationRanges(msg).toList()

    public fun isContainmentViolation(t: Throwable): Boolean {
        return diagnose(t)?.evidence == ContainmentViolationEvidence.OBSERVED_POLICY_DENIAL
    }

    /**
     * Diagnoses [t] across its causes and suppressed exceptions without relying on message parsing
     * for confirmed-denial semantics. Structured violations are preferred over inferred matches.
     */
    public fun diagnose(t: Throwable): ContainmentDiagnostic? {
        val structured = findStructuredViolation(t, identitySet())
        if (structured != null) {
            return ContainmentDiagnostic(structured, structured.evidence, structured)
        }
        val inferred = findInferredViolation(t, identitySet()) ?: return null
        return ContainmentDiagnostic(inferred, ContainmentViolationEvidence.INFERRED_PERMISSION_FAILURE)
    }

    public fun findViolationCause(t: Throwable): Throwable? {
        return diagnose(t)?.cause
    }

    /** Returns the most useful structured violation across causes before suppressed failures. */
    public fun findStructuredViolation(t: Throwable): ContainmentViolationException? = findStructuredViolation(t, identitySet())

    private fun findStructuredViolation(
        t: Throwable?,
        visited: MutableSet<Throwable>,
    ): ContainmentViolationException? {
        if (t == null || !visited.add(t)) return null
        return (t as? ContainmentViolationException)
            ?: findStructuredViolation(t.cause, visited)
            ?: t.suppressedExceptions.firstNotNullOfOrNull { findStructuredViolation(it, visited) }
    }

    private fun findInferredViolation(
        t: Throwable?,
        visited: MutableSet<Throwable>,
    ): Throwable? {
        if (t == null || !visited.add(t)) return null
        return if (t !is ContainmentViolationException && isDirectContainmentViolation(t)) {
            t
        } else {
            findInferredViolation(t.cause, visited) ?: t.suppressedExceptions.firstNotNullOfOrNull { findInferredViolation(it, visited) }
        }
    }

    private fun identitySet(): MutableSet<Throwable> = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<Throwable, Boolean>())

    private fun isDirectContainmentViolation(t: Throwable): Boolean {
        return matchers.any { it.matches(t) }
    }

    public companion object {
        private val ERRNO_VIOLATION_REGEX = Regex("""\b(error|errno)[=:]?\s*(1|13|22)\b""", RegexOption.IGNORE_CASE)
        private val ENOSYS_VIOLATION_REGEX = Regex("""\b(error|errno)[=:]?\s*38\b""", RegexOption.IGNORE_CASE)
        private val ENOSYS_PHRASES_REGEX: Regex = run {
            val phrases = mutableListOf(Regex.escape("Function not implemented"))
            val strerror38 = io.mazewall.ffi.memory
                .getSystemStrerror(38)
            if (strerror38 != null && strerror38.isNotEmpty()) phrases.add(Regex.escape(strerror38))
            Regex("(?U)\\b(${phrases.distinct().joinToString("|")})\\b", RegexOption.IGNORE_CASE)
        }

        public val DENIED_PHRASES: Array<String> = arrayOf(
            "Operation not permitted",
            "Permission denied",
            "refusé",
            "verweigert",
            "negado",
        )

        private val REASON_PHRASES_REGEX: Regex = run {
            val list = mutableListOf<String>()
            DENIED_PHRASES.forEach { list.add(Regex.escape(it)) }

            val strerror1 = io.mazewall.ffi.memory
                .getSystemStrerror(1)
            val strerror13 = io.mazewall.ffi.memory
                .getSystemStrerror(13)
            if (strerror1 != null && strerror1.isNotEmpty()) list.add(Regex.escape(strerror1))
            if (strerror13 != null && strerror13.isNotEmpty()) list.add(Regex.escape(strerror13))

            Regex("(?U)\\b(${list.distinct().joinToString("|")})\\b", RegexOption.IGNORE_CASE)
        }

        private val VIOLATION_PHRASES_REGEX: Regex = run {
            // Extract the inner group from REASON_PHRASES_REGEX pattern
            val pattern = REASON_PHRASES_REGEX.pattern.substringAfter('(').substringBeforeLast(')')
            val extended = "$pattern|${Regex.escape("Cannot run")}"
            Regex("(?U)\\b($extended)\\b", RegexOption.IGNORE_CASE)
        }

        private val defaultInstance = ContainmentViolationDetector()

        public fun isContainmentViolation(t: Throwable): Boolean = defaultInstance.isContainmentViolation(t)

        public fun diagnose(t: Throwable): ContainmentDiagnostic? = defaultInstance.diagnose(t)

        public fun findViolationCause(t: Throwable): Throwable? = defaultInstance.findViolationCause(t)

        public fun findStructuredViolation(t: Throwable): ContainmentViolationException? = defaultInstance.findStructuredViolation(t)

        public fun findViolationRanges(msg: String): Sequence<IntRange> = defaultInstance.findViolationRanges(msg)

        public fun findViolationRangesList(msg: String): List<IntRange> = defaultInstance.findViolationRangesList(msg)

        public fun registerMatcher(matcher: ViolationMatcher): Unit = defaultInstance.registerMatcher(matcher)

        public fun registerPhrase(phrase: String): Unit = defaultInstance.registerPhrase(phrase)

        public fun registerRegex(regex: Regex): Unit = defaultInstance.registerRegex(regex)

        public fun registerRegex(pattern: String): Unit = defaultInstance.registerRegex(pattern)

        public fun registerRegex(pattern: java.util.regex.Pattern): Unit = defaultInstance.registerRegex(pattern)

        public fun getRegisteredPhrases(): List<String> = defaultInstance.getRegisteredPhrases()

        public fun getRegisteredRegexes(): List<Regex> = defaultInstance.getRegisteredRegexes()

        public fun resetToDefaults(): Unit = defaultInstance.resetToDefaults()
    }
}
