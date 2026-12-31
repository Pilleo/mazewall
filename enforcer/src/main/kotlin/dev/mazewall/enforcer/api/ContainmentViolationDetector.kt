package dev.mazewall.enforcer.api

import java.io.IOException
import java.nio.file.AccessDeniedException
import java.util.Collections
import java.util.IdentityHashMap
import java.util.Objects
import java.util.ServiceConfigurationError
import java.util.ServiceLoader
import java.util.logging.Level
import java.util.logging.Logger
import java.util.regex.Pattern

private const val FALLBACK_LOG_MESSAGE_LIMIT = 120

private fun defaultSupervisorDefunctCheck(): Boolean =
    dev.mazewall.enforcer.internal.supervisor.SupervisorDaemonManager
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
 * [evidence] distinguishes a kernel-observed Mazewall policy denial ([ContainmentViolationEvidence.KERNEL_OBSERVED])
 * from a JDK or third-party exception that merely resembles a permission failure
 * ([ContainmentViolationEvidence.JDK_PERMISSION_DENIAL]).
 */
public class ContainmentDiagnostic(
    public val cause: Throwable,
    public val evidence: ContainmentViolationEvidence,
    public val violation: ContainmentViolationException? = null,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ContainmentDiagnostic &&
                    cause == other.cause &&
                    evidence == other.evidence &&
                    violation == other.violation
            )

    override fun hashCode(): Int = Objects.hash(cause, evidence, violation)

    override fun toString(): String = "ContainmentDiagnostic(cause=${cause.javaClass.name}, evidence=$evidence, violation=${violation != null})"
}

/**
 * Immutable detector for diagnosing containment violations across exception cause and suppressed chains.
 *
 * Obtain the shared default instance via [defaults] or construct an isolated immutable detector
 * via [builder]. All matching compiles patterns once using [java.util.regex.Pattern] and never
 * mutates process-wide state.
 */
public class ContainmentViolationDetector private constructor(
    private val matchers: List<ViolationMatcher>,
    private val customPhrases: List<String>,
    private val customPatterns: List<Pattern>,
    private val customPhrasesPattern: Pattern?,
) {
    /** Immutable snapshot of custom phrases configured on this detector. */
    public fun getRegisteredPhrases(): List<String> = customPhrases

    /** Immutable snapshot of custom [Pattern]s configured on this detector. */
    public fun getRegisteredPatterns(): List<Pattern> = customPatterns

    /**
     * Finds the character ranges of all violation reason phrases in [msg].
     * Intentionally excludes generic `"Cannot run"` prefixes to aid path extraction.
     */
    @JvmName("findRanges")
    public fun findViolationRangesList(msg: String): List<IntRange> {
        val ranges = ArrayList<IntRange>()
        collectMatchRanges(REASON_PHRASES_PATTERN, msg, ranges)
        customPhrasesPattern?.let { collectMatchRanges(it, msg, ranges) }
        for (pattern in customPatterns) {
            collectMatchRanges(pattern, msg, ranges)
        }
        ranges.sortWith(compareBy({ it.first }, { it.last }))
        return ranges
    }

    /** Returns `true` if [diagnose] identifies [t] as a containment violation or permission denial. */
    @JvmName("matchesViolation")
    public fun isViolation(t: Throwable): Boolean = diagnose(t) != null

    /** Returns `true` only if Mazewall directly observed a kernel-level denial in [t]'s exception graph. */
    @JvmName("matchesKernelObservedViolation")
    public fun isKernelObservedViolation(t: Throwable): Boolean = diagnose(t)?.evidence == ContainmentViolationEvidence.KERNEL_OBSERVED

    /**
     * Diagnoses [t] across its causes and suppressed exceptions without relying on message parsing
     * for kernel-observed semantics. Structured [ContainmentViolationException] instances always take
     * precedence over heuristic JDK permission-denial matches.
     */
    @JvmName("diagnoseThrowable")
    public fun diagnose(t: Throwable): ContainmentDiagnostic? {
        val structured = findStructuredViolation(t, identitySet())
        if (structured != null) {
            return ContainmentDiagnostic(structured, structured.evidence, structured)
        }
        val inferred = findInferredViolation(t, identitySet()) ?: return null
        return ContainmentDiagnostic(inferred, ContainmentViolationEvidence.JDK_PERMISSION_DENIAL)
    }

    /** Returns the most specific violation cause across causes and suppressed exceptions, or `null`. */
    @JvmName("findCause")
    public fun findViolationCause(t: Throwable): Throwable? = diagnose(t)?.cause

    /** Returns the first structured [ContainmentViolationException] across causes before suppressed failures. */
    @JvmName("findStructured")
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
            findInferredViolation(t.cause, visited)
                ?: t.suppressedExceptions.firstNotNullOfOrNull { findInferredViolation(it, visited) }
        }
    }

    private fun isDirectContainmentViolation(t: Throwable): Boolean = matchers.any { it.matches(t) }

    /** Immutable builder for constructing customized [ContainmentViolationDetector] instances. */
    public class Builder internal constructor() {
        private val customMatchers = ArrayList<ViolationMatcher>()
        private val customPhrases = ArrayList<String>()
        private val customPatterns = ArrayList<Pattern>()
        private var useDefaults: Boolean = true
        private var loadServices: Boolean = true
        private var classLoader: ClassLoader? =
            Thread.currentThread().contextClassLoader ?: ContainmentViolationDetector::class.java.classLoader
        private var supervisorDefunctCheck: () -> Boolean = ::defaultSupervisorDefunctCheck

        /** Controls whether default NIO/errno/phrase/supervisor matchers are included (default `true`). */
        public fun useDefaults(enabled: Boolean): Builder =
            apply {
                this.useDefaults = enabled
            }

        /** Controls whether [ServiceLoader] discovers [ViolationMatcher] providers (default `true`). */
        public fun loadServices(enabled: Boolean): Builder =
            apply {
                this.loadServices = enabled
            }

        /** Sets the [ClassLoader] used when [loadServices] is enabled. */
        public fun classLoader(loader: ClassLoader?): Builder =
            apply {
                this.classLoader = loader
            }

        /** Adds a custom [ViolationMatcher] strategy. */
        public fun addMatcher(matcher: ViolationMatcher): Builder =
            apply {
                customMatchers.add(matcher)
            }

        /** Adds a custom violation phrase matched with word boundaries, case-insensitively. */
        public fun addPhrase(phrase: String): Builder =
            apply {
                customPhrases.add(phrase)
            }

        /** Adds custom violation phrases matched with word boundaries, case-insensitively. */
        public fun addPhrases(phrases: Collection<String>): Builder =
            apply {
                customPhrases.addAll(phrases)
            }

        /** Adds a custom compiled [Pattern] for violation matching. */
        public fun addPattern(pattern: Pattern): Builder =
            apply {
                customPatterns.add(pattern)
            }

        /** Compiles and adds a custom regex pattern string for violation matching. */
        public fun addPattern(pattern: String): Builder =
            apply {
                customPatterns.add(Pattern.compile(pattern))
            }

        /** Adds multiple custom compiled [Pattern]s for violation matching. */
        public fun addPatterns(patterns: Collection<Pattern>): Builder =
            apply {
                customPatterns.addAll(patterns)
            }

        internal fun supervisorDefunctCheck(check: () -> Boolean): Builder =
            apply {
                this.supervisorDefunctCheck = check
            }

        /** Builds an immutable [ContainmentViolationDetector]. */
        public fun build(): ContainmentViolationDetector {
            val phrasesSnapshot = java.util.List.copyOf(customPhrases)
            val patternsSnapshot = java.util.List.copyOf(customPatterns)
            val phrasesPattern = compileCustomPhrasesPattern(phrasesSnapshot)
            val allMatchers = ArrayList<ViolationMatcher>()

            // Precedence 1: structured violations are matched unconditionally by construction.
            allMatchers.add(ViolationMatcher { t -> t is ContainmentViolationException })
            if (useDefaults) {
                allMatchers.addAll(defaultMatchers(supervisorDefunctCheck))
            }
            allMatchers.addAll(customMatchers)
            if (loadServices) {
                allMatchers.addAll(loadServiceMatchers(classLoader))
            }
            if (phrasesPattern != null || patternsSnapshot.isNotEmpty()) {
                allMatchers.add(
                    ViolationMatcher { t ->
                        val msg = t.message ?: return@ViolationMatcher false
                        if (phrasesPattern != null && phrasesPattern.matcher(msg).find()) {
                            return@ViolationMatcher true
                        }
                        patternsSnapshot.any { it.matcher(msg).find() }
                    },
                )
            }
            return ContainmentViolationDetector(
                matchers = java.util.List.copyOf(allMatchers),
                customPhrases = phrasesSnapshot,
                customPatterns = patternsSnapshot,
                customPhrasesPattern = phrasesPattern,
            )
        }
    }

    public companion object {
        private val logger: Logger = Logger.getLogger(ContainmentViolationDetector::class.java.name)

        // Matches EPERM (1) and EACCES (13) only; EINVAL (22) is intentionally excluded to avoid false positives.
        private val ERRNO_VIOLATION_PATTERN: Pattern =
            Pattern.compile("""\b(error|errno)[=:]?\s*(1|13)\b""", Pattern.CASE_INSENSITIVE)
        private val ENOSYS_VIOLATION_PATTERN: Pattern =
            Pattern.compile("""\b(error|errno)[=:]?\s*38\b""", Pattern.CASE_INSENSITIVE)
        private val ENOSYS_PHRASES_PATTERN: Pattern = run {
            val phrases = mutableListOf(Pattern.quote("Function not implemented"))
            val strerror38 =
                dev.mazewall.ffi.memory
                    .getSystemStrerror(38)
            if (!strerror38.isNullOrEmpty()) phrases.add(Pattern.quote(strerror38))
            Pattern.compile("""(?U)\b(${phrases.distinct().joinToString("|")})\b""", Pattern.CASE_INSENSITIVE)
        }

        private val DEFAULT_DENIED_PHRASES: List<String> =
            java.util.List.of(
                "Operation not permitted",
                "Permission denied",
                "refusé",
                "verweigert",
                "negado",
            )

        private val REASON_PHRASES_PATTERN: Pattern = run {
            val list = mutableListOf<String>()
            DEFAULT_DENIED_PHRASES.forEach { list.add(Pattern.quote(it)) }
            val strerror1 =
                dev.mazewall.ffi.memory
                    .getSystemStrerror(1)
            val strerror13 =
                dev.mazewall.ffi.memory
                    .getSystemStrerror(13)
            if (!strerror1.isNullOrEmpty()) list.add(Pattern.quote(strerror1))
            if (!strerror13.isNullOrEmpty()) list.add(Pattern.quote(strerror13))
            Pattern.compile("""(?U)\b(${list.distinct().joinToString("|")})\b""", Pattern.CASE_INSENSITIVE)
        }

        private val VIOLATION_PHRASES_PATTERN: Pattern = run {
            val inner = REASON_PHRASES_PATTERN.pattern().substringAfter('(').substringBeforeLast(')')
            Pattern.compile("""(?U)\b($inner|${Pattern.quote("Cannot run")})\b""", Pattern.CASE_INSENSITIVE)
        }

        private val defaultInstance: ContainmentViolationDetector by lazy(LazyThreadSafetyMode.PUBLICATION) {
            builder().build()
        }

        /** Returns the shared immutable default detector instance. */
        @JvmStatic
        public fun defaults(): ContainmentViolationDetector = defaultInstance

        /** Returns a new [Builder] for constructing an immutable [ContainmentViolationDetector]. */
        @JvmStatic
        public fun builder(): Builder = Builder()

        /** Returns `true` if [diagnose] identifies [t] as a containment violation or permission denial. */
        @JvmStatic
        public fun isViolation(t: Throwable): Boolean = defaultInstance.isViolation(t)

        /** Returns `true` only if Mazewall directly observed a kernel-level denial in [t]'s exception graph. */
        @JvmStatic
        public fun isKernelObservedViolation(t: Throwable): Boolean = defaultInstance.isKernelObservedViolation(t)

        @JvmStatic
        public fun diagnose(t: Throwable): ContainmentDiagnostic? = defaultInstance.diagnose(t)

        @JvmStatic
        public fun findViolationCause(t: Throwable): Throwable? = defaultInstance.findViolationCause(t)

        @JvmStatic
        public fun findStructuredViolation(t: Throwable): ContainmentViolationException? = defaultInstance.findStructuredViolation(t)

        @JvmStatic
        public fun findViolationRangesList(msg: String): List<IntRange> = defaultInstance.findViolationRangesList(msg)

        private fun identitySet(): MutableSet<Throwable> = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())

        private fun compileCustomPhrasesPattern(phrases: List<String>): Pattern? {
            if (phrases.isEmpty()) return null
            val escaped = phrases.map { Pattern.quote(it) }
            return Pattern.compile("""(?U)\b(${escaped.joinToString("|")})\b""", Pattern.CASE_INSENSITIVE)
        }

        private fun collectMatchRanges(
            pattern: Pattern,
            msg: String,
            target: MutableList<IntRange>,
        ) {
            val matcher = pattern.matcher(msg)
            while (matcher.find()) {
                target.add(matcher.start() until matcher.end())
            }
        }

        private fun defaultMatchers(isSupervisorDefunct: () -> Boolean): List<ViolationMatcher> =
            listOf(
                // Precedence 2: structured NIO denial (typed, locale-independent).
                ViolationMatcher { t -> t is AccessDeniedException },
                // Precedence 3 (fallback): message heuristics for third-party exceptions raised inside JDK/library internals.
                errnoHeuristicMatcher(),
                ioPhraseHeuristicMatcher(),
                defunctSupervisorEnosysMatcher(isSupervisorDefunct),
            )

        private fun errnoHeuristicMatcher(): ViolationMatcher =
            ViolationMatcher { t ->
                val msg = t.message
                val matched = msg != null && ERRNO_VIOLATION_PATTERN.matcher(msg).find()
                if (matched) logFallback("errno-regex", t)
                matched
            }

        private fun ioPhraseHeuristicMatcher(): ViolationMatcher =
            ViolationMatcher { t ->
                val msg = t.message
                val matched =
                    t is IOException &&
                        msg != null &&
                        (VIOLATION_PHRASES_PATTERN.matcher(msg).find() || ERRNO_VIOLATION_PATTERN.matcher(msg).find())
                if (matched) logFallback("io-phrase", t)
                matched
            }

        private fun defunctSupervisorEnosysMatcher(isSupervisorDefunct: () -> Boolean): ViolationMatcher =
            ViolationMatcher { t ->
                val msg = t.message
                val matched =
                    isSupervisorDefunct() &&
                        msg != null &&
                        (ENOSYS_VIOLATION_PATTERN.matcher(msg).find() || (t is IOException && ENOSYS_PHRASES_PATTERN.matcher(msg).find()))
                if (matched) logFallback("defunct-supervisor-enosys", t)
                matched
            }

        private fun logFallback(
            strategy: String,
            t: Throwable,
        ) {
            logger.fine(
                "[VIOLATION-FALLBACK] strategy=$strategy type=${t.javaClass.name} " +
                    "msg='${t.message?.take(FALLBACK_LOG_MESSAGE_LIMIT) ?: t.javaClass.simpleName}' — prefer structured errno/syscallNr reporting",
            )
        }

        private fun loadServiceMatchers(classLoader: ClassLoader?): List<ViolationMatcher> {
            val result = ArrayList<ViolationMatcher>()
            try {
                val loader =
                    if (classLoader != null) {
                        ServiceLoader.load(ViolationMatcher::class.java, classLoader)
                    } else {
                        ServiceLoader.load(ViolationMatcher::class.java)
                    }
                for (matcher in loader) {
                    result.add(matcher)
                }
            } catch (e: ServiceConfigurationError) {
                if (e.cause is Error) throw e
                logServiceMatcherFailure(e)
            } catch (e: LinkageError) {
                logServiceMatcherFailure(e)
            } catch (e: SecurityException) {
                logServiceMatcherFailure(e)
            }
            return result
        }

        private fun logServiceMatcherFailure(cause: Throwable) {
            logger.log(Level.WARNING, "Unable to load a containment-violation matcher service", cause)
        }
    }
}
