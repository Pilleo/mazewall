package dev.mazewall.kernelhound.api

import java.util.Objects
import java.util.regex.Pattern

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Immutable configuration for [KernelHound.assertNonBlockingThreads].
 *
 * By default, only threads registered via [KernelHound.enterTask] or [KernelHound.wrap] are evaluated,
 * and every evaluated rule—including blind-spot checks such as [allowFileBackedMmap] and [allowIoUring]—is
 * gated by [threadNameRegex] and [excludedThreadNameRegex] (unlike [IoBoundarySpec], which evaluates all
 * scope-affiliated threads regardless of name). Set [includeUnboundMatchingThreads] to monitor matching OS
 * threads (such as `ForkJoinPool` carriers or event loops) for blocking file/socket/sleep/poll and blind-spot
 * syscalls even without `enterTask()`; contended `futex` checks still require `enterTask()` so idle
 * worker-pool parking does not cause false positives.
 */
internal data class NonBlockingBlindSpotOptions(
    val allowIoUring: Boolean = false,
    val allowFileBackedMmap: Boolean = false,
)

public class NonBlockingSpec private constructor(
    public val scopeName: String,
    public val threadNamePattern: Pattern,
    public val excludedThreadNamePattern: Pattern,
    public val ignoreClasspathJars: Boolean,
    public val forbidContendedFutex: Boolean,
    public val includeUnboundMatchingThreads: Boolean,
    public val captureStackTraces: Boolean,
    allowedBlockingCalls: Set<AllowedBlockingCall>,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
    private val blindSpots: NonBlockingBlindSpotOptions,
) {
    public val allowIoUring: Boolean get() = blindSpots.allowIoUring
    public val allowFileBackedMmap: Boolean get() = blindSpots.allowFileBackedMmap

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is NonBlockingSpec &&
                    scopeName == other.scopeName &&
                    patternEquals(threadNamePattern, other.threadNamePattern) &&
                    patternEquals(excludedThreadNamePattern, other.excludedThreadNamePattern) &&
                    ignoreClasspathJars == other.ignoreClasspathJars &&
                    forbidContendedFutex == other.forbidContendedFutex &&
                    includeUnboundMatchingThreads == other.includeUnboundMatchingThreads &&
                    captureStackTraces == other.captureStackTraces &&
                    allowedBlockingCalls == other.allowedBlockingCalls &&
                    onUnsupportedPlatform == other.onUnsupportedPlatform &&
                    blindSpots == other.blindSpots
            )

    override fun hashCode(): Int =
        Objects.hash(
            scopeName,
            patternHashCode(threadNamePattern),
            patternHashCode(excludedThreadNamePattern),
            ignoreClasspathJars,
            forbidContendedFutex,
            includeUnboundMatchingThreads,
            captureStackTraces,
            allowedBlockingCalls,
            onUnsupportedPlatform,
            blindSpots,
        )

    override fun toString(): String =
        "NonBlockingSpec(scopeName=$scopeName, threadNamePattern=${threadNamePattern.pattern()}, " +
            "excludedThreadNamePattern=${excludedThreadNamePattern.pattern()}, " +
            "ignoreClasspathJars=$ignoreClasspathJars, forbidContendedFutex=$forbidContendedFutex, " +
            "includeUnboundMatchingThreads=$includeUnboundMatchingThreads, captureStackTraces=$captureStackTraces, " +
            "allowedBlockingCalls=$allowedBlockingCalls, onUnsupportedPlatform=$onUnsupportedPlatform, " +
            "allowIoUring=$allowIoUring, allowFileBackedMmap=$allowFileBackedMmap)"

    /**
     * Immutable allowlist entry matching a Java call site by binary class name and method name.
     *
     * Matching compares against [StackTraceElement.getClassName] (dot-separated binary name, e.g.
     * `com.example.Outer$Inner`) and [StackTraceElement.getMethodName] across all overloads
     * (including `<init>` and `<clinit>`).
     */
    public class AllowedBlockingCall(
        public val className: String,
        public val methodName: String,
    ) {
        init {
            require(className.isNotBlank() && '/' !in className && className == className.trim()) {
                "className must be a trimmed dot-separated binary class name (e.g. 'com.example.Outer\$Inner'), got '$className'"
            }
            require(methodName.isNotBlank() && methodName == methodName.trim()) {
                "methodName must not be blank or have surrounding whitespace"
            }
        }

        override fun equals(other: Any?): Boolean = this === other || (other is AllowedBlockingCall && className == other.className && methodName == other.methodName)

        override fun hashCode(): Int = 31 * className.hashCode() + methodName.hashCode()

        override fun toString(): String = "AllowedBlockingCall(className=$className, methodName=$methodName)"
    }

    public val allowedBlockingCalls: Set<AllowedBlockingCall> = java.util.Set.copyOf(allowedBlockingCalls)

    public class Builder internal constructor() {
        private var scopeName: String = "non-blocking"
        private var threadNamePattern: Pattern = DEFAULT_THREAD_NAME_PATTERN
        private var excludedThreadNamePattern: Pattern = DEFAULT_EXCLUDED_THREAD_NAME_PATTERN
        private var ignoreClasspathJars: Boolean = true
        private var forbidContendedFutex: Boolean = false
        private var includeUnboundMatchingThreads: Boolean = false
        private var captureStackTraces: Boolean = true
        private val allowedBlockingCalls: MutableSet<AllowedBlockingCall> = LinkedHashSet()
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX
        private var allowIoUring: Boolean = false
        private var allowFileBackedMmap: Boolean = false

        public fun scopeName(name: String): Builder =
            apply {
                require(name.isNotBlank()) { "scopeName must not be blank" }
                this.scopeName = name
            }

        public fun threadNamePattern(pattern: Pattern): Builder = apply { this.threadNamePattern = pattern }

        public fun threadNamePattern(pattern: String): Builder = apply { this.threadNamePattern = Pattern.compile(pattern) }

        public fun excludedThreadNamePattern(pattern: Pattern): Builder = apply { this.excludedThreadNamePattern = pattern }

        public fun excludedThreadNamePattern(pattern: String): Builder = apply { this.excludedThreadNamePattern = Pattern.compile(pattern) }

        @JvmOverloads
        public fun ignoreClasspathJars(enabled: Boolean = true): Builder = apply { this.ignoreClasspathJars = enabled }

        @JvmOverloads
        public fun forbidContendedFutex(enabled: Boolean = true): Builder = apply { this.forbidContendedFutex = enabled }

        @JvmOverloads
        public fun includeUnboundMatchingThreads(enabled: Boolean = true): Builder = apply { this.includeUnboundMatchingThreads = enabled }

        @JvmOverloads
        public fun captureStackTraces(enabled: Boolean = true): Builder = apply { this.captureStackTraces = enabled }

        /**
         * Exempts non-futex blocking syscalls when any frame on the captured stack trace matches the given
         * binary [className] and [methodName] (mirroring BlockHound's `allowBlockingCallsInside`).
         *
         * Matching semantics:
         * - Compares against [StackTraceElement.getClassName] (e.g. `com.example.Outer$Inner`) and all
         *   overloads of [methodName], including `<init>` and `<clinit>`.
         * - Applies transitively to blocking file/socket/sleep/poll syscalls issued synchronously beneath the frame.
         * - Never exempts [ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD] (futex checks omit stack capture
         *   to avoid safepoint deadlocks).
         * - Fails closed when no stack trace can be captured, including unbound virtual threads detected via
         *   [includeUnboundMatchingThreads] without `enterTask()`/`wrap()` (their carrier stack ends at
         *   `Continuation.run`).
         * - When combined with `captureStackTraces(false)`, stacks are still captured transiently for allowlist
         *   matching on candidate violations and stripped before reporting.
         *
         * For virtual-thread pinning caused by pure-Java `LockSupport.park` inside FFM upcalls, compose JDK
         * Flight Recorder (`jdk.VirtualThreadPinned`) around `KernelHound.assertNonBlockingThreads`.
         */
        public fun allowBlockingCallsInside(
            className: String,
            methodName: String,
        ): Builder =
            apply {
                this.allowedBlockingCalls.add(AllowedBlockingCall(className, methodName))
            }

        /**
         * Exempts non-futex blocking syscalls executed inside [methodName] of [clazz].
         * Rejects primitive and array classes; see [allowBlockingCallsInside] for full matching semantics.
         */
        public fun allowBlockingCallsInside(
            clazz: Class<*>,
            methodName: String,
        ): Builder =
            apply {
                require(!clazz.isPrimitive && !clazz.isArray) {
                    "clazz must not be primitive or an array class, got '${clazz.name}'"
                }
                this.allowedBlockingCalls.add(AllowedBlockingCall(clazz.name, methodName))
            }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        /**
         * Allows `io_uring` submissions inside this scope; defaults to `false` (fail-closed blind-spot detection).
         * When `enabled` is `true`, `anon_inode:[io_uring]` ring-buffer `mmap(2)` mappings are also exempted
         * from `UNOBSERVABLE_FILE_BACKED_MMAP`.
         * Applies to threads matching [threadNameRegex] (and not [excludedThreadNameRegex]), including
         * scope-registered threads.
         */
        @JvmOverloads
        public fun allowIoUring(enabled: Boolean = true): Builder = apply { this.allowIoUring = enabled }

        /**
         * Allows non-exempt file-backed `mmap(2)` mappings inside this scope; defaults to `false` (fail-closed).
         * Applies to threads matching [threadNameRegex] (and not [excludedThreadNameRegex]), including
         * scope-registered threads.
         */
        @JvmOverloads
        public fun allowFileBackedMmap(enabled: Boolean = true): Builder = apply { this.allowFileBackedMmap = enabled }

        public fun build(): NonBlockingSpec =
            NonBlockingSpec(
                scopeName = scopeName,
                threadNamePattern = threadNamePattern,
                excludedThreadNamePattern = excludedThreadNamePattern,
                ignoreClasspathJars = ignoreClasspathJars,
                forbidContendedFutex = forbidContendedFutex,
                includeUnboundMatchingThreads = includeUnboundMatchingThreads,
                captureStackTraces = captureStackTraces,
                allowedBlockingCalls = allowedBlockingCalls,
                onUnsupportedPlatform = onUnsupportedPlatform,
                blindSpots = NonBlockingBlindSpotOptions(allowIoUring, allowFileBackedMmap),
            )
    }

    public companion object {
        public val DEFAULT_THREAD_NAME_PATTERN: Pattern =
            Pattern.compile(
                "^(ForkJoinPool-\\d+-worker-\\d+|ForkJoinPool-\\d+-|reactor-http-.*|" +
                    "nioEventLoopGroup-.*|nioEventLoopGro|epollEventLoopGroup-.*|epollEventLoopG|" +
                    "ioUringEventLoopGroup-.*|ioUringEventLoop|iou-wrk-.*|" +
                    "vert\\.x-eventloop.*|vert\\.x-eventloo|DefaultDispatcher-worker-\\d+|DefaultDispatch)$",
            )

        public val DEFAULT_EXCLUDED_THREAD_NAME_PATTERN: Pattern =
            Pattern.compile(
                "^(Read-Poller.*|Write-Poller.*|Poller.*|G1.*|GC Thread.*|ZGC.*|Shenandoah.*|" +
                    "C1 Compiler.*|C2 Compiler.*|VM Thread.*|Service Thread.*|Monitor Deflat.*|JFR.*|" +
                    "Reference Handl.*|Finalizer|Common-Cleaner.*|Signal Dispatch.*|Notification Th.*|Attach Listener.*|mazewall-.*)$",
            )

        @JvmStatic
        public fun builder(): Builder = Builder()

        private fun patternEquals(
            a: Pattern?,
            b: Pattern?,
        ): Boolean = a === b || (a != null && b != null && a.pattern() == b.pattern() && a.flags() == b.flags())

        private fun patternHashCode(pattern: Pattern?): Int =
            if (pattern == null) {
                0
            } else {
                Objects.hash(pattern.pattern(), pattern.flags())
            }
    }
}
