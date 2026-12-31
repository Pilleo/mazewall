package dev.mazewall.testing.api

import dev.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Immutable configuration for [TestProfiler.assertNonBlockingThreads].
 *
 * By default, only threads registered via [TestProfiler.enterTask] or [TestProfiler.wrap] are evaluated,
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

@MazewallExperimental
@ApiStatus.Experimental
public class NonBlockingSpec private constructor(
    public val scopeName: String,
    public val threadNameRegex: Regex,
    public val excludedThreadNameRegex: Regex,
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

    /**
     * Immutable allowlist entry matching a Java call site by binary class name and method name.
     *
     * Matching compares against [StackTraceElement.getClassName] (dot-separated binary name, e.g.
     * `com.example.Outer$Inner`) and [StackTraceElement.getMethodName] across all overloads
     * (including `<init>` and `<clinit>`).
     */
    @MazewallExperimental
    @ApiStatus.Experimental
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

    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var scopeName: String = "non-blocking"
        private var threadNameRegex: Regex = DEFAULT_THREAD_NAME_REGEX
        private var excludedThreadNameRegex: Regex = DEFAULT_EXCLUDED_THREAD_NAME_REGEX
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

        public fun threadNameRegex(regex: Regex): Builder = apply { this.threadNameRegex = regex }

        public fun threadNameRegex(pattern: String): Builder = apply { this.threadNameRegex = Regex(pattern) }

        public fun excludedThreadNameRegex(regex: Regex): Builder = apply { this.excludedThreadNameRegex = regex }

        public fun excludedThreadNameRegex(pattern: String): Builder = apply { this.excludedThreadNameRegex = Regex(pattern) }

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
         * Flight Recorder (`jdk.VirtualThreadPinned`) around `TestProfiler.assertNonBlockingThreads`.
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
                threadNameRegex = threadNameRegex,
                excludedThreadNameRegex = excludedThreadNameRegex,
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
        public val DEFAULT_THREAD_NAME_REGEX: Regex =
            Regex(
                "^(ForkJoinPool-\\d+-worker-\\d+|ForkJoinPool-\\d+-|reactor-http-.*|" +
                    "nioEventLoopGroup-.*|nioEventLoopGro|epollEventLoopGroup-.*|epollEventLoopG|" +
                    "ioUringEventLoopGroup-.*|ioUringEventLoop|iou-wrk-.*|" +
                    "vert\\.x-eventloop.*|vert\\.x-eventloo|DefaultDispatcher-worker-\\d+|DefaultDispatch)$",
            )

        public val DEFAULT_EXCLUDED_THREAD_NAME_REGEX: Regex =
            Regex(
                "^(Read-Poller.*|Write-Poller.*|Poller.*|G1.*|GC Thread.*|ZGC.*|Shenandoah.*|" +
                    "C1 Compiler.*|C2 Compiler.*|VM Thread.*|Service Thread.*|Monitor Deflat.*|JFR.*|" +
                    "Reference Handl.*|Finalizer|Common-Cleaner.*|Signal Dispatch.*|Notification Th.*|Attach Listener.*|mazewall-.*)$",
            )

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
